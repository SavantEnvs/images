// fuzz_upstream_response: the HTTP response an upstream image server sends the weserv nginx
// module. The input is the raw bytes received on the upstream connection; they are placed in
// r->upstream->buffer exactly as ngx_http_upstream_process_header() does, and the module's
// u->process_header callback (ngx_weserv_upstream_process_status_line, which then switches to
// ngx_weserv_upstream_process_header) is called on them: status line, Content-Length,
// Transfer-Encoding, and relative/absolute Location redirects (concat_url + parse_url).
//
// Those handlers are in an anonymous namespace in src/nginx/http.cpp, so the file is compiled into
// this translation unit unchanged, and build.sh links nginx's objects without addon http.o.
#include "../../src/nginx/http.cpp"  // NOLINT(bugprone-suspicious-include)

#include <cstddef>
#include <cstdint>
#include <memory>

#include "ngx_fuzz_common.h"

using namespace weserv::nginx;

namespace {

// The module's location configuration as a `weserv proxy;` location would have it, with the
// canonical-header and max-size checks on. Read-only after init.
ngx_weserv_loc_conf_t *loc_conf() {
    static auto *lc = [] {
        auto *c = new ngx_weserv_loc_conf_t();
        c->enable = 1;
        c->max_size = 104857600;  // an operator-set weserv_max_size (100 MiB)
        c->max_redirects = 10;
        c->canonical_header = 1;
        c->error_redirect = 0;
        return c;
    }();
    return lc;
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    ngxfuzz::init();
    // ngx_count_modules() would assign this when nginx starts; there is only one module here.
    ngx_weserv_module.ctx_index = 0;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ngx_pool_t *pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ngxfuzz::log());
    if (pool == nullptr) {
        return 0;
    }

    ngx_connection_t c;
    ngx_memzero(&c, sizeof(c));
    c.log = ngxfuzz::log();

    ngx_http_upstream_t u;
    ngx_memzero(&u, sizeof(u));
    u.headers_in.content_length_n = -1;
    // The received bytes, in a buffer of exactly their size (as recv() would have filled it).
    ngx_str_t in = ngxfuzz::copy(pool, data, size);
    u.buffer.start = u.buffer.pos = in.data;
    u.buffer.last = u.buffer.end = in.data + size;
    u.buffer.temporary = 1;
    u.process_header = ngx_weserv_upstream_process_status_line;

    void *ctx_slots[1] = {nullptr};
    void *loc_slots[1] = {loc_conf()};

    ngx_http_request_t r;
    ngx_memzero(&r, sizeof(r));
    r.pool = pool;
    r.connection = &c;
    r.upstream = &u;
    r.ctx = ctx_slots;
    r.loc_conf = loc_slots;

    // The per-request context handler.cpp creates: the image URL the module requested.
    std::unique_ptr<ngx_weserv_upstream_ctx_t> ctx(new ngx_weserv_upstream_ctx_t());
    static ngx_str_t url = ngx_string("http://example.com/images/a.jpg?w=300");
    ctx->request = std::make_unique<HTTPRequest>();
    ctx->request->set_url(url);
    ctx_slots[0] = ctx.get();

    // nginx calls u->process_header until it stops returning NGX_AGAIN on more data; here all
    // data is already in the buffer, so one call per handler switch is enough.
    ngx_int_t rc = u.process_header(&r);
    (void)rc;

    ngx_destroy_pool(pool);
    return 0;
}
