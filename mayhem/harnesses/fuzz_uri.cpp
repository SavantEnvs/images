// fuzz_uri: the URLs a client and an upstream hand the weserv nginx module.
//
// Input: `<query string>\n<Location header value>`.
//  - The query string is the request's args (r->args). As handler.cpp and error.cpp do, the
//    `url`, `default` and `errorredirect` arguments are taken with ngx_http_arg() and parsed with
//    weserv::nginx::parse_url() (percent-decoding, IDNA/punycode host conversion).
//  - The Location value is resolved as http.cpp's process_header() does for a redirect: a value
//    without an http(s) scheme goes through concat_url() against the parsed `url` as the base
//    (or a fixed base when `url` didn't parse), then parse_url().
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "ngx_fuzz_common.h"
#include "uri_parser.h"
#include "util.h"

using namespace weserv::nginx;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    ngxfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ngx_pool_t *pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ngxfuzz::log());
    if (pool == nullptr) {
        return 0;
    }

    const auto *nl = static_cast<const uint8_t *>(memchr(data, '\n', size));
    size_t args_len = nl ? static_cast<size_t>(nl - data) : size;

    // A fake request carrying only the fields ngx_http_arg() reads.
    ngx_http_request_t r;
    ngx_memzero(&r, sizeof(r));
    r.pool = pool;
    r.args = ngxfuzz::copy(pool, data, args_len);

    static ngx_str_t fallback_base = ngx_string("http://example.com/images/a.jpg");
    ngx_str_t base = fallback_base;

    ngx_str_t uri, parsed;
    if (ngx_http_arg(&r, (u_char *)"url", 3, &uri) == NGX_OK &&
        parse_url(pool, uri, &parsed) == NGX_OK) {
        base = parsed;
    }
    ngx_str_t redirect;
    if (ngx_http_arg(&r, (u_char *)"default", 7, &redirect) == NGX_OK ||
        ngx_http_arg(&r, (u_char *)"errorredirect", 13, &redirect) == NGX_OK) {
        (void)parse_url(pool, redirect, &parsed);
    }

    if (nl != nullptr) {
        ngx_str_t value = ngxfuzz::copy(pool, nl + 1, size - args_len - 1);
        ngx_str_t absolute_url = value;
        if (!has_valid_scheme(value)) {
            (void)concat_url(pool, base, value, &absolute_url);
        }
        (void)parse_url(pool, absolute_url, &parsed);
    }

    ngx_destroy_pool(pool);
    return 0;
}
