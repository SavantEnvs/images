// Minimal nginx process state for the weserv nginx-module harnesses (mayhem/ layer, not upstream
// code). The harnesses link every object of an nginx build with --add-module=<repo> except
// nginx.o (main), so this sets up what nginx's main() would before a request is served.
#pragma once

extern "C" {
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
}

#include <unistd.h>

namespace ngxfuzz {

// A log that drops everything: ngx_log_error() only writes when level <= log_level, and
// NGX_LOG_STDERR (0) is the lowest, so no message is written and no state carries over.
inline ngx_log_t *log() {
    static ngx_open_file_t file = {};
    static ngx_log_t l = [] {
        ngx_log_t x = {};
        file.fd = -1;
        x.file = &file;
        x.log_level = NGX_LOG_STDERR;
        return x;
    }();
    return &l;
}

// What ngx_os_init()/main() set before any pool is created.
inline void init() {
    ngx_pagesize = getpagesize();
    ngx_cacheline_size = NGX_CPU_CACHE_LINE;
    for (ngx_uint_t n = ngx_pagesize; n >>= 1; ngx_pagesize_shift++) {
    }
    ngx_time_init();
}

// Copy the input into a pool allocation of exactly its size, so a read past its end is caught.
inline ngx_str_t copy(ngx_pool_t *pool, const u_char *data, size_t len) {
    ngx_str_t s = {len, static_cast<u_char *>(ngx_pnalloc(pool, len ? len : 1))};
    if (s.data != nullptr && len) {
        ngx_memcpy(s.data, data, len);
    }
    return s;
}

}  // namespace ngxfuzz
