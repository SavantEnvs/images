// Shared setup for the weserv libFuzzer harnesses (mayhem/ layer, not upstream code).
#pragma once

#include <weserv/api_manager.h>
#include <weserv/config.h>
#include <weserv/env_interface.h>

#include <memory>

namespace fuzz {

// Discard libweserv/libvips log messages: they carry no state between inputs.
class NullEnv : public weserv::api::ApiEnvInterface {
 public:
    void log(LogLevel, const char *) override {}
};

// One ApiManager for the whole process: its constructor runs vips_init() and disables the
// libvips operation cache (vips_cache_set_max(0)), so no decoded image survives an input.
inline std::shared_ptr<weserv::api::ApiManager> &manager() {
    static std::shared_ptr<weserv::api::ApiManager> m =
        weserv::api::ApiManagerFactory().create_api_manager(std::make_unique<NullEnv>());
    return m;
}

// The operator-controlled limits the nginx module would apply (weserv_limit_*), lowered so a
// single input cannot allocate gigabytes. process_timeout=0 disables the library's own
// wall-clock kill switch: Mayhem owns timeouts, and results must not depend on host speed.
inline const weserv::api::Config &config() {
    static const weserv::api::Config c = [] {
        weserv::api::Config cfg;
        cfg.process_timeout = 0;
        cfg.limit_input_pixels = 1000000;
        cfg.limit_output_pixels = 1000000;
        cfg.limit_input_pages = 64;
        return cfg;
    }();
    return c;
}

}  // namespace fuzz
