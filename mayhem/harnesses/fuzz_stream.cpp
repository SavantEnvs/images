// Fuzz libweserv's custom-stream path, the one the nginx module uses:
//   ApiManager::process(query, SourceInterface, TargetInterface, config)
// src/api/io/source.cpp and target.cpp wrap these interfaces in VipsSourceCustom /
// VipsTargetCustom, so short reads, non-seekable sources and streaming decode are exercised.
// Input layout: byte 0 = read chunk size - 1 (1..256), byte 1 = bit 0 seekable, bits 1.. query
// index; byte 2.. = image bytes.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include <weserv/io/source_interface.h>
#include <weserv/io/target_interface.h>

#include "fuzz_common.h"

namespace {

class BufferSource : public weserv::api::io::SourceInterface {
 public:
    BufferSource(const uint8_t *data, size_t size, size_t chunk, bool seekable)
        : data_(data), size_(size), chunk_(chunk), seekable_(seekable) {}

    int64_t read(void *buf, size_t length) override {
        size_t n = length < chunk_ ? length : chunk_;
        if (n > size_ - pos_) n = size_ - pos_;
        std::memcpy(buf, data_ + pos_, n);
        pos_ += n;
        return static_cast<int64_t>(n);
    }

    int64_t seek(int64_t offset, int whence) override {
        if (!seekable_) return -1;
        int64_t base = whence == SEEK_SET   ? 0
                       : whence == SEEK_CUR ? static_cast<int64_t>(pos_)
                       : whence == SEEK_END ? static_cast<int64_t>(size_)
                                            : -1;
        if (base < 0) return -1;
        int64_t np = base + offset;
        if (np < 0 || np > static_cast<int64_t>(size_)) return -1;
        pos_ = static_cast<size_t>(np);
        return np;
    }

 private:
    const uint8_t *data_;
    size_t size_, pos_ = 0, chunk_;
    bool seekable_;
};

// Write-only sink, like an nginx output chain: reads/seeks are unsupported.
class NullTarget : public weserv::api::io::TargetInterface {
 public:
    void setup(const std::string &) override {}
    int64_t write(const void *, size_t length) override {
        return static_cast<int64_t>(length);
    }
    int64_t read(void *, size_t) override { return -1; }
    int64_t seek(int64_t, int) override { return -1; }
    int end() override { return 0; }
};

const char *const kQueries[] = {
    "",
    "w=40&h=30",
    "w=40&h=30&fit=cover&a=attention",
    "w=50&output=webp&q=50",
    "n=-1&w=32&output=gif",
    "page=1&w=32",
    "trim=10&bg=red&rot=90&flip&flop",
    "mask=circle&mbg=blue&output=png",
    "cx=1&cy=1&cw=8&ch=8&precrop",
    "sharp=1&blur=1&con=20&gam=2.2&filt=sepia&tint=red&mod=1,2,90",
    "fit=contain&cbg=black&w=40&h=40&output=tiff",
    "il&output=jpg&af&dpr=2&w=20",
    "page=-1&w=10",
    "n=3&page=2&output=avif&q=1",
    "default=1&encoding=base64&output=json",
    "maxage=1d&we&fit=inside&w=5000&h=5000",
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    size_t chunk = static_cast<size_t>(data[0]) + 1;
    bool seekable = data[1] & 1;
    const char *query = kQueries[(data[1] >> 1) % (sizeof(kQueries) / sizeof(kQueries[0]))];
    std::unique_ptr<weserv::api::io::SourceInterface> src =
        std::make_unique<BufferSource>(data + 2, size - 2, chunk, seekable);
    std::unique_ptr<weserv::api::io::TargetInterface> tgt = std::make_unique<NullTarget>();
    (void)fuzz::manager()->process(query, src, tgt, fuzz::config());
    return 0;
}
