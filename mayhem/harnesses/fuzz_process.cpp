// Fuzz the whole libweserv pipeline through its public API:
//   ApiManager::process_buffer(query, image, &out, config)
// Input layout: <query string> '\n' <image bytes>. Without a newline the whole input is the
// image and the query is empty. Reaches parsers/query, the loader/page selection in
// processors/stream (incl. the TIFF pyramid scanner), thumbnail and every processor/encoder.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *begin = reinterpret_cast<const char *>(data);
    const char *nl = static_cast<const char *>(std::memchr(begin, '\n', size));
    std::string query, image;
    if (nl != nullptr) {
        query.assign(begin, nl);
        image.assign(nl + 1, begin + size);
    } else {
        image.assign(begin, size);
    }
    std::string out;
    (void)fuzz::manager()->process_buffer(query, image, &out, fuzz::config());
    return 0;
}
