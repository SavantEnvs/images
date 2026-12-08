// Fuzz the query-string side of libweserv: the whole input (after one selector byte) is the
// query passed to ApiManager::process_buffer, applied to a small, valid image generated once at
// startup. This drives parsers/query.cpp, color/coordinate/enum parsing and the parameter
// handling of every processor and encoder far deeper than a mixed query+image input.
// Selector byte (data[0] % 5): 0 PNG RGBA, 1 JPEG, 2 GIF, 3 WebP, 4 4-page TIFF.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <vips/vips8>

#include "fuzz_common.h"

namespace {

std::vector<std::string> make_images() {
    (void)fuzz::manager();  // vips_init()
    using vips::VImage;
    // 64x48 RGBA gradient with a non-trivial alpha channel.
    VImage xy = VImage::xyz(64, 48);
    VImage x = xy.extract_band(0), y = xy.extract_band(1);
    VImage rgba = (x * 4).bandjoin(y * 5).bandjoin((x + y) * 2).bandjoin(255 - x * 3);
    rgba = rgba.cast(VIPS_FORMAT_UCHAR).copy(VImage::option()->set(
        "interpretation", VIPS_INTERPRETATION_sRGB));
    VImage rgb = rgba.extract_band(0, VImage::option()->set("n", 3));

    std::vector<std::string> imgs;
    auto save = [&](const VImage &im, const char *suffix) {
        void *buf = nullptr;
        size_t len = 0;
        im.write_to_buffer(suffix, &buf, &len);
        imgs.emplace_back(static_cast<char *>(buf), len);
        g_free(buf);
    };
    save(rgba, ".png");
    save(rgb, ".jpg");
    save(rgba, ".gif");
    save(rgba, ".webp");
    // Multi-page TIFF: four 64x48 pages stacked vertically with page-height set.
    VImage pages = rgb.join(rgb, VIPS_DIRECTION_VERTICAL)
                       .join(rgb.join(rgb, VIPS_DIRECTION_VERTICAL), VIPS_DIRECTION_VERTICAL)
                       .copy();
    pages.set("page-height", 48);
    save(pages, ".tif");
    return imgs;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const std::vector<std::string> images = make_images();
    if (size < 1) return -1;
    const std::string &image = images[data[0] % images.size()];
    std::string query(reinterpret_cast<const char *>(data) + 1, size - 1);
    std::string out;
    (void)fuzz::manager()->process_buffer(query, image, &out, fuzz::config());
    return 0;
}
