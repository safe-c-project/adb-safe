// Regression test for the decoders. A stream that was cut short made Decode() return MoreOutput with no
// output forever once Finish() was called, so a pull from a broken device never ended.

#include <gtest/gtest.h>

#include <string.h>

#include <span>
#include <string>
#include <vector>

// The original header uses this GNU function, which macOS lacks.
[[maybe_unused]] static void* mempcpy(void* to, const void* from, size_t size) {
    return static_cast<char*>(memcpy(to, from, size)) + size;
}

#include "compression_utils.h"

template <typename Encoder>
static std::string compress(const std::string& data) {
    Encoder encoder(4096);
    encoder.Append(Block(data));
    encoder.Finish();
    std::string out;
    for (;;) {
        Block block;
        const EncodeResult result = encoder.Encode(&block);
        out.append(block.data(), block.size());
        if (result == EncodeResult::Done) return out;
        if (result == EncodeResult::Error) return "";
    }
}

template <typename Decoder>
static DecodeResult decompress(const std::string& stream, std::string* out) {
    std::vector<char> buffer(4096);
    Decoder decoder{std::span<char>(buffer)};
    decoder.Append(Block(stream));
    decoder.Finish();
    for (int calls = 0; calls < 10000; ++calls) {
        std::span<char> output;
        const DecodeResult result = decoder.Decode(&output);
        out->append(output.data(), output.size());
        if (result != DecodeResult::MoreOutput) return result;
    }
    return DecodeResult::MoreOutput;
}

template <typename Encoder, typename Decoder>
static void check() {
    // Under 64 KB: LZ4Encoder needs Finish() to come after all but the last 64 KB is encoded.
    std::string data;
    for (int i = 0; i < 7000; ++i) data += std::to_string(i * 7919);
    const std::string stream = compress<Encoder>(data);
    std::string out;
    EXPECT_EQ(decompress<Decoder>(stream, &out), DecodeResult::Done);
    EXPECT_EQ(out, data);
    out.clear();
    EXPECT_EQ(decompress<Decoder>(stream.substr(0, stream.size() / 2), &out), DecodeResult::Error);
}

TEST(compression_regression, truncated_lz4) { check<LZ4Encoder, LZ4Decoder>(); }
TEST(compression_regression, truncated_brotli) { check<BrotliEncoder, BrotliDecoder>(); }
TEST(compression_regression, truncated_zstd) { check<ZstdEncoder, ZstdDecoder>(); }
