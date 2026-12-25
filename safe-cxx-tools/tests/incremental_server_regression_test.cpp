// Regression test for IncrementalServer::Serve. A prefetch request names a file by index, and the
// index came from the device without an upper bound check, so the server read past its file list.

#include <gtest/gtest.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <string>
#include <vector>

#include <android-base/file.h>

#include "adb_io.h"
#include "client/incremental_server.h"
#include "sysdeps.h"

static std::string request(uint16_t type, uint16_t file_id, uint32_t block_idx) {
    std::string bytes = "INCR";
    for (int shift : {8, 0}) bytes += static_cast<char>(type >> shift);
    for (int shift : {8, 0}) bytes += static_cast<char>(file_id >> shift);
    for (int shift : {24, 16, 8, 0}) bytes += static_cast<char>(block_idx >> shift);
    return bytes;
}

// Serves |contents| to a device that sends |requests|, and checks that the device receives
// |expected|. In a child process, because serve() closes stdin and stdout.
static void serve_one_file(const std::string& contents, const std::string& requests,
                           const std::string& expected) {
    TemporaryFile file;
    if (!WriteFdExactly(file.fd, contents.data(), contents.size())) _exit(2);
    int connection[2];
    int output[2];
    if (adb_socketpair(connection) != 0 || adb_socketpair(output) != 0) _exit(3);
    if (!WriteFdExactly(connection[0], requests.data(), requests.size())) _exit(4);
    const char* argv[] = {file.path};
    if (!incremental::serve(connection[1], output[1], 1, argv)) _exit(1);
    std::string received(65536, 0);
    int size = 0;
    for (int n; (n = adb_read(connection[0], &received[size], received.size() - size)) > 0;) size += n;
    received.resize(size);
    if (received.find(expected) == std::string::npos) {
        fprintf(stderr, "received %d bytes:", size);
        for (int i = 0; i < std::min(size, 40); ++i) fprintf(stderr, " %02x", received[i] & 0xff);
        _exit(5);
    }
    _exit(0);
}

constexpr uint16_t kBlockMissing = 1;
constexpr uint16_t kPrefetch = 2;
constexpr uint16_t kDestroy = 3;

TEST(incremental_server_regression, prefetch_of_the_file) {
    EXPECT_EXIT(serve_one_file(std::string(5000, 'x'), request(kPrefetch, 0, 0) + request(kDestroy, 0, 0), ""),
                testing::ExitedWithCode(0), "");
}

TEST(incremental_server_regression, prefetch_of_a_file_that_is_not_there) {
    EXPECT_EXIT(serve_one_file(std::string(5000, 'x'), request(kPrefetch, 32767, 0) + request(kDestroy, 0, 0), ""),
                testing::ExitedWithCode(0), "invalid prefetch request");
}

// Data that LZ4 cannot make smaller. The server sends a full block of it as it is, and the short block
// at the end as LZ4.
TEST(incremental_server_regression, format_of_a_block) {
    std::string contents;
    uint32_t state = 1;
    for (int i = 0; i < 5000; ++i) {
        state = state * 1103515245 + 12345;
        contents += static_cast<char>(state >> 16);
    }
    // The size of the chunk, then file 0, data, the compression, the block, the size of its data.
    const std::string first = std::string("OKAY\0\0\x10\x0a" "\0\0" "\0" "\0" "\0\0\0\0" "\x10\0", 18) +
                              contents.substr(0, 4096);
    const std::string last = std::string("OKAY\0\0\x03\x97" "\0\0" "\0" "\x01" "\0\0\0\x01" "\x03\x8d", 18);
    EXPECT_EXIT(serve_one_file(contents, request(kBlockMissing, 0, 0) + request(kDestroy, 0, 0), first),
                testing::ExitedWithCode(0), "");
    EXPECT_EXIT(serve_one_file(contents, request(kBlockMissing, 0, 1) + request(kDestroy, 0, 0), last),
                testing::ExitedWithCode(0), "");
}
