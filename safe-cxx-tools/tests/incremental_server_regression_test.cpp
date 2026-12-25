// Regression test for IncrementalServer::Serve. A prefetch request names a file by index, and the
// index came from the device without an upper bound check, so the server read past its file list.

#include <gtest/gtest.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

// In a child process: serve() closes stdin and stdout.
static void serve_one_file(const std::string& requests) {
    TemporaryFile file;
    std::string contents(10000, 'x');
    if (!WriteFdExactly(file.fd, contents.data(), contents.size())) _exit(2);
    int connection[2];
    int output[2];
    if (adb_socketpair(connection) != 0 || adb_socketpair(output) != 0) _exit(3);
    if (!WriteFdExactly(connection[0], requests.data(), requests.size())) _exit(4);
    const char* argv[] = {file.path};
    _exit(incremental::serve(connection[1], output[1], 1, argv) ? 0 : 1);
}

constexpr uint16_t kPrefetch = 2;
constexpr uint16_t kDestroy = 3;

TEST(incremental_server_regression, prefetch_of_the_file) {
    EXPECT_EXIT(serve_one_file(request(kPrefetch, 0, 0) + request(kDestroy, 0, 0)),
                testing::ExitedWithCode(0), "");
}

TEST(incremental_server_regression, prefetch_of_a_file_that_is_not_there) {
    EXPECT_EXIT(serve_one_file(request(kPrefetch, 32767, 0) + request(kDestroy, 0, 0)),
                testing::ExitedWithCode(0), "invalid prefetch request");
}
