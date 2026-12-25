// Regression test for PriorityBlocksForFile. The search for the zip end record counted the comment
// length in an int16_t, which wrapped at 32768, so a file without the record was searched forever.

#include <gtest/gtest.h>

#include <signal.h>
#include <unistd.h>

#include <string>

#include <android-base/file.h>

#include "adb_io.h"
#include "client/incremental_utils.h"

TEST(incremental_utils_regression, apk_without_end_record) {
    TemporaryFile file;
    const std::string contents(100000, 'x');
    ASSERT_TRUE(WriteFdExactly(file.fd, contents.data(), contents.size()));
    EXPECT_EXIT(
            {
                alarm(10);
                _exit(incremental::PriorityBlocksForFile("x.apk", file.fd, contents.size()).empty()
                              ? 0
                              : 1);
            },
            testing::ExitedWithCode(0), "");
}
