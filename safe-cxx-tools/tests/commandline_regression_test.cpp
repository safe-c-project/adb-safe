// Regression test for ProtoBinaryToText, which reads messages from a device. strtoull took a sign in
// the four hex digits of the size, so "-001" was a size close to 2^64 and std::string threw.

#include <gtest/gtest.h>

#include <string>

#include "app_processes.pb.h"
#include "client/commandline.h"

TEST(commandline_regression, negative_message_size) {
    std::string out;
    std::string err;
    ProtoBinaryToText<adb::proto::AppProcesses> converter("message", &out, &err);
    const std::string bytes = "-001-001";
    EXPECT_FALSE(converter.OnStdoutReceived(bytes.data(), bytes.size()));
    EXPECT_EQ(out, "");
}
