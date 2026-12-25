// Regression tests for bugs fixed on this branch in adb_io.cpp. Each fails on the original source.

#include <gtest/gtest.h>

#include <string>

#include "adb_io.h"
#include "adb_unique_fd.h"
#include "sysdeps.h"

static bool ReadFrom(const std::string& bytes, std::string* out, std::string* error) {
    int sv[2];
    EXPECT_EQ(0, adb_socketpair(sv));
    unique_fd in(sv[0]), peer(sv[1]);
    EXPECT_TRUE(WriteFdExactly(peer.get(), bytes));
    peer.reset();
    return ReadProtocolString(in.get(), out, error);
}

// strtoul reads "-001" as ULONG_MAX, and resizing a string to that throws, which ends the process.
TEST(io_regression, protocol_string_negative_length) {
    std::string s, error;
    EXPECT_FALSE(ReadFrom("-001x", &s, &error));
    EXPECT_NE(std::string::npos, error.find("protocol fault")) << error;
}

TEST(io_regression, protocol_string_length_not_hex) {
    for (const char* bad : {"0x01a", "+001a", " 001a", "zzzza"}) {
        std::string s, error;
        EXPECT_FALSE(ReadFrom(bad, &s, &error)) << bad;
    }
}

TEST(io_regression, protocol_string_upper_and_lower_hex) {
    std::string s, error;
    ASSERT_TRUE(ReadFrom("000Aabcdefghij", &s, &error)) << error;
    EXPECT_EQ("abcdefghij", s);
    ASSERT_TRUE(ReadFrom("000babcdefghijk", &s, &error)) << error;
    EXPECT_EQ("abcdefghijk", s);
}
