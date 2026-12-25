// Regression test for errno_from_wire, which looked device errno values up in the map for the other
// direction. The two only agree where the host uses the Linux numbers, so this fails on macOS and
// Windows with the original source.

#include <gtest/gtest.h>

#include <errno.h>

#include "sysdeps/errno.h"

TEST(errno_regression, wire_values_become_host_values) {
    EXPECT_EQ(ELOOP, errno_from_wire(40));
    EXPECT_EQ(ENAMETOOLONG, errno_from_wire(36));
    EXPECT_EQ(EOVERFLOW, errno_from_wire(75));
    EXPECT_EQ(ENOENT, errno_from_wire(2));
}

TEST(errno_regression, round_trip) {
    for (int error : {EACCES, EINVAL, ELOOP, ENAMETOOLONG, EOVERFLOW, EROFS, ETXTBSY}) {
        EXPECT_EQ(error, errno_from_wire(errno_to_wire(error)));
    }
}
