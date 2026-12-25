// Regression test for APacketReader::add_bytes, which called itself once per packet in a block. A
// peer that merges many small packets into one block could run the stack out.

#include <gtest/gtest.h>

#include <string.h>

#include "apacket_reader.h"

TEST(apacket_reader_regression, many_packets_in_one_block) {
    constexpr size_t kPackets = 400000;
    Block block(kPackets * sizeof(amessage));
    amessage header{};
    header.command = 0x59414b4f;
    for (size_t i = 0; i < kPackets; ++i) {
        memcpy(block.data() + i * sizeof(header), &header, sizeof(header));
    }
    APacketReader reader;
    ASSERT_EQ(APacketReader::OK, reader.add_bytes(std::move(block)));
    EXPECT_EQ(kPackets, reader.get_packets().size());
}
