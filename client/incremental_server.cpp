/*
 * Copyright (C) 2020 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "sysdeps.h"
#include "incremental_server.h"

#include <inttypes.h>
#include <lz4.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <array>
#include <deque>
#include <span>
#include <string>
#include <fstream>
#include <thread>
#include <type_traits>
#include <unordered_set>

#include <android-base/strings.h>

#include "adb.h"
#include "adb_client.h"
#include "adb_io.h"
#include "adb_trace.h"
#include "adb_unique_fd.h"
#include "adb_utils.h"
#include "incremental_utils.h"
#include "types.h"

namespace incremental {

static constexpr int kHashesPerBlock = kBlockSize / kDigestSize;
static constexpr int kCompressedSizeMax = kBlockSize * 0.95;
static constexpr int8_t kTypeData = 0;
static constexpr int8_t kTypeHash = 1;
static constexpr int8_t kCompressionNone = 0;
static constexpr int8_t kCompressionLZ4 = 1;
static constexpr int kCompressBound = std::max(kBlockSize, LZ4_COMPRESSBOUND(kBlockSize));
static constexpr auto kReadBufferSize = 128 * 1024;
static constexpr int kPollTimeoutMillis = 300000;  // 5 minutes

using BlockSize = int16_t;
using FileId = int16_t;
using BlockIdx = int32_t;
using NumBlocks = int32_t;
using BlockType = int8_t;
using CompressionType = int8_t;
using RequestType = int16_t;
using ChunkHeader = int32_t;
using MagicType = uint32_t;


static constexpr MagicType INCR = 0x494e4352;  // LE INCR

static constexpr RequestType SERVING_COMPLETE = 0;
static constexpr RequestType BLOCK_MISSING = 1;
static constexpr RequestType PREFETCH = 2;
static constexpr RequestType DESTROY = 3;

static constexpr inline int64_t roundDownToBlockOffset(int64_t val) {
    return val & ~(kBlockSize - 1);
}

static constexpr inline int64_t roundUpToBlockOffset(int64_t val) {
    return roundDownToBlockOffset(val + kBlockSize - 1);
}

static constexpr inline NumBlocks numBytesToNumBlocks(int64_t bytes) {
    return roundUpToBlockOffset(bytes) / kBlockSize;
}

static constexpr inline off64_t blockIndexToOffset(BlockIdx blockIdx) {
    return static_cast<off64_t>(blockIdx) * kBlockSize;
}

// Every number on the wire is big-endian.
template <typename T>
static void putBigEndian(std::span<char> out, size_t offset, T value) {
    const auto bits = static_cast<std::make_unsigned_t<T>>(value);
    for (size_t i = 0; i < sizeof(T); ++i) {
        out[offset + i] = static_cast<char>(bits >> (8 * (sizeof(T) - 1 - i)));
    }
}

template <typename T>
static T getBigEndian(std::span<const char> in, size_t offset) {
    std::make_unsigned_t<T> bits = 0;
    for (size_t i = 0; i < sizeof(T); ++i) {
        bits = static_cast<std::make_unsigned_t<T>>((bits << 8) | static_cast<uint8_t>(in[offset + i]));
    }
    return static_cast<T>(bits);
}

// Received from device
// !Does not include magic!
struct RequestCommand {
    RequestType request_type = 0;  // 2 bytes
    FileId file_id = 0;            // 2 bytes
    BlockIdx block_idx = 0;        // 4 bytes, a number of blocks in some requests

    static constexpr size_t kSize = 8;
};

// Placed before actual data bytes of each block
struct ResponseHeader {
    FileId file_id = 0;                    // 2 bytes
    BlockType block_type = 0;              // 1 byte
    CompressionType compression_type = 0;  // 1 byte
    BlockIdx block_idx = 0;                // 4 bytes
    BlockSize block_size = 0;              // 2 bytes

    static constexpr size_t kSize = 10;

    std::array<char, kSize> toBytes() const {
        std::array<char, kSize> bytes{};
        putBigEndian(bytes, 0, file_id);
        putBigEndian(bytes, 2, block_type);
        putBigEndian(bytes, 3, compression_type);
        putBigEndian(bytes, 4, block_idx);
        putBigEndian(bytes, 8, block_size);
        return bytes;
    }
};

// Trusted: pread(2) and LZ4 take a pointer and a length, here those of the span.
__unsafe static int64_t PreadBlock(borrowed_fd fd, std::span<char> out, off64_t offset) {
    return adb_pread(fd, out.data(), out.size(), offset);
}

// The size of the compressed data in |out|, or 0 if it does not fit.
__unsafe static int CompressLz4(std::span<const char> in, std::span<char> out) {
    return LZ4_compress_default(in.data(), out.data(), in.size(), out.size());
}

// Holds streaming state for a file
class File {
  public:
    // Plain file
    File(std::string filepath, FileId id, int64_t size, unique_fd fd, int64_t tree_offset,
         unique_fd tree_fd)
        : File(std::move(filepath), id, size, tree_offset) {
        this->fd_ = std::move(fd);
        this->tree_fd_ = std::move(tree_fd);
        priority_blocks_ = PriorityBlocksForFile(this->filepath, fd_.get(), size);
    }
    int64_t ReadDataBlock(BlockIdx block_idx, std::span<char> buf) const {
        return PreadBlock(fd_, buf, blockIndexToOffset(block_idx));
    }
    int64_t ReadTreeBlock(BlockIdx block_idx, std::span<char> buf) const {
        return PreadBlock(tree_fd_, buf, tree_offset_ + blockIndexToOffset(block_idx));
    }

    const std::vector<BlockIdx>& PriorityBlocks() const ADB_LIFETIMEBOUND { return priority_blocks_; }

    bool hasTree() const { return tree_fd_.ok(); }

    // One flag per block.
    std::vector<uint8_t> sentBlocks;
    NumBlocks sentBlocksCount = 0;

    std::vector<uint8_t> sentTreeBlocks;

    std::string filepath;
    FileId id = 0;
    int64_t size = 0;

  private:
    File(std::string filepath, FileId id, int64_t size, int64_t tree_offset)
        : filepath(std::move(filepath)), id(id), size(size), tree_offset_(tree_offset) {
        sentBlocks.resize(numBytesToNumBlocks(size));
        sentTreeBlocks.resize(verity_tree_blocks_for_file(size));
    }
    unique_fd fd_;
    std::vector<BlockIdx> priority_blocks_;

    unique_fd tree_fd_;
    int64_t tree_offset_ = 0;
};

// Trusted: checked code cannot name a range that is part of a container. The CHECK keeps it inside.
__unsafe static void drop_front(std::vector<char>& bytes, size_t count) {
    CHECK_LE(count, bytes.size());
    bytes.erase(bytes.begin(), bytes.begin() + count);
}

class IncrementalServer {
  public:
    IncrementalServer(unique_fd adb_fd, unique_fd output_fd, std::vector<File> files)
        : adb_fd_(std::move(adb_fd)), output_fd_(std::move(output_fd)), files_(std::move(files)) {
        buffer_.reserve(kReadBufferSize);
        pendingBlocks_.reserve(kChunkFlushSize + 2 * kBlockSize);
        pendingBlocks_.resize(sizeof(ChunkHeader));
    }

    bool Serve();

  private:
    struct PrefetchState {
        // Index into files_.
        size_t file = 0;
        BlockIdx overallIndex = 0;
        BlockIdx overallEnd = 0;
        BlockIdx priorityIndex = 0;
        BlockIdx priorityEnd = 0;

        explicit PrefetchState(const File& f, BlockIdx start, int count)
            : file(f.id),
              overallIndex(start),
              overallEnd(std::min<BlockIdx>(start + count, f.sentBlocks.size())),
              priorityEnd(f.PriorityBlocks().size()) {}

        explicit PrefetchState(const File& f)
            : PrefetchState(f, 0, (BlockIdx)f.sentBlocks.size()) {}

        bool done() const { return overallIndex >= overallEnd && priorityIndex >= priorityEnd; }
    };

    enum class SkipResult { Found, None, Closed };
    // Finds the next request and copies it to |buffer|, unless the result is None or Closed.
    SkipResult SkipToRequest(std::span<char> buffer, bool blocking);
    std::optional<RequestCommand> ReadRequest(bool blocking);

    void erase_buffer_head(int count) { drop_front(buffer_, count); }

    enum class SendResult { Sent, Skipped, Error };
    SendResult SendDataBlock(FileId fileId, BlockIdx blockIdx, bool flush = false);

    bool SendTreeBlock(FileId fileId, int32_t fileBlockIdx, BlockIdx blockIdx);
    bool SendTreeBlocksForDataBlock(FileId fileId, BlockIdx blockIdx);

    bool SendDone();
    void RunPrefetching();

    void Send(const ResponseHeader& header, std::span<const char> data, bool flush);
    void Flush();
    using TimePoint = decltype(std::chrono::high_resolution_clock::now());
    bool ServingComplete(std::optional<TimePoint> startTime, int missesCount, int missesSent);

    unique_fd const adb_fd_;
    unique_fd const output_fd_;
    std::vector<File> files_;

    // Incoming data buffer.
    std::vector<char> buffer_;

    std::deque<PrefetchState> prefetches_;
    int compressed_ = 0, uncompressed_ = 0;
    long long sentSize_ = 0;

    static constexpr auto kChunkFlushSize = 31 * kBlockSize;

    // Space for a ChunkHeader, then the blocks to send in one chunk.
    std::vector<char> pendingBlocks_;

    // True when client notifies that all the data has been received
    bool servingComplete_ = false;
};

auto IncrementalServer::SkipToRequest(std::span<char> buffer, bool blocking) -> SkipResult {
    while (true) {
        // Looking for INCR magic.
        bool magic_found = false;
        int bcur = 0;
        int bsize = buffer_.size();
        for (bcur = 0; bcur + 4 < bsize; ++bcur) {
            MagicType magic = getBigEndian<int32_t>(buffer_, bcur);
            if (magic == INCR) {
                magic_found = true;
                break;
            }
        }

        if (bcur > 0) {
            // output the rest.
            (void)WriteFdExactly(output_fd_, std::span<const char>(buffer_).first(bcur));
            erase_buffer_head(bcur);
        }

        if (magic_found && buffer_.size() >= buffer.size() + sizeof(INCR)) {
            // fine, return
            copy_bytes(buffer, std::span<const char>(buffer_).subspan(sizeof(INCR), buffer.size()));
            erase_buffer_head(buffer.size() + sizeof(INCR));
            return SkipResult::Found;
        }

        adb_pollfd pfd = {adb_fd_.get(), POLLIN, 0};
        auto res = adb_poll(out_param(pfd), 1, blocking ? kPollTimeoutMillis : 0);

        if (res != 1) {
            auto err = errno;
            (void)WriteFdExactly(output_fd_, buffer_);
            if (res < 0) {
                DLOG(INCREMENTAL) << android::base::StringPrintf("Failed to poll: %s",
                                                                 errno_str(err).c_str());
                return SkipResult::Closed;
            }
            if (blocking) {
                fprintf(stderr, "Timed out waiting for data from device.\n");
            }
            if (blocking && servingComplete_) {
                // timeout waiting from client. Serving is complete, so quit.
                return SkipResult::Closed;
            }
            return SkipResult::None;
        }

        bsize = buffer_.size();
        buffer_.resize(kReadBufferSize);
        int r = ReadFd(adb_fd_, std::span<char>(buffer_).subspan(bsize));
        if (r > 0) {
            buffer_.resize(bsize + r);
            continue;
        }

        // Nothing was read. Remove the padding added before the read.
        buffer_.resize(bsize);
        if (r == 0) {
            DLOG(INCREMENTAL) << android::base::StringPrintf("Disconnected from fd %d. Exit",
                                                             adb_fd_.get());
        } else {
            DLOG(INCREMENTAL) << android::base::StringPrintf("Failed to read from fd %d: %d. Exit",
                                                             adb_fd_.get(), errno);
        }
        break;
    }
    // socket is closed. print remaining messages
    WriteFdExactly(output_fd_, buffer_);
    return SkipResult::Closed;
}

std::optional<RequestCommand> IncrementalServer::ReadRequest(bool blocking) {
    std::array<char, RequestCommand::kSize> commandBuf{};
    RequestCommand request;
    switch (SkipToRequest(commandBuf, blocking)) {
        case SkipResult::Closed:
            request.request_type = DESTROY;
            return request;
        case SkipResult::None:
            return std::nullopt;
        case SkipResult::Found:
            break;
    }
    request.request_type = getBigEndian<RequestType>(commandBuf, 0);
    request.file_id = getBigEndian<FileId>(commandBuf, 2);
    request.block_idx = getBigEndian<BlockIdx>(commandBuf, 4);
    return request;
}

bool IncrementalServer::SendTreeBlocksForDataBlock(const FileId fileId, const BlockIdx blockIdx) {
    if (!files_[fileId].hasTree()) {
        return true;
    }
    const int32_t data_block_count = numBytesToNumBlocks(files_[fileId].size);

    const int32_t total_nodes_count(files_[fileId].sentTreeBlocks.size());
    const int32_t leaf_nodes_count = (data_block_count + kHashesPerBlock - 1) / kHashesPerBlock;

    const int32_t leaf_nodes_offset = total_nodes_count - leaf_nodes_count;

    // Leaf level, sending only 1 block.
    const int32_t leaf_idx = leaf_nodes_offset + blockIdx / kHashesPerBlock;
    if (files_[fileId].sentTreeBlocks[leaf_idx]) {
        return true;
    }
    if (!SendTreeBlock(fileId, blockIdx, leaf_idx)) {
        return false;
    }
    files_[fileId].sentTreeBlocks[leaf_idx] = true;

    // Non-leaf, sending EVERYTHING. This should be done only once.
    if (leaf_nodes_offset == 0 || files_[fileId].sentTreeBlocks[0]) {
        return true;
    }

    for (int32_t i = 0; i < leaf_nodes_offset; ++i) {
        if (!SendTreeBlock(fileId, blockIdx, i)) {
            return false;
        }
        files_[fileId].sentTreeBlocks[i] = true;
    }
    return true;
}

bool IncrementalServer::SendTreeBlock(FileId fileId, int32_t fileBlockIdx, BlockIdx blockIdx) {
    const auto& file = files_[fileId];

    std::array<char, kBlockSize> data{};
    const int64_t bytesRead = file.ReadTreeBlock(blockIdx, data);
    if (bytesRead <= 0) {
        fprintf(stderr, "Failed to get data for %s.idsig at blockIdx=%d.\n", file.filepath.c_str(),
                blockIdx);
        return false;
    }

    ResponseHeader header;
    header.compression_type = kCompressionNone;
    header.block_type = kTypeHash;
    header.file_id = fileId;
    header.block_size = int16_t(bytesRead);
    header.block_idx = blockIdx;

    Send(header, std::span<const char>(data).first(bytesRead), /*flush=*/false);

    return true;
}

auto IncrementalServer::SendDataBlock(FileId fileId, BlockIdx blockIdx, bool flush) -> SendResult {
    if (blockIdx >= static_cast<long>(files_[fileId].sentBlocks.size())) {
        // may happen as we schedule some extra blocks for reported page misses
        DLOG(INCREMENTAL) << android::base::StringPrintf("Skipped reading file %s at block %" PRId32
                                                         " (past end).",
                                                         files_[fileId].filepath.c_str(), blockIdx);
        return SendResult::Skipped;
    }
    if (files_[fileId].sentBlocks[blockIdx]) {
        return SendResult::Skipped;
    }

    if (!SendTreeBlocksForDataBlock(fileId, blockIdx)) {
        return SendResult::Error;
    }

    File& file = files_[fileId];
    std::array<char, kBlockSize> raw{};
    const int64_t bytesRead = file.ReadDataBlock(blockIdx, raw);
    if (bytesRead < 0) {
        fprintf(stderr, "Failed to get data for %s at blockIdx=%d (%d).\n", file.filepath.c_str(), blockIdx,
                errno);
        return SendResult::Error;
    }

    std::span<const char> data = std::span<const char>(raw).first(bytesRead);
    std::array<char, kCompressBound> compressed{};
    const int compressedSize = CompressLz4(data, compressed);
    ResponseHeader header;
    if (compressedSize > 0 && compressedSize < kCompressedSizeMax) {
        ++compressed_;
        header.compression_type = kCompressionLZ4;
        data = std::span<const char>(compressed).first(compressedSize);
    } else {
        ++uncompressed_;
        header.compression_type = kCompressionNone;
    }

    header.block_type = kTypeData;
    header.file_id = fileId;
    header.block_size = static_cast<BlockSize>(data.size());
    header.block_idx = blockIdx;

    file.sentBlocks[blockIdx] = true;
    file.sentBlocksCount += 1;
    Send(header, data, flush);

    return SendResult::Sent;
}

bool IncrementalServer::SendDone() {
    ResponseHeader header;
    header.file_id = -1;
    Send(header, {}, true);
    return true;
}

void IncrementalServer::RunPrefetching() {
    constexpr auto kPrefetchBlocksPerIteration = 128;

    int blocksToSend = kPrefetchBlocksPerIteration;
    while (!prefetches_.empty() && blocksToSend > 0) {
        // A copy, put back below: SendDataBlock could change prefetches_ as far as the checker knows.
        PrefetchState prefetch = prefetches_.front();
        prefetches_.pop_front();
        const FileId fileId = static_cast<FileId>(prefetch.file);
        for (auto& i = prefetch.priorityIndex; blocksToSend > 0 && i < prefetch.priorityEnd; ++i) {
            const BlockIdx block = files_[prefetch.file].PriorityBlocks()[i];
            if (auto res = SendDataBlock(fileId, block); res == SendResult::Sent) {
                --blocksToSend;
            } else if (res == SendResult::Error) {
                fprintf(stderr, "Failed to send priority block %" PRId32 "\n", i);
            }
        }
        for (auto& i = prefetch.overallIndex; blocksToSend > 0 && i < prefetch.overallEnd; ++i) {
            if (auto res = SendDataBlock(fileId, i); res == SendResult::Sent) {
                --blocksToSend;
            } else if (res == SendResult::Error) {
                fprintf(stderr, "Failed to send block %" PRId32 "\n", i);
            }
        }
        if (!prefetch.done()) {
            prefetches_.push_front(prefetch);
        }

    }
}

void IncrementalServer::Send(const ResponseHeader& header, std::span<const char> data,
                             bool flush) {
    for (char c : header.toBytes()) pendingBlocks_.push_back(c);
    const size_t offset = pendingBlocks_.size();
    pendingBlocks_.resize(offset + data.size());
    copy_bytes(std::span<char>(pendingBlocks_).subspan(offset), data);
    if (flush || pendingBlocks_.size() > kChunkFlushSize) {
        Flush();
    }
}

void IncrementalServer::Flush() {
    const size_t dataBytes = pendingBlocks_.size() - sizeof(ChunkHeader);
    if (dataBytes == 0) {
        return;
    }

    putBigEndian(pendingBlocks_, 0, static_cast<ChunkHeader>(dataBytes));
    if (!WriteFdExactly(adb_fd_, pendingBlocks_)) {
        fprintf(stderr, "Failed to write %d bytes\n", int(pendingBlocks_.size()));
    }
    sentSize_ += pendingBlocks_.size();
    pendingBlocks_.resize(sizeof(ChunkHeader));
}

bool IncrementalServer::ServingComplete(std::optional<TimePoint> startTime, int missesCount,
                                        int missesSent) {
    servingComplete_ = true;
    using namespace std::chrono;
    auto endTime = high_resolution_clock::now();
    DLOG(INCREMENTAL) << android::base::StringPrintf(
            "Streaming completed.\n"
            "Misses: %d, of those unique: %d; sent compressed: %d, uncompressed: "
            "%d, mb: %.3f\n"
            "Total time taken: %.3fms",
            missesCount, missesSent, compressed_, uncompressed_, sentSize_ / 1024.0 / 1024.0,
            duration_cast<microseconds>(endTime - (startTime ? *startTime : endTime)).count() /
                    1000.0);
    return true;
}

bool IncrementalServer::Serve() {
    // Initial handshake to verify connection is still alive
    if (!SendOkay(adb_fd_)) {
        fprintf(stderr, "Connection is dead. Abort.\n");
        return false;
    }

    std::unordered_set<FileId> prefetchedFiles;
    bool doneSent = false;
    int missesCount = 0;
    int missesSent = 0;

    using namespace std::chrono;
    std::optional<TimePoint> startTime;

    while (true) {
        if (!doneSent && prefetches_.empty() &&
            std::all_of(files_.begin(), files_.end(), [](const File& f) {
                return f.sentBlocksCount == NumBlocks(f.sentBlocks.size());
            })) {
            fprintf(stderr, "All files should be loaded. Notifying the device.\n");
            SendDone();
            doneSent = true;
        }

        const bool blocking = prefetches_.empty();
        if (blocking) {
            // We've no idea how long the blocking call is, so let's flush whatever is still unsent.
            Flush();
        }
        auto request = ReadRequest(blocking);

        if (!startTime) {
            startTime = high_resolution_clock::now();
        }

        if (request) {
            FileId fileId = request->file_id;
            BlockIdx blockIdx = request->block_idx;

            switch (request->request_type) {
                case DESTROY: {
                    // Stop everything.
                    return true;
                }
                case SERVING_COMPLETE: {
                    // Not stopping the server here.
                    ServingComplete(startTime, missesCount, missesSent);
                    break;
                }
                case BLOCK_MISSING: {
                    ++missesCount;
                    // Sends one single block ASAP.
                    if (fileId < 0 || fileId >= (FileId)files_.size() || blockIdx < 0 ||
                        blockIdx >= (BlockIdx)files_[fileId].sentBlocks.size()) {
                        fprintf(stderr,
                                "Received invalid data request for file_id %" PRId16
                                " block_idx %" PRId32 ".\n",
                                fileId, blockIdx);
                        break;
                    }

                    if (ADB_TRACE_IS_ON(INCREMENTAL, android::base::DEBUG)) {
                        auto& file = files_[fileId];
                        const std::vector<BlockIdx>& priority = file.PriorityBlocks();
                        int position = -1;
                        for (size_t i = 0; i < priority.size() && position == -1; ++i) {
                            if (priority[i] == blockIdx) position = int(i);
                        }
                        DLOG(INCREMENTAL) << android::base::StringPrintf(
                                "\tMISSING BLOCK: reading file %d block %04d (in priority: %d of "
                                "%d)",
                                (int)fileId, (int)blockIdx,
                                position, int(priority.size()));
                    }

                    if (auto res = SendDataBlock(fileId, blockIdx, true);
                        res == SendResult::Error) {
                        fprintf(stderr, "Failed to send block %" PRId32 ".\n", blockIdx);
                    } else if (res == SendResult::Sent) {
                        ++missesSent;
                        // Make sure we send more pages from this place onward, in case if the OS is
                        // reading a bigger block.
                        prefetches_.emplace_front(files_[fileId], blockIdx + 1, 7);
                    }
                    break;
                }
                case PREFETCH: {
                    // Start prefetching for a file
                    if (fileId < 0 || fileId >= (FileId)files_.size()) {
                        fprintf(stderr,
                                "Received invalid prefetch request for file_id %" PRId16 "\n",
                                fileId);
                        break;
                    }
                    if (!prefetchedFiles.insert(fileId).second) {
                        fprintf(stderr,
                                "Received duplicate prefetch request for file_id %" PRId16 "\n",
                                fileId);
                        break;
                    }
                    DLOG(INCREMENTAL) << android::base::StringPrintf(
                            "Received prefetch request for file_id %" PRId16 ".", fileId);
                    prefetches_.emplace_back(files_[fileId]);
                    break;
                }
                default:
                    fprintf(stderr, "Invalid request %" PRId16 ",%" PRId16 ",%" PRId32 ".\n",
                            request->request_type, fileId, blockIdx);
                    break;
            }
        }

        RunPrefetching();
    }
}

__unsafe static std::pair<unique_fd, int64_t> open_fd(const char* filepath) {
    struct stat st;
    if (stat(filepath, &st)) {
        error_exit("inc-server: failed to stat input file '%s'.", filepath);
    }

    unique_fd fd(adb_open(filepath, O_RDONLY));
    if (fd < 0) {
        error_exit("inc-server: failed to open file '%s'.", filepath);
    }

    return {std::move(fd), st.st_size};
}

__unsafe static std::pair<unique_fd, int64_t> open_signature(int64_t file_size, const char* filepath) {
    std::string signature_file(filepath);
    signature_file += IDSIG;

    unique_fd fd(adb_open(signature_file.c_str(), O_RDONLY));
    if (fd < 0) {
        DLOG(INCREMENTAL) << android::base::StringPrintf("No signature file found for '%s'('%s')",
                                                         filepath, signature_file.c_str());
        return {};
    }

    std::string error;
    auto res = skip_id_sig_headers(fd, &error);
    if (!res.has_value()) {
        DLOG(INCREMENTAL) << android::base::StringPrintf("Invalid signature file '%s': %s",
                                                         filepath, error.c_str());
        return {};
    }

    auto [tree_offset, tree_size] = std::move(res.value());
    if (auto expected = verity_tree_size_for_file(file_size); tree_size != expected) {
        error_exit("Verity tree size mismatch in signature file: %s [was %lld, expected %lld].\n",
                   signature_file.c_str(), (long long)tree_size, (long long)expected);
    }

    int32_t data_block_count = numBytesToNumBlocks(file_size);
    int32_t leaf_nodes_count = (data_block_count + kHashesPerBlock - 1) / kHashesPerBlock;
    DLOG(INCREMENTAL) << android::base::StringPrintf(
            "Verity tree loaded: %s, tree size: %d (%d blocks, %d leafs)", signature_file.c_str(),
            int(tree_size), int(numBytesToNumBlocks(tree_size)), int(leaf_nodes_count));

    return {std::move(fd), tree_offset};
}

bool serve(int connection_fd, int output_fd, int argc, const char** argv) {
    auto connection_ufd = unique_fd(connection_fd);
    auto output_ufd = unique_fd(output_fd);

    std::vector<File> files;
    files.reserve(argc);
    for (int i = 0; i < argc; ++i) {
        auto filepath = argv[i];

        auto [file_fd, file_size] = open_fd(filepath);
        auto [sign_fd, sign_offset] = open_signature(file_size, filepath);

        files.emplace_back(filepath, i, file_size, std::move(file_fd), sign_offset,
                           std::move(sign_fd));
    }

    IncrementalServer server(std::move(connection_ufd), std::move(output_ufd), std::move(files));
    printf("Serving...\n");
    fclose(stdin);
    fclose(stdout);
    return server.Serve();
}

}  // namespace incremental
