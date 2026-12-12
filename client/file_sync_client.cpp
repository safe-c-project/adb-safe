/*
 * Copyright (C) 2007 The Android Open Source Project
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

#include "client/file_sync_client.h"

#include <dirent.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#include <array>
#include <chrono>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <type_traits>
#include <variant>
#include <vector>

#include "sysdeps.h"

#include "adb.h"
#include "adb_client.h"
#include "adb_io.h"
#include "adb_utils.h"
#include "compression_utils.h"
#include "file_sync_protocol.h"
#include "line_printer.h"
#include "sysdeps/errno.h"
#include "sysdeps/stat.h"

#include "client/commandline.h"
#include "client/file_sync_wire.h"

#include <android-base/file.h>
#include <android-base/strings.h>
#include <android-base/stringprintf.h>

#ifndef __SAFE_CXX__
#define __unsafe
#endif

using namespace std::literals;

#if defined(_WIN32)
static constexpr bool kBackslashIsSeparator = true;
#else
static constexpr bool kBackslashIsSeparator = false;
#endif

// Trusted adapters: each wraps one C or POSIX call that takes a raw pointer, a C string or an
// out pointer, so everything below them is checked.

// strerror returns a pointer into a static buffer.
__unsafe static std::string errno_str(int error) {
    return strerror(error);
}

// The public entry points take argv strings.
__unsafe static std::string from_c(const char* s) {
    return s;
}

__unsafe static std::vector<std::string> from_c(const std::vector<const char*>& v) {
    return std::vector<std::string>(v.begin(), v.end());
}

__unsafe static bool local_stat(const std::string& path, struct stat& st) {
    return stat(path.c_str(), &st) != -1;
}

__unsafe static bool local_lstat(const std::string& path, struct stat& st) {
    return lstat(path.c_str(), &st) != -1;
}

// The checker refuses the implicit assignment of a C struct, so this keeps FinishStat's memset.
__unsafe static void clear_stat(struct stat& st) {
    memset(&st, 0, sizeof(st));
}

__unsafe static ssize_t read_link(const std::string& path, std::span<char> buf) {
    return readlink(path.c_str(), buf.data(), buf.size());
}

// Names in a local directory, in readdir order; no value if it cannot be opened (errno set).
__unsafe static std::optional<std::vector<std::string>> list_local_dir(const std::string& path) {
    std::unique_ptr<DIR, int (*)(DIR*)> dir(opendir(path.c_str()), closedir);
    if (!dir) return std::nullopt;
    std::vector<std::string> names;
    while (dirent* de = readdir(dir.get())) {
        names.push_back(de->d_name);
    }
    return names;
}

__unsafe static bool read_file(const std::string& path, std::string& out) {
    return android::base::ReadFileToString(path, &out, true);
}

__unsafe static int set_time_and_mode(const std::string& lpath, time_t time, unsigned int mode) {
    struct utimbuf times = { time, time };
    int r1 = utime(lpath.c_str(), &times);

    /* use umask for permissions */
    mode_t mask = umask(0000);
    umask(mask);
    int r2 = chmod(lpath.c_str(), mode & ~mask);

    return r1 ? r1 : r2;
}

__unsafe static int read_some(borrowed_fd fd, std::span<char> buf) {
    return adb_read(fd, buf.data(), buf.size());
}

__unsafe static bool read_exact(borrowed_fd fd, std::span<char> buf) {
    return ReadFdExactly(fd, buf.data(), buf.size());
}

__unsafe static bool write_exact(borrowed_fd fd, std::span<const char> buf) {
    return WriteFdExactly(fd, buf.data(), buf.size());
}

// Returns adb_poll's result for "is fd readable right now".
__unsafe static int poll_readable_now(borrowed_fd fd) {
    adb_pollfd pfd = {.fd = fd.get(), .events = POLLIN};
    return adb_poll(&pfd, 1, 0);
}

// Block has no span accessor.
__unsafe static std::span<const char> block_bytes(const Block& b [[clang::lifetimebound]]) {
    return std::span<const char>(b.data(), b.size());
}

__unsafe static void mkdir_via_shell(const std::string& cmd) {
    // Dispatch the command, ignoring failure (since the directory might already exist).
    SilentStandardStreamsCallbackInterface cb;
    send_shell_command(cmd, false, &cb);
}

[[noreturn]] __unsafe static void exit_now() {
    _exit(1);
}

struct SyncFeatures {
    bool stat2 = false;
    bool ls2 = false;
    bool sendrecv2 = false;
    bool sendrecv2_brotli = false;
    bool sendrecv2_lz4 = false;
    bool sendrecv2_zstd = false;
    bool sendrecv2_dry_run_send = false;
    bool fixed_push_mkdir = false;
    bool shell2 = false;
};

// The feature names are C string globals; adb_get_feature_set's result is a static that is
// never freed.
__unsafe static std::optional<SyncFeatures> query_features(std::string& error) {
    auto&& features = adb_get_feature_set(&error);
    if (!features) return std::nullopt;
    SyncFeatures f;
    f.stat2 = CanUseFeature(*features, kFeatureStat2);
    f.ls2 = CanUseFeature(*features, kFeatureLs2);
    f.sendrecv2 = CanUseFeature(*features, kFeatureSendRecv2);
    f.sendrecv2_brotli = CanUseFeature(*features, kFeatureSendRecv2Brotli);
    f.sendrecv2_lz4 = CanUseFeature(*features, kFeatureSendRecv2LZ4);
    f.sendrecv2_zstd = CanUseFeature(*features, kFeatureSendRecv2Zstd);
    f.sendrecv2_dry_run_send = CanUseFeature(*features, kFeatureSendRecv2DryRunSend);
    f.fixed_push_mkdir = CanUseFeature(*features, kFeatureFixedPushMkdir);
    f.shell2 = CanUseFeature(*features, kFeatureShell2);
    return f;
}

__unsafe static int connect_sync(std::string& error) {
    return adb_connect("sync:", &error);
}

// The codecs are reached through a base pointer into a variant, and a decoder keeps a span of
// its output buffer, so both live in trusted wrappers that own all of it.
class __unsafe SyncEncoder {
  public:
    __unsafe explicit SyncEncoder(CompressionType compression) : output_(0) {
        switch (compression) {
            case CompressionType::None:
                encoder_ = &storage_.emplace<NullEncoder>(SYNC_DATA_MAX);
                break;

            case CompressionType::Brotli:
                encoder_ = &storage_.emplace<BrotliEncoder>(SYNC_DATA_MAX);
                break;

            case CompressionType::LZ4:
                encoder_ = &storage_.emplace<LZ4Encoder>(SYNC_DATA_MAX);
                break;

            case CompressionType::Zstd:
                encoder_ = &storage_.emplace<ZstdEncoder>(SYNC_DATA_MAX);
                break;

            case CompressionType::Any:
                LOG(FATAL) << "unexpected CompressionType::Any";
        }
    }
    SyncEncoder(const SyncEncoder&) = delete;
    SyncEncoder& operator=(const SyncEncoder&) = delete;
    SyncEncoder(SyncEncoder&&) = delete;
    SyncEncoder& operator=(SyncEncoder&&) = delete;

    // Reads up to SYNC_DATA_MAX bytes of fd into the encoder, or finishes it at EOF. Returns
    // adb_read's result.
    __unsafe int ReadInput(borrowed_fd fd) {
        Block input(SYNC_DATA_MAX);
        int r = adb_read(fd, input.data(), input.size());
        if (r == 0) {
            encoder_->Finish();
        } else if (r > 0) {
            input.resize(r);
            encoder_->Append(std::move(input));
        }
        return r;
    }
    // The bytes it produces are output() until the next call.
    __unsafe EncodeResult Encode() {
        output_ = Block(size_t{0});  // Block() is refused even here; Block(0) is the same empty block
        return encoder_->Encode(&output_);
    }
    __unsafe std::span<const char> output() const { return block_bytes(output_); }

  private:
    std::variant<std::monostate, NullEncoder, BrotliEncoder, LZ4Encoder, ZstdEncoder> storage_;
    Encoder* encoder_ = nullptr;
    Block output_;
};

class __unsafe SyncDecoder {
  public:
    __unsafe explicit SyncDecoder(CompressionType compression) : buffer_(SYNC_DATA_MAX) {
        std::span buffer_span(buffer_.data(), buffer_.size());
        switch (compression) {
            case CompressionType::None:
                decoder_ = &storage_.emplace<NullDecoder>(buffer_span);
                break;

            case CompressionType::Brotli:
                decoder_ = &storage_.emplace<BrotliDecoder>(buffer_span);
                break;

            case CompressionType::LZ4:
                decoder_ = &storage_.emplace<LZ4Decoder>(buffer_span);
                break;

            case CompressionType::Zstd:
                decoder_ = &storage_.emplace<ZstdDecoder>(buffer_span);
                break;

            case CompressionType::Any:
                LOG(FATAL) << "unexpected CompressionType::Any";
        }
    }
    SyncDecoder(const SyncDecoder&) = delete;
    SyncDecoder& operator=(const SyncDecoder&) = delete;
    SyncDecoder(SyncDecoder&&) = delete;
    SyncDecoder& operator=(SyncDecoder&&) = delete;

    // Reads `size` bytes of fd into the decoder.
    __unsafe bool ReadInput(borrowed_fd fd, size_t size) {
        Block block(size);
        if (!ReadFdExactly(fd, block.data(), size)) return false;
        decoder_->Append(std::move(block));
        return true;
    }
    __unsafe bool Finish() { return decoder_->Finish(); }
    // The bytes it produces are output() until the next call.
    __unsafe DecodeResult Decode() { return decoder_->Decode(&output_); }
    __unsafe std::span<const char> output() const { return output_; }

  private:
    Block buffer_;
    std::variant<std::monostate, NullDecoder, BrotliDecoder, LZ4Decoder, ZstdDecoder> storage_;
    Decoder* decoder_ = nullptr;
    std::span<char> output_;
};

// printf-style messages. C varargs are refused even in trusted code, so the format goes to
// StringPrintf from a template; the static_assert keeps what reaches it to what %d/%s/%zu take.
template <typename... Args>
__unsafe static std::string format(const char* fmt, Args... args) {
    static_assert(((std::is_arithmetic_v<Args> || std::is_same_v<Args, const char*>) && ...),
                  "format arguments must be numbers or C strings");
    if constexpr (sizeof...(Args) == 0) {
        return android::base::StringPrintf("%s", fmt);
    } else {
        return android::base::StringPrintf(fmt, args...);
    }
}

static void ensure_trailing_separators(std::string& local_path, std::string& remote_path) {
    if (!adb_is_separator(local_path.back())) {
        local_path.push_back(OS_PATH_SEPARATOR);
    }
    if (remote_path.back() != '/') {
        remote_path.push_back('/');
    }
}

static bool should_pull_file(mode_t mode) {
    return S_ISREG(mode) || S_ISBLK(mode) || S_ISCHR(mode);
}

static bool should_push_file(mode_t mode) {
    return S_ISREG(mode) || S_ISLNK(mode);
}

struct copyinfo {
    std::string lpath;
    std::string rpath;
    int64_t time = 0;
    uint32_t mode = 0;
    uint64_t size = 0;
    bool skip = false;

    copyinfo(const std::string& local_path,
             const std::string& remote_path,
             const std::string& name,
             unsigned int mode)
            : lpath(local_path), rpath(remote_path), mode(mode) {
        ensure_trailing_separators(lpath, rpath);
        lpath.append(name);
        rpath.append(name);
        if (S_ISDIR(mode)) {
            ensure_trailing_separators(lpath, rpath);
        }
    }
};

// One directory entry from the device. The listing used to go to a callback as it was read;
// checked lambdas cannot capture a mutable reference, so it is collected instead.
struct LsEntry {
    unsigned mode = 0;
    uint64_t size = 0;
    uint64_t time = 0;
    std::string name;
};

enum class TransferDirection {
    push,
    pull,
};

struct TransferLedger {
    std::chrono::steady_clock::time_point start_time;
    uint64_t files_transferred = 0;
    uint64_t files_skipped = 0;
    uint64_t bytes_transferred = 0;
    uint64_t bytes_expected = 0;
    bool expect_multiple_files = false;

  private:
    std::string last_progress_str;
    std::chrono::steady_clock::time_point last_progress_time;

  public:
    TransferLedger() {
        Reset();
    }

    bool operator==(const TransferLedger& other) const {
        return files_transferred == other.files_transferred &&
               files_skipped == other.files_skipped && bytes_transferred == other.bytes_transferred;
    }

    bool operator!=(const TransferLedger& other) const {
        return !(*this == other);
    }

    void Reset() {
        start_time = std::chrono::steady_clock::now();
        files_transferred = 0;
        files_skipped = 0;
        bytes_transferred = 0;
        bytes_expected = 0;
        last_progress_str.clear();
        last_progress_time = {};
    }

    std::string TransferRate() {
        if (bytes_transferred == 0) return "";

        std::chrono::duration<double> duration;
        duration = std::chrono::steady_clock::now() - start_time;

        double s = duration.count();
        if (s == 0) {
            return "";
        }
        double rate = (static_cast<double>(bytes_transferred) / s) / (1024 * 1024);
        return android::base::StringPrintf(" %.1f MB/s (%" PRIu64 " bytes in %.3fs)", rate,
                                           bytes_transferred, s);
    }

    void ReportProgress(LinePrinter& lp, const std::string& file, uint64_t file_copied_bytes,
                        uint64_t file_total_bytes) {
        static constexpr auto kProgressReportInterval = 100ms;

        auto now = std::chrono::steady_clock::now();
        if (now < last_progress_time + kProgressReportInterval) {
            return;
        }
        std::string overall_percentage_str = "?";
        if (bytes_expected != 0 && bytes_transferred <= bytes_expected) {
            int overall_percentage = static_cast<int>(bytes_transferred * 100 / bytes_expected);
            // If we're pulling symbolic links, we'll pull the target of the link rather than
            // just create a local link, and that will cause us to go over 100%.
            if (overall_percentage <= 100) {
                overall_percentage_str = std::to_string(overall_percentage) + "%";
            }
        }

        std::string output;
        if (file_copied_bytes > file_total_bytes || file_total_bytes == 0) {
            // This case can happen if we're racing against something that wrote to the file
            // between our stat and our read, or if we're reading a magic file that lies about
            // its size. Just show how much we've copied.
            output = android::base::StringPrintf("[%4s] %s: %" PRId64 "/?",
                                                 overall_percentage_str.c_str(), file.c_str(),
                                                 file_copied_bytes);
        } else {
            // If we're transferring multiple files, we want to know how far through the current
            // file we are, as well as the overall percentage.
            if (expect_multiple_files) {
                int file_percentage = static_cast<int>(file_copied_bytes * 100 / file_total_bytes);
                output = android::base::StringPrintf("[%4s] %s: %d%%",
                                                     overall_percentage_str.c_str(), file.c_str(),
                                                     file_percentage);
            } else {
                output = android::base::StringPrintf("[%4s] %s", overall_percentage_str.c_str(),
                                                     file.c_str());
            }
        }
        if (output != last_progress_str) {
            lp.Print(output, LinePrinter::LineType::INFO);
            last_progress_str = std::move(output);
            last_progress_time = now;
        }
    }

    void ReportTransferRate(LinePrinter& lp, const std::string& name, TransferDirection direction) {
        std::string direction_str = (direction == TransferDirection::push) ? "pushed" : "pulled";
        std::stringstream ss;
        if (!name.empty()) {
            std::string display_name = name;
            if (const char* out = getenv("ANDROID_PRODUCT_OUT")) {
                std::string prefix = out;
                if (display_name.starts_with(prefix)) display_name.erase(0, prefix.size());
            }
            ss << display_name << ": ";
        }
        ss << files_transferred << " file" << ((files_transferred == 1) ? "" : "s") << " "
           << direction_str << ", " << files_skipped << " skipped.";
        ss << TransferRate();

        lp.Print(ss.str(), LinePrinter::LineType::INFO);
        lp.KeepInfoLine();
    }
};

class SyncConnection {
  public:
    SyncConnection() : acknowledgement_buffer_(sizeof(sync_status) + SYNC_DATA_MAX) {
        max = SYNC_DATA_MAX; // TODO: decide at runtime.

        std::string error;
        std::optional<SyncFeatures> features = query_features(error);
        if (!features) {
            Error("failed to get feature set: %s", error.c_str());
        } else {
            features_ = *features;
            std::string error;
            fd.reset(connect_sync(error));
            if (fd < 0) {
                Error("connect failed: %s", error.c_str());
            }
        }
    }

    ~SyncConnection() {
        if (!IsValid()) return;

        if (SendQuit()) {
            // We sent a quit command, so the server should be doing orderly
            // shutdown soon. But if we encountered an error while we were using
            // the connection, the server might still be sending data (before
            // doing orderly shutdown), in which case we won't wait for all of
            // the data nor the coming orderly shutdown. In the common success
            // case, this will wait for the server to do orderly shutdown.
            ReadOrderlyShutdown(fd);
        }

        line_printer_.KeepInfoLine();
    }

    bool HaveSendRecv2() const { return features_.sendrecv2; }
    bool HaveSendRecv2Brotli() const { return features_.sendrecv2_brotli; }
    bool HaveSendRecv2LZ4() const { return features_.sendrecv2_lz4; }
    bool HaveSendRecv2Zstd() const { return features_.sendrecv2_zstd; }
    bool HaveSendRecv2DryRunSend() const { return features_.sendrecv2_dry_run_send; }
    bool HaveFixedPushMkdir() const { return features_.fixed_push_mkdir; }
    bool HaveShell2() const { return features_.shell2; }

    // Resolve a compression type which might be CompressionType::Any to a specific compression
    // algorithm.
    CompressionType ResolveCompressionType(CompressionType compression) const {
        if (compression == CompressionType::Any) {
            if (HaveSendRecv2Zstd()) {
                return CompressionType::Zstd;
            } else if (HaveSendRecv2LZ4()) {
                return CompressionType::LZ4;
            } else if (HaveSendRecv2Brotli()) {
                return CompressionType::Brotli;
            }
            return CompressionType::None;
        }
        return compression;
    }

    bool IsValid() { return fd >= 0; }

    void SetQuiet(bool quiet) {
        line_printer_.quiet_ = quiet;
    }

    void NewTransfer() {
        current_ledger_.Reset();
    }

    void RecordBytesTransferred(size_t bytes) {
        current_ledger_.bytes_transferred += bytes;
        global_ledger_.bytes_transferred += bytes;
    }

    void RecordFileSent(std::string from, std::string to) {
        RecordFilesTransferred(1);
        deferred_acknowledgements_.emplace_back(std::move(from), std::move(to));
    }

    void RecordFilesTransferred(size_t files) {
        current_ledger_.files_transferred += files;
        global_ledger_.files_transferred += files;
    }

    void RecordFilesSkipped(size_t files) {
        current_ledger_.files_skipped += files;
        global_ledger_.files_skipped += files;
    }

    void ReportProgress(const std::string& file, uint64_t file_copied_bytes,
                        uint64_t file_total_bytes) {
        current_ledger_.ReportProgress(line_printer_, file, file_copied_bytes, file_total_bytes);
    }

    void ReportTransferRate(const std::string& file, TransferDirection direction) {
        current_ledger_.ReportTransferRate(line_printer_, file, direction);
    }

    void ReportOverallTransferRate(TransferDirection direction) {
        if (current_ledger_ != global_ledger_) {
            global_ledger_.ReportTransferRate(line_printer_, "", direction);
        }
    }

    bool SendRequest(int id, const std::string& path) {
        if (path.length() > 1024) {
            Error("SendRequest failed: path too long: %zu", path.length());
            errno = ENAMETOOLONG;
            return false;
        }

        // Sending header and payload in a single write makes a noticeable
        // difference to "adb sync" performance.
        std::vector<char> buf;
        buf.reserve(sizeof(SyncRequest) + path.length());
        sync_wire::put_u32(buf, id);
        sync_wire::put_u32(buf, path.length());
        sync_wire::put_bytes(buf, path);
        return write_exact(fd, buf);
    }

    bool SendSend2(const std::string& path, mode_t mode, CompressionType compression,
                   bool dry_run) {
        if (path.length() > 1024) {
            Error("SendRequest failed: path too long: %zu", path.length());
            errno = ENAMETOOLONG;
            return false;
        }

        uint32_t flags = 0;
        switch (compression) {
            case CompressionType::None:
                break;

            case CompressionType::Brotli:
                flags = kSyncFlagBrotli;
                break;

            case CompressionType::LZ4:
                flags = kSyncFlagLZ4;
                break;

            case CompressionType::Zstd:
                flags = kSyncFlagZstd;
                break;

            case CompressionType::Any:
                LOG(FATAL) << "unexpected CompressionType::Any";
        }

        if (dry_run) {
            flags |= kSyncFlagDryRun;
        }

        // SyncRequest, the path, then sync_send_v2.
        std::vector<char> buf;
        buf.reserve(sizeof(SyncRequest) + path.length() + sizeof(sync_send_v2));
        sync_wire::put_u32(buf, ID_SEND_V2);
        sync_wire::put_u32(buf, path.length());
        sync_wire::put_bytes(buf, path);
        sync_wire::put_u32(buf, ID_SEND_V2);
        sync_wire::put_u32(buf, mode);
        sync_wire::put_u32(buf, flags);

        return write_exact(fd, buf);
    }

    bool SendRecv2(const std::string& path, CompressionType compression) {
        if (path.length() > 1024) {
            Error("SendRequest failed: path too long: %zu", path.length());
            errno = ENAMETOOLONG;
            return false;
        }

        uint32_t flags = 0;
        switch (compression) {
            case CompressionType::None:
                break;

            case CompressionType::Brotli:
                flags |= kSyncFlagBrotli;
                break;

            case CompressionType::LZ4:
                flags |= kSyncFlagLZ4;
                break;

            case CompressionType::Zstd:
                flags |= kSyncFlagZstd;
                break;

            case CompressionType::Any:
                LOG(FATAL) << "unexpected CompressionType::Any";
        }

        // SyncRequest, the path, then sync_recv_v2.
        std::vector<char> buf;
        buf.reserve(sizeof(SyncRequest) + path.length() + sizeof(sync_recv_v2));
        sync_wire::put_u32(buf, ID_RECV_V2);
        sync_wire::put_u32(buf, path.length());
        sync_wire::put_bytes(buf, path);
        sync_wire::put_u32(buf, ID_RECV_V2);
        sync_wire::put_u32(buf, flags);

        return write_exact(fd, buf);
    }

    bool SendStat(const std::string& path) {
        if (!features_.stat2) {
            errno = ENOTSUP;
            return false;
        }
        return SendRequest(ID_STAT_V2, path);
    }

    bool SendLstat(const std::string& path) {
        if (features_.stat2) {
            return SendRequest(ID_LSTAT_V2, path);
        } else {
            return SendRequest(ID_LSTAT_V1, path);
        }
    }

    bool FinishStat(struct stat& st) {
        clear_stat(st);
        if (features_.stat2) {
            std::array<char, sizeof(sync_stat_v2)> raw{};
            if (!read_exact(fd, raw)) {
                PLOG(FATAL) << "protocol fault: failed to read stat response";
            }
            sync_wire::StatV2 msg = sync_wire::parse_stat_v2(raw);

            if (msg.id != ID_LSTAT_V2 && msg.id != ID_STAT_V2) {
                PLOG(FATAL) << "protocol fault: stat response has wrong message id: " << msg.id;
            }

            if (msg.error != 0) {
                errno = errno_from_wire(msg.error);
                return false;
            }

            st.st_dev = msg.dev;
            st.st_ino = msg.ino;
            st.st_mode = msg.mode;
            st.st_nlink = msg.nlink;
            st.st_uid = msg.uid;
            st.st_gid = msg.gid;
            st.st_size = msg.size;
            st.st_atime = msg.atime;
            st.st_mtime = msg.mtime;
            st.st_ctime = msg.ctime;
            return true;
        } else {
            std::array<char, sizeof(sync_stat_v1)> raw{};
            if (!read_exact(fd, raw)) {
                PLOG(FATAL) << "protocol fault: failed to read stat response";
            }
            sync_wire::StatV1 msg = sync_wire::parse_stat_v1(raw);

            if (msg.id != ID_LSTAT_V1) {
                LOG(FATAL) << "protocol fault: stat response has wrong message id: " << msg.id;
            }

            if (msg.mode == 0 && msg.size == 0 && msg.mtime == 0) {
                // There's no way for us to know what the error was.
                errno = ENOPROTOOPT;
                return false;
            }

            st.st_mode = msg.mode;
            st.st_size = msg.size;
            st.st_ctime = msg.mtime;
            st.st_mtime = msg.mtime;
        }

        return true;
    }

    bool SendLs(const std::string& path) {
        return SendRequest(features_.ls2 ? ID_LIST_V2 : ID_LIST_V1, path);
    }

  private:
    template <bool v2>
    static bool FinishLsImpl(borrowed_fd fd, std::vector<LsEntry>& entries) {
        constexpr size_t dent_size = v2 ? sizeof(sync_dent_v2) : sizeof(sync_dent_v1);

        while (true) {
            std::array<char, dent_size> raw{};
            if (!read_exact(fd, raw)) return false;
            sync_wire::Dent dent = v2 ? sync_wire::parse_dent_v2(raw) : sync_wire::parse_dent_v1(raw);

            uint32_t expected_id = v2 ? ID_DENT_V2 : ID_DENT_V1;
            if (dent.id == ID_DONE) return true;
            if (dent.id != expected_id) return false;

            // Maximum length of a file name excluding null terminator (NAME_MAX) on Linux is 255.
            std::array<char, 256> buf{};
            size_t len = dent.namelen;
            if (len > 255) return false;

            std::span<char> name_bytes = std::span<char>(buf).first(len);
            if (!read_exact(fd, name_bytes)) return false;
            // Address the unlikely scenario wherein a
            // compromised device/service might be able to
            // traverse across directories on the host. Let's
            // shut that door!
            std::optional<std::string> name = sync_wire::dent_name(name_bytes, kBackslashIsSeparator);
            if (!name) {
                return false;
            }
            LsEntry e;
            e.mode = dent.mode;
            e.size = dent.size;
            e.time = dent.mtime;
            e.name = std::move(*name);
            entries.push_back(std::move(e));
        }
    }

  public:
    // Appends the entries read to `entries`, also those before a failure.
    bool FinishLs(std::vector<LsEntry>& entries) {
        if (features_.ls2) {
            return FinishLsImpl<true>(this->fd, entries);
        } else {
            return FinishLsImpl<false>(this->fd, entries);
        }
    }

    // Sending header, payload, and footer in a single write makes a huge
    // difference to "adb sync" performance.
    bool SendSmallFile(const std::string& path, mode_t mode, const std::string& lpath,
                       const std::string& rpath, unsigned mtime, std::span<const char> data,
                       bool dry_run) {
        if (dry_run) {
            // We need to use send v2 for dry run.
            return SendLargeFile(path, mode, lpath, rpath, mtime, CompressionType::None, dry_run);
        }

        std::string path_and_mode = android::base::StringPrintf("%s,%d", path.c_str(), mode);
        if (path_and_mode.length() > 1024) {
            Error("SendSmallFile failed: path too long: %zu", path_and_mode.length());
            errno = ENAMETOOLONG;
            return false;
        }

        std::vector<char> buf;
        buf.reserve(sizeof(SyncRequest) + path_and_mode.length() + sizeof(SyncRequest) +
                    data.size() + sizeof(SyncRequest));

        sync_wire::put_u32(buf, ID_SEND_V1);
        sync_wire::put_u32(buf, path_and_mode.length());
        sync_wire::put_bytes(buf, path_and_mode);

        sync_wire::put_u32(buf, ID_DATA);
        sync_wire::put_u32(buf, data.size());
        sync_wire::put_bytes(buf, data);

        sync_wire::put_u32(buf, ID_DONE);
        sync_wire::put_u32(buf, mtime);

        WriteOrDie(lpath, rpath, buf);

        RecordFileSent(lpath, rpath);
        RecordBytesTransferred(data.size());
        ReportProgress(rpath, data.size(), data.size());
        return true;
    }

    bool SendLargeFile(const std::string& path, mode_t mode, const std::string& lpath,
                       const std::string& rpath, unsigned mtime, CompressionType compression,
                       bool dry_run) {
        if (dry_run && !HaveSendRecv2DryRunSend()) {
            Error("dry-run not supported by the device");
            return false;
        }

        if (!HaveSendRecv2()) {
            return SendLargeFileLegacy(path, mode, lpath, rpath, mtime);
        }

        compression = ResolveCompressionType(compression);

        if (!SendSend2(path, mode, compression, dry_run)) {
            Error("failed to send ID_SEND_V2 message '%s': %s", path.c_str(),
                  errno_str(errno).c_str());
            return false;
        }

        struct stat st{};
        if (!local_stat(lpath, st)) {
            Error("cannot stat '%s': %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }

        uint64_t total_size = st.st_size;
        uint64_t bytes_copied = 0;

        unique_fd lfd(adb_open(lpath.c_str(), O_RDONLY | O_CLOEXEC));
        if (lfd < 0) {
            Error("opening '%s' locally failed: %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }

        // A sync_data header followed by up to SYNC_DATA_MAX bytes.
        std::vector<char> sbuf(sizeof(SyncRequest) + SYNC_DATA_MAX);
        sync_wire::set_u32(sbuf, 0, ID_DATA);

        SyncEncoder encoder(compression);

        bool sending = true;
        while (sending) {
            int r = encoder.ReadInput(lfd);
            if (r < 0) {
                Error("reading '%s' locally failed: %s", lpath.c_str(), errno_str(errno).c_str());
                return false;
            }

            if (r > 0) {
                RecordBytesTransferred(r);
                bytes_copied += r;
                ReportProgress(rpath, bytes_copied, total_size);
            }

            while (true) {
                EncodeResult result = encoder.Encode();
                if (result == EncodeResult::Error) {
                    Error("compressing '%s' locally failed", lpath.c_str());
                    return false;
                }

                std::span<const char> out = encoder.output();
                if (!out.empty()) {
                    sync_wire::set_u32(sbuf, 4, out.size());
                    for (size_t i = 0; i < out.size(); ++i) {
                        sbuf[sizeof(SyncRequest) + i] = out[i];
                    }
                    WriteOrDie(lpath, rpath,
                               std::span<const char>(sbuf).first(sizeof(SyncRequest) + out.size()));
                }

                if (result == EncodeResult::Done) {
                    sending = false;
                    break;
                } else if (result == EncodeResult::NeedInput) {
                    break;
                } else if (result == EncodeResult::MoreOutput) {
                    continue;
                }
            }
        }

        std::vector<char> done;
        sync_wire::put_u32(done, ID_DONE);
        sync_wire::put_u32(done, mtime);
        RecordFileSent(lpath, rpath);
        return WriteOrDie(lpath, rpath, done);
    }

    bool SendLargeFileLegacy(const std::string& path, mode_t mode, const std::string& lpath,
                             const std::string& rpath, unsigned mtime) {
        std::string path_and_mode = android::base::StringPrintf("%s,%d", path.c_str(), mode);
        if (!SendRequest(ID_SEND_V1, path_and_mode)) {
            Error("failed to send ID_SEND_V1 message '%s': %s", path_and_mode.c_str(),
                  errno_str(errno).c_str());
            return false;
        }

        struct stat st{};
        if (!local_stat(lpath, st)) {
            Error("cannot stat '%s': %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }

        uint64_t total_size = st.st_size;
        uint64_t bytes_copied = 0;

        unique_fd lfd(adb_open(lpath.c_str(), O_RDONLY | O_CLOEXEC));
        if (lfd < 0) {
            Error("opening '%s' locally failed: %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }

        // A sync_data header followed by up to SYNC_DATA_MAX bytes.
        std::vector<char> sbuf(sizeof(SyncRequest) + SYNC_DATA_MAX);
        sync_wire::set_u32(sbuf, 0, ID_DATA);

        while (true) {
            int bytes_read = read_some(lfd, std::span<char>(sbuf).subspan(sizeof(SyncRequest), max));
            if (bytes_read == -1) {
                Error("reading '%s' locally failed: %s", lpath.c_str(), errno_str(errno).c_str());
                return false;
            } else if (bytes_read == 0) {
                break;
            }

            sync_wire::set_u32(sbuf, 4, bytes_read);
            WriteOrDie(lpath, rpath,
                       std::span<const char>(sbuf).first(sizeof(SyncRequest) + bytes_read));

            RecordBytesTransferred(bytes_read);
            bytes_copied += bytes_read;
            ReportProgress(rpath, bytes_copied, total_size);
        }

        std::vector<char> done;
        sync_wire::put_u32(done, ID_DONE);
        sync_wire::put_u32(done, mtime);
        RecordFileSent(lpath, rpath);
        return WriteOrDie(lpath, rpath, done);
    }

    // `msg` is the header just read; its size is the length of the reason that follows.
    bool ReportCopyFailure(const std::string& from, const std::string& to,
                           sync_wire::Header msg) {
        // The length comes from the device: bound it as ReadAcknowledgements does.
        if (msg.size > SYNC_DATA_MAX) {
            Error("failed to copy '%s' to '%s'; too-long failure reason from daemon: %" PRIu32,
                  from.c_str(), to.c_str(), msg.size);
            return false;
        }
        std::string reason(msg.size, '\0');
        if (!read_exact(fd, reason)) {
            Error("failed to copy '%s' to '%s'; failed to read reason (!): %s", from.c_str(),
                  to.c_str(), errno_str(errno).c_str());
            return false;
        }
        Error("failed to copy '%s' to '%s': remote %s", from.c_str(), to.c_str(), reason.c_str());
        return false;
    }

    void CopyDone() { deferred_acknowledgements_.pop_front(); }

    void ReportDeferredCopyFailure(const std::string& msg) {
        std::pair<std::string, std::string> entry = std::move(deferred_acknowledgements_.front());
        deferred_acknowledgements_.pop_front();
        Error("failed to copy '%s' to '%s': remote %s", entry.first.c_str(), entry.second.c_str(),
              msg.c_str());
    }

    bool ReadAcknowledgements(bool read_all = false) {
        // We need to read enough such that adbd's intermediate socket's write buffer can't be
        // full. The default buffer on Linux is 212992 bytes, but there's 576 bytes of bookkeeping
        // overhead per write. The worst case scenario is a continuous string of failures, since
        // each logical packet is divided into two writes. If our packet size if conservatively 512
        // bytes long, this leaves us with space for 128 responses.
        constexpr size_t max_deferred_acks = 128;
        while (!deferred_acknowledgements_.empty()) {
            bool should_block = read_all || deferred_acknowledgements_.size() >= max_deferred_acks;

            switch (ReadAcknowledgementUntil(sizeof(sync_status), should_block)) {
                case ReadStatus::TryLater:
                    return true;
                case ReadStatus::Failure:
                    return false;
                case ReadStatus::Success:
                    break;
            }

            sync_wire::Header hdr = sync_wire::parse_header(acknowledgement_buffer_);
            if (hdr.id == ID_OKAY) {
                acknowledgement_length_ = 0;
                if (hdr.size != 0) {
                    Error("received ID_OKAY with msg_len (%" PRIu32 " != 0", hdr.size);
                    return false;
                }
                CopyDone();
                continue;
            } else if (hdr.id != ID_FAIL) {
                Error("unexpected response from daemon: id = %#" PRIx32, hdr.id);
                return false;
            } else if (hdr.size > SYNC_DATA_MAX) {
                Error("too-long message length from daemon: msglen = %" PRIu32, hdr.size);
                return false;
            }

            switch (ReadAcknowledgementUntil(sizeof(sync_status) + hdr.size, should_block)) {
                case ReadStatus::TryLater:
                    return true;
                case ReadStatus::Failure:
                    return false;
                case ReadStatus::Success:
                    break;
            }

            std::string msg;
            for (size_t i = sizeof(sync_status); i < acknowledgement_length_; ++i) {
                msg.push_back(acknowledgement_buffer_[i]);
            }
            ReportDeferredCopyFailure(msg);
            acknowledgement_length_ = 0;
            return false;
        }

        return true;
    }

    template <typename... Args>
    void Printf(const char* fmt, Args... args) {
        line_printer_.Print(format(fmt, args...), LinePrinter::INFO);
    }

    template <typename... Args>
    void Println(const char* fmt, Args... args) {
        line_printer_.Print(format(fmt, args...), LinePrinter::INFO);
        line_printer_.KeepInfoLine();
    }

    template <typename... Args>
    void Error(const char* fmt, Args... args) {
        line_printer_.Print("adb: error: " + format(fmt, args...), LinePrinter::ERROR);
    }

    template <typename... Args>
    void Warning(const char* fmt, Args... args) {
        line_printer_.Print("adb: warning: " + format(fmt, args...), LinePrinter::WARNING);
    }

    void ComputeExpectedTotalBytes(const std::vector<copyinfo>& file_list) {
        current_ledger_.bytes_expected = 0;
        for (const copyinfo& ci : file_list) {
            // Unfortunately, this doesn't work for symbolic links, because we'll copy the
            // target of the link rather than just creating a link. (But ci.size is the link size.)
            if (!ci.skip) current_ledger_.bytes_expected += ci.size;
        }
        current_ledger_.expect_multiple_files = true;
    }

    void SetExpectedTotalBytes(uint64_t expected_total_bytes) {
        current_ledger_.bytes_expected = expected_total_bytes;
        current_ledger_.expect_multiple_files = false;
    }

    // TODO: add a char[max] buffer here, to replace syncsendbuf...
    unique_fd fd;
    size_t max = 0;

  private:
    enum class ReadStatus {
        Success,
        Failure,
        TryLater,
    };

    // Read until the acknowledgement buffer has at least `amount` bytes in it (or there is
    // an I/O error, or the socket has no data ready to read).
    ReadStatus ReadAcknowledgementUntil(size_t amount, bool should_block) {
        while (acknowledgement_length_ < amount) {
            // The fd is blocking, so if we want to avoid blocking in this function, we must
            // poll first to verify that some data is available before trying to read it.
            if (!should_block) {
                ssize_t rc = poll_readable_now(fd);
                if (rc == 0) {
                    return ReadStatus::TryLater;
                }
            }
            const size_t bytes_left = amount - acknowledgement_length_;
            ssize_t rc = read_some(
                    fd, std::span<char>(acknowledgement_buffer_)
                                .subspan(acknowledgement_length_, bytes_left));
            if (rc <= 0) {
                std::string why = rc < 0 ? errno_str(errno) : "EOF";
                Error("failed to read copy response: %s", why.c_str());
                return ReadStatus::Failure;
            }
            acknowledgement_length_ += rc;
            if (!should_block && acknowledgement_length_ < amount) {
                return ReadStatus::TryLater;
            }
        }
        return ReadStatus::Success;
    }

    std::deque<std::pair<std::string, std::string>> deferred_acknowledgements_;
    // Holds acknowledgement_length_ bytes of a partly read sync_status and its message.
    std::vector<char> acknowledgement_buffer_;
    size_t acknowledgement_length_ = 0;
    SyncFeatures features_;

    TransferLedger global_ledger_;
    TransferLedger current_ledger_;
    LinePrinter line_printer_;

    bool SendQuit() {
        return SendRequest(ID_QUIT, ""); // TODO: add a SendResponse?
    }

    bool WriteOrDie(const std::string& from, const std::string& to, std::span<const char> data) {
        if (!write_exact(fd, data)) {
            if (errno == ECONNRESET) {
                // Assume adbd told us why it was closing the connection, and
                // try to read failure reason from adbd.
                std::array<char, sizeof(sync_status)> raw{};
                if (!read_exact(fd, raw)) {
                    Error("failed to copy '%s' to '%s': no response: %s", from.c_str(), to.c_str(),
                          errno_str(errno).c_str());
                } else {
                    sync_wire::Header msg = sync_wire::parse_header(raw);
                    if (msg.id != ID_FAIL) {
                        Error("failed to copy '%s' to '%s': not ID_FAIL: %d", from.c_str(),
                              to.c_str(), static_cast<int>(msg.id));
                    } else {
                        ReportCopyFailure(from, to, msg);
                    }
                }
            } else {
                Error("%zu-byte write failed: %s", data.size(), errno_str(errno).c_str());
            }
            exit_now();
        }
        return true;
    }
};

static bool sync_ls(SyncConnection& sc, const std::string& path, std::vector<LsEntry>& entries) {
    return sc.SendLs(path) && sc.FinishLs(entries);
}

static bool sync_stat(SyncConnection& sc, const std::string& path, struct stat& st) {
    return sc.SendStat(path) && sc.FinishStat(st);
}

static bool sync_lstat(SyncConnection& sc, const std::string& path, struct stat& st) {
    return sc.SendLstat(path) && sc.FinishStat(st);
}

static bool sync_stat_fallback(SyncConnection& sc, const std::string& path, struct stat& st) {
    if (sync_stat(sc, path, st)) {
        return true;
    }

    if (errno != ENOTSUP) {
        return false;
    }

    // Try to emulate the parts we can when talking to older adbds.
    bool lstat_result = sync_lstat(sc, path, st);
    if (!lstat_result) {
        return false;
    }

    if (S_ISLNK(st.st_mode)) {
        // If the target is a symlink, figure out whether it's a file or a directory.
        // Also, zero out the st_size field, since no one actually cares what the path length is.
        st.st_size = 0;
        std::string dir_path = path;
        dir_path.push_back('/');
        struct stat tmp_st{};

        st.st_mode &= ~S_IFMT;
        if (sync_lstat(sc, dir_path, tmp_st)) {
            st.st_mode |= S_IFDIR;
        } else {
            st.st_mode |= S_IFREG;
        }
    }
    return true;
}

static bool sync_send(SyncConnection& sc, const std::string& lpath, const std::string& rpath,
                      unsigned mtime, mode_t mode, bool sync, CompressionType compression,
                      bool dry_run) {
    if (sync) {
        struct stat st{};
        if (sync_lstat(sc, rpath, st)) {
            if (st.st_mtime == static_cast<time_t>(mtime)) {
                sc.RecordFilesSkipped(1);
                return true;
            }
        }
    }

    if (S_ISLNK(mode)) {
#if !defined(_WIN32)
        std::array<char, PATH_MAX> buf{};
        ssize_t data_length = read_link(lpath, std::span<char>(buf).first(PATH_MAX - 1));
        if (data_length == -1) {
            sc.Error("readlink '%s' failed: %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }
        buf[data_length++] = '\0';

        if (!sc.SendSmallFile(rpath, mode, lpath, rpath, mtime,
                              std::span<const char>(buf).first(data_length), dry_run)) {
            return false;
        }
        return sc.ReadAcknowledgements(sync);
#endif
    }

    struct stat st{};
    if (!local_stat(lpath, st)) {
        sc.Error("failed to stat local file '%s': %s", lpath.c_str(), errno_str(errno).c_str());
        return false;
    }
    if (st.st_size < SYNC_DATA_MAX) {
        std::string data;
        if (!read_file(lpath, data)) {
            sc.Error("failed to read all of '%s': %s", lpath.c_str(), errno_str(errno).c_str());
            return false;
        }
        if (!sc.SendSmallFile(rpath, mode, lpath, rpath, mtime, data, dry_run)) {
            return false;
        }
    } else {
        if (!sc.SendLargeFile(rpath, mode, lpath, rpath, mtime, compression, dry_run)) {
            return false;
        }
    }
    return sc.ReadAcknowledgements(sync);
}

// `name` is what progress lines show: the caller's name for the file, or rpath.
static bool sync_recv_v1(SyncConnection& sc, const std::string& rpath, const std::string& lpath,
                         const std::string& name, uint64_t expected_size) {
    if (!sc.SendRequest(ID_RECV_V1, rpath)) return false;

    adb_unlink(lpath.c_str());
    unique_fd lfd(adb_creat(lpath.c_str(), 0644));
    if (lfd < 0) {
        sc.Error("cannot create '%s': %s", lpath.c_str(), errno_str(errno).c_str());
        return false;
    }

    uint64_t bytes_copied = 0;
    std::array<char, SYNC_DATA_MAX> buffer{};
    while (true) {
        std::array<char, sizeof(sync_data)> raw{};
        if (!read_exact(sc.fd, raw)) {
            adb_unlink(lpath.c_str());
            return false;
        }
        sync_wire::Header msg = sync_wire::parse_header(raw);

        if (msg.id == ID_DONE) break;

        if (msg.id != ID_DATA) {
            adb_unlink(lpath.c_str());
            sc.ReportCopyFailure(rpath, lpath, msg);
            return false;
        }

        if (msg.size > sc.max) {
            sc.Error("msg.data.size too large: %u (max %zu)", msg.size, sc.max);
            adb_unlink(lpath.c_str());
            return false;
        }

        std::span<char> data = std::span<char>(buffer).first(msg.size);
        if (!read_exact(sc.fd, data)) {
            adb_unlink(lpath.c_str());
            return false;
        }

        if (!write_exact(lfd, data)) {
            sc.Error("cannot write '%s': %s", lpath.c_str(), errno_str(errno).c_str());
            adb_unlink(lpath.c_str());
            return false;
        }

        bytes_copied += msg.size;

        sc.RecordBytesTransferred(msg.size);
        sc.ReportProgress(name, bytes_copied, expected_size);
    }

    sc.RecordFilesTransferred(1);
    return true;
}

static bool sync_recv_v2(SyncConnection& sc, const std::string& rpath, const std::string& lpath,
                         const std::string& name, uint64_t expected_size,
                         CompressionType compression) {
    compression = sc.ResolveCompressionType(compression);

    if (!sc.SendRecv2(rpath, compression)) return false;

    adb_unlink(lpath.c_str());
    unique_fd lfd(adb_creat(lpath.c_str(), 0644));
    if (lfd < 0) {
        sc.Error("cannot create '%s': %s", lpath.c_str(), errno_str(errno).c_str());
        return false;
    }

    uint64_t bytes_copied = 0;

    SyncDecoder decoder(compression);
    bool done = false;

    while (true) {
        std::array<char, sizeof(sync_data)> raw{};
        if (!read_exact(sc.fd, raw)) {
            adb_unlink(lpath.c_str());
            return false;
        }
        sync_wire::Header msg = sync_wire::parse_header(raw);

        if (msg.id == ID_DONE) {
            done = true;
            if (!decoder.Finish()) {
                sc.Error("unexpected ID_DONE");
                return false;
            }
        } else if (msg.id != ID_DATA) {
            adb_unlink(lpath.c_str());
            sc.ReportCopyFailure(rpath, lpath, msg);
            return false;
        } else {
            if (msg.size > sc.max) {
                sc.Error("msg.data.size too large: %u (max %zu)", msg.size, sc.max);
                adb_unlink(lpath.c_str());
                return false;
            }

            if (!decoder.ReadInput(sc.fd, msg.size)) {
                adb_unlink(lpath.c_str());
                return false;
            }
        }

        while (true) {
            DecodeResult result = decoder.Decode();

            if (result == DecodeResult::Error) {
                sc.Error("decompress failed");
                adb_unlink(lpath.c_str());
                return false;
            }

            std::span<const char> output = decoder.output();
            if (!output.empty()) {
                if (!write_exact(lfd, output)) {
                    sc.Error("cannot write '%s': %s", lpath.c_str(), errno_str(errno).c_str());
                    adb_unlink(lpath.c_str());
                    return false;
                }
            }

            bytes_copied += output.size();
            sc.RecordBytesTransferred(output.size());
            sc.ReportProgress(name, bytes_copied, expected_size);

            if (result == DecodeResult::NeedInput) {
                // After ID_DONE no input will come: the device sent a truncated stream. Reading
                // another header would wait forever (and a second ID_DONE aborts in Finish).
                if (done) {
                    sc.Error("decompress failed: stream ended before ID_DONE");
                    adb_unlink(lpath.c_str());
                    return false;
                }
                break;
            } else if (result == DecodeResult::MoreOutput) {
                continue;
            } else if (result == DecodeResult::Done) {
                sc.RecordFilesTransferred(1);
                return true;
            } else {
                LOG(FATAL) << "invalid DecodeResult: " << static_cast<int>(result);
            }
        }
    }
}

static bool sync_recv(SyncConnection& sc, const std::string& rpath, const std::string& lpath,
                      const std::string& name, uint64_t expected_size,
                      CompressionType compression) {
    if (sc.HaveSendRecv2()) {
        return sync_recv_v2(sc, rpath, lpath, name, expected_size, compression);
    } else {
        return sync_recv_v1(sc, rpath, lpath, name, expected_size);
    }
}

bool do_sync_ls(const char* path_in) {
    SyncConnection sc;
    if (!sc.IsValid()) return false;

    std::vector<LsEntry> entries;
    bool ok = sync_ls(sc, from_c(path_in), entries);
    for (const LsEntry& e : entries) {
        printf("%08x %08" PRIx64 " %08" PRIx64 " %s\n", e.mode, e.size, e.time, e.name.c_str());
    }
    return ok;
}

static bool IsDotOrDotDot(const std::string& name) {
    return name == "." || name == "..";
}

static bool local_build_list(SyncConnection& sc, std::vector<copyinfo>& file_list,
                             std::vector<std::string>& directory_list, const std::string& lpath,
                             const std::string& rpath) {
    std::vector<copyinfo> dirlist;
    std::optional<std::vector<std::string>> names = list_local_dir(lpath);
    if (!names) {
        sc.Error("cannot open '%s': %s", lpath.c_str(), errno_str(errno).c_str());
        return false;
    }

    for (const std::string& name : *names) {
        if (IsDotOrDotDot(name)) {
            continue;
        }

        std::string stat_path = lpath + name;

        struct stat st{};
        if (!local_lstat(stat_path, st)) {
            sc.Error("cannot lstat '%s': %s", stat_path.c_str(),
                     errno_str(errno).c_str());
            continue;
        }

        copyinfo ci(lpath, rpath, name, st.st_mode);
        if (S_ISDIR(st.st_mode)) {
            dirlist.push_back(ci);
        } else {
            if (!should_push_file(st.st_mode)) {
                sc.Warning("skipping special file '%s' (mode = 0o%o)", lpath.c_str(), st.st_mode);
                ci.skip = true;
            }
            ci.time = st.st_mtime;
            ci.size = st.st_size;
            file_list.push_back(ci);
        }
    }

    for (const copyinfo& ci : dirlist) {
        directory_list.push_back(ci.rpath);
        local_build_list(sc, file_list, directory_list, ci.lpath, ci.rpath);
    }

    return true;
}

// dirname("//foo") returns "//", so we can't do the obvious `path == "/"`.
static bool is_root_dir(std::string_view path) {
    for (char c : path) {
        if (c != '/') {
            return false;
        }
    }
    return true;
}

static bool copy_local_dir_remote(SyncConnection& sc, std::string lpath, std::string rpath,
                                  bool check_timestamps, bool list_only,
                                  CompressionType compression, bool dry_run) {
    sc.NewTransfer();

    // Make sure that both directory paths end in a slash.
    // Both paths are known to be nonempty, so we don't need to check.
    ensure_trailing_separators(lpath, rpath);

    // Recursively build the list of files to copy.
    std::vector<copyinfo> file_list;
    std::vector<std::string> directory_list;

    for (std::string path = rpath; !is_root_dir(path); path = android::base::Dirname(path)) {
        directory_list.push_back(path);
    }
    std::reverse(directory_list.begin(), directory_list.end());

    int skipped = 0;
    if (!local_build_list(sc, file_list, directory_list, lpath, rpath)) {
        return false;
    }

    // b/110953234:
    // P shipped with a bug that causes directory creation as a side-effect of a push to fail.
    // Work around this by explicitly doing a mkdir via shell.
    //
    // Devices that don't support shell_v2 are unhappy if we try to send a too-long packet to them,
    // but they're not affected by this bug, so only apply the workaround if we have shell_v2.
    //
    // TODO(b/25457350): We don't preserve permissions on directories.
    // TODO: Find all of the leaves and `mkdir -p` them instead?
    if (!sc.HaveFixedPushMkdir() && sc.HaveShell2()) {
        std::string cmd = "mkdir";
        for (const auto& dir : directory_list) {
            std::string escaped_path = escape_arg(dir);
            if (escaped_path.size() > 16384) {
                // Somewhat arbitrarily limit that probably won't ever happen.
                sc.Error("path too long: %s", escaped_path.c_str());
                return false;
            }

            // The maximum should be 64kiB, but that's not including other stuff that gets tacked
            // onto the command line, so let's be a bit conservative.
            if (cmd.size() + escaped_path.size() > 32768) {
                mkdir_via_shell(cmd);
                cmd = "mkdir";
            }
            cmd += " ";
            cmd += escaped_path;
        }

        if (cmd != "mkdir") {
            mkdir_via_shell(cmd);
        }
    }

    if (check_timestamps) {
        for (const copyinfo& ci : file_list) {
            if (!sc.SendLstat(ci.rpath)) {
                sc.Error("failed to send lstat");
                return false;
            }
        }
        for (copyinfo& ci : file_list) {
            struct stat st{};
            if (sc.FinishStat(st)) {
                if (st.st_size == static_cast<off_t>(ci.size) && st.st_mtime == ci.time) {
                    ci.skip = true;
                }
            }
        }
    }

    sc.ComputeExpectedTotalBytes(file_list);

    for (const copyinfo& ci : file_list) {
        if (!ci.skip) {
            if (list_only) {
                sc.Println("would push: %s -> %s", ci.lpath.c_str(), ci.rpath.c_str());
            } else {
                if (!sync_send(sc, ci.lpath, ci.rpath, ci.time, ci.mode, false, compression,
                               dry_run)) {
                    return false;
                }
            }
        } else {
            skipped++;
        }
    }

    sc.RecordFilesSkipped(skipped);
    bool success = sc.ReadAcknowledgements(true);
    sc.ReportTransferRate(lpath, TransferDirection::push);
    return success;
}

bool do_sync_push(const std::vector<const char*>& srcs_in, const char* dst_in, bool sync,
                  CompressionType compression, bool dry_run, bool quiet) {
    SyncConnection sc;
    if (!sc.IsValid()) return false;
    sc.SetQuiet(quiet);

    std::vector<std::string> srcs = from_c(srcs_in);
    std::string dst = from_c(dst_in);
    // An empty destination ("$UNSET_VAR") would become "/" in ensure_trailing_separators.
    if (dst.empty()) {
        sc.Error("destination path is empty");
        return false;
    }

    bool success = true;
    bool dst_exists;
    bool dst_isdir;

    struct stat st{};
    if (sync_stat_fallback(sc, dst, st)) {
        dst_exists = true;
        dst_isdir = S_ISDIR(st.st_mode);
    } else {
        if (errno == ENOENT || errno == ENOPROTOOPT) {
            dst_exists = false;
            dst_isdir = false;
        } else {
            sc.Error("stat failed when trying to push to %s: %s", dst.c_str(),
                     errno_str(errno).c_str());
            return false;
        }
    }

    if (!dst_isdir) {
        if (srcs.size() > 1) {
            sc.Error("target '%s' is not a directory", dst.c_str());
            return false;
        } else {
            // A path that ends with a slash doesn't have to be a directory if
            // it doesn't exist yet.
            if (!dst.empty() && dst.back() == '/' && dst_exists) {
                sc.Error("failed to access '%s': Not a directory", dst.c_str());
                return false;
            }
        }
    }

    for (const std::string& src_path : srcs) {
        std::string dst_path = dst;
        struct stat st{};
        if (!local_stat(src_path, st)) {
            sc.Error("cannot stat '%s': %s", src_path.c_str(), errno_str(errno).c_str());
            success = false;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            std::string dst_dir = dst;

            // If the destination path existed originally, the source directory
            // should be copied as a child of the destination.
            if (dst_exists) {
                if (!dst_isdir) {
                    sc.Error("target '%s' is not a directory", dst.c_str());
                    return false;
                }
                // dst is a POSIX path, so we don't want to use the sysdeps
                // helpers here.
                if (dst_dir.back() != '/') {
                    dst_dir.push_back('/');
                }
                dst_dir.append(android::base::Basename(src_path));
            }

            success &=
                    copy_local_dir_remote(sc, src_path, dst_dir, sync, false, compression, dry_run);
            continue;
        } else if (!should_push_file(st.st_mode)) {
            sc.Warning("skipping special file '%s' (mode = 0o%o)", src_path.c_str(), st.st_mode);
            continue;
        }

        if (dst_isdir) {
            // If we're copying a local file to a remote directory,
            // we really want to copy to remote_dir + "/" + local_filename.
            if (dst_path.back() != '/') {
                dst_path.push_back('/');
            }
            dst_path += android::base::Basename(src_path);
        }

        sc.NewTransfer();
        sc.SetExpectedTotalBytes(st.st_size);
        success &= sync_send(sc, src_path, dst_path, st.st_mtime, st.st_mode, sync, compression,
                             dry_run);
        sc.ReportTransferRate(src_path, TransferDirection::push);
    }

    success &= sc.ReadAcknowledgements(true);
    sc.ReportOverallTransferRate(TransferDirection::push);
    return success;
}

static bool remote_build_list(SyncConnection& sc, std::vector<copyinfo>& file_list,
                              const std::string& rpath, const std::string& lpath) {
    std::vector<copyinfo> dirlist;
    std::vector<copyinfo> linklist;

    // Add an entry for the current directory to ensure it gets created before pulling its contents.
    copyinfo ci(android::base::Dirname(lpath), android::base::Dirname(rpath),
                android::base::Basename(lpath), S_IFDIR);
    file_list.push_back(ci);

    // Put the files/dirs in rpath on the lists.
    std::vector<LsEntry> entries;
    bool listed = sync_ls(sc, rpath, entries);

    for (const LsEntry& e : entries) {
        // An empty name (or one that starts with NUL) names rpath itself: as a directory it
        // would be listed again forever.
        if (e.name.empty() || IsDotOrDotDot(e.name)) {
            continue;
        }

        copyinfo ci(lpath, rpath, e.name, e.mode);
        if (S_ISDIR(e.mode)) {
            dirlist.push_back(ci);
        } else if (S_ISLNK(e.mode)) {
            linklist.push_back(ci);
        } else {
            if (!should_pull_file(ci.mode)) {
                sc.Warning("skipping special file '%s' (mode = 0o%o)", ci.rpath.c_str(), ci.mode);
                ci.skip = true;
            }
            ci.time = e.time;
            ci.size = e.size;
            file_list.push_back(ci);
        }
    }

    if (!listed) {
        return false;
    }

    // Check each symlink we found to see whether it's a file or directory.
    for (copyinfo& link_ci : linklist) {
        struct stat st{};
        if (!sync_stat_fallback(sc, link_ci.rpath, st)) {
            sc.Warning("stat failed for path %s: %s", link_ci.rpath.c_str(),
                       errno_str(errno).c_str());
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            dirlist.emplace_back(std::move(link_ci));
        } else {
            file_list.emplace_back(std::move(link_ci));
        }
    }

    // Recurse into each directory we found.
    while (!dirlist.empty()) {
        copyinfo current = dirlist.back();
        dirlist.pop_back();
        if (!remote_build_list(sc, file_list, current.rpath, current.lpath)) {
            return false;
        }
    }

    return true;
}

static bool copy_remote_dir_local(SyncConnection& sc, std::string rpath, std::string lpath,
                                  bool copy_attrs, CompressionType compression) {
    sc.NewTransfer();

    // Make sure that both directory paths end in a slash.
    // Both paths are known to be nonempty, so we don't need to check.
    ensure_trailing_separators(lpath, rpath);

    // Recursively build the list of files to copy.
    sc.Printf("pull: building file list...");
    std::vector<copyinfo> file_list;
    if (!remote_build_list(sc, file_list, rpath, lpath)) {
        return false;
    }

    sc.ComputeExpectedTotalBytes(file_list);

    int skipped = 0;
    for (const copyinfo &ci : file_list) {
        if (!ci.skip) {
            if (S_ISDIR(ci.mode)) {
                // Entry is for an empty directory, create it and continue.
                // TODO(b/25457350): We don't preserve permissions on directories.
                if (!mkdirs(ci.lpath))  {
                    sc.Error("failed to create directory '%s': %s",
                             ci.lpath.c_str(), errno_str(errno).c_str());
                    return false;
                }
                continue;
            }

            if (!sync_recv(sc, ci.rpath, ci.lpath, ci.rpath, ci.size, compression)) {
                return false;
            }

            if (copy_attrs && set_time_and_mode(ci.lpath, ci.time, ci.mode)) {
                return false;
            }
        } else {
            skipped++;
        }
    }

    sc.RecordFilesSkipped(skipped);
    sc.ReportTransferRate(rpath, TransferDirection::pull);
    return true;
}

bool do_sync_pull(const std::vector<const char*>& srcs_in, const char* dst_in, bool copy_attrs,
                  CompressionType compression, const char* name_in, bool quiet) {
    SyncConnection sc;
    if (!sc.IsValid()) return false;
    sc.SetQuiet(quiet);

    std::vector<std::string> srcs = from_c(srcs_in);
    std::string dst = from_c(dst_in);
    // An empty destination ("$UNSET_VAR") would become "/" in ensure_trailing_separators.
    if (dst.empty()) {
        sc.Error("destination path is empty");
        return false;
    }
    std::optional<std::string> name;
    if (name_in != nullptr) name = from_c(name_in);

    bool success = true;
    struct stat st{};
    bool dst_exists = true;

    if (!local_stat(dst, st)) {
        dst_exists = false;

        // If we're only pulling one path, the destination path might point to
        // a path that doesn't exist yet.
        if (srcs.size() == 1 && errno == ENOENT) {
            // However, its parent must exist.
            struct stat parent_st{};
            if (!local_stat(android::base::Dirname(dst), parent_st)) {
                sc.Error("cannot create file/directory '%s': %s", dst.c_str(),
                         errno_str(errno).c_str());
                return false;
            }
        } else {
            sc.Error("failed to access '%s': %s", dst.c_str(), errno_str(errno).c_str());
            return false;
        }
    }

    bool dst_isdir = dst_exists && S_ISDIR(st.st_mode);
    if (!dst_isdir) {
        if (srcs.size() > 1) {
            sc.Error("target '%s' is not a directory", dst.c_str());
            return false;
        } else {
            // A path that ends with a slash doesn't have to be a directory if
            // it doesn't exist yet.
            if (!dst.empty() && adb_is_separator(dst.back()) && dst_exists) {
                sc.Error("failed to access '%s': Not a directory", dst.c_str());
                return false;
            }
        }
    }

    for (const std::string& src_path : srcs) {
        std::string dst_path = dst;
        struct stat src_st{};
        if (!sync_stat_fallback(sc, src_path, src_st)) {
            if (errno == ENOPROTOOPT) {
                sc.Error("remote object '%s' does not exist", src_path.c_str());
            } else {
                sc.Error("failed to stat remote object '%s': %s", src_path.c_str(),
                         errno_str(errno).c_str());
            }

            success = false;
            continue;
        }

        bool src_isdir = S_ISDIR(src_st.st_mode);
        if (src_isdir) {
            std::string dst_dir = dst;

            // If the destination path existed originally, the source directory
            // should be copied as a child of the destination.
            if (dst_exists) {
                if (!dst_isdir) {
                    sc.Error("target '%s' is not a directory", dst.c_str());
                    return false;
                }
                if (!adb_is_separator(dst_dir.back())) {
                    dst_dir.push_back(OS_PATH_SEPARATOR);
                }
                dst_dir.append(android::base::Basename(src_path));
            }

            success &= copy_remote_dir_local(sc, src_path, dst_dir, copy_attrs, compression);
            continue;
        } else if (!should_pull_file(src_st.st_mode)) {
            sc.Warning("skipping special file '%s' (mode = 0o%o)", src_path.c_str(),
                       src_st.st_mode);
            continue;
        }

        if (dst_isdir) {
            // If we're copying a remote file to a local directory, we
            // really want to copy to local_dir + OS_PATH_SEPARATOR +
            // basename(remote).
            dst_path = dst_path + OS_PATH_SEPARATOR + android::base::Basename(src_path);
        }

        sc.NewTransfer();
        sc.SetExpectedTotalBytes(src_st.st_size);
        if (!sync_recv(sc, src_path, dst_path, name ? *name : src_path, src_st.st_size,
                       compression)) {
            success = false;
            continue;
        }

        if (copy_attrs && set_time_and_mode(dst_path, src_st.st_mtime, src_st.st_mode) != 0) {
            success = false;
            continue;
        }
        sc.ReportTransferRate(src_path, TransferDirection::pull);
    }

    sc.ReportOverallTransferRate(TransferDirection::pull);
    return success;
}

bool do_sync_sync(const std::string& lpath, const std::string& rpath, bool list_only,
                  CompressionType compression, bool dry_run, bool quiet) {
    SyncConnection sc;
    if (!sc.IsValid()) return false;
    sc.SetQuiet(quiet);

    bool success = copy_local_dir_remote(sc, lpath, rpath, true, list_only, compression, dry_run);
    if (!list_only) {
        sc.ReportOverallTransferRate(TransferDirection::push);
    }
    return success;
}
