/*
 * Copyright (C) 2015 The Android Open Source Project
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
#include "adb_io.h"

#include <ctype.h>
#include <unistd.h>

#if !ADB_HOST
#include <sys/socket.h>
#include <sys/un.h>
#endif

#include <array>
#include <span>
#include <thread>

#include <android-base/stringprintf.h>

#include "adb.h"
#include "adb_trace.h"
#include "adb_utils.h"

int ReadFd(borrowed_fd fd, std::span<char> buf) {
    return adb_read(fd, buf.data(), buf.size());
}

int WriteFd(borrowed_fd fd, std::span<const char> buf) {
    return adb_write(fd, buf.data(), buf.size());
}

bool SendProtocolString(borrowed_fd fd, std::string_view s) {
    unsigned int length = s.size();
    if (length > MAX_PAYLOAD - 4) {
        errno = EMSGSIZE;
        return false;
    }

    // The cost of sending two strings outweighs the cost of formatting.
    // "adb sync" performance is affected by this.
    auto str = android::base::StringPrintf("%04x", length).append(s);
    return WriteFdExactly(fd, str);
}

bool ReadProtocolString(borrowed_fd fd, std::string* s, std::string* error) {
    std::array<char, 4> buf{};
    if (!ReadFdExactly(fd, buf)) {
        *error = perror_str("protocol fault (couldn't read status length)");
        return false;
    }
    // Exactly four hex digits. strtoul also takes a sign, spaces and "0x", and "-001" is ULONG_MAX.
    unsigned long len = 0;
    for (const unsigned char c : buf) {
        if (!isxdigit(c)) {
            *error = "protocol fault (bad status length)";
            return false;
        }
        len = len * 16 + (isdigit(c) ? c - '0' : (tolower(c) - 'a') + 10);
    }
    s->resize(len, '\0');
    if (!ReadFdExactly(fd, std::span<char>(*s))) {
        *error = perror_str("protocol fault (couldn't read status message)");
        return false;
    }

    return true;
}

bool SendOkay(borrowed_fd fd) {
    return WriteFdExactly(fd, std::string("OKAY"));
}

bool SendFail(borrowed_fd fd, std::string_view reason) {
    return WriteFdExactly(fd, std::string("FAIL")) && SendProtocolString(fd, reason);
}

bool ReadFdExactly(borrowed_fd fd, std::span<char> buf) {
    DLOG(RWX) << android::base::StringPrintf("readx: fd=%d wanted=%zu", fd.get(), buf.size());
    size_t got = 0;
    while (got < buf.size()) {
        int r = ReadFd(fd, buf.subspan(got));
        if (r > 0) {
            got += r;
        } else if (r == -1) {
            DLOG(RWX) << android::base::StringPrintf("readx: fd=%d error %d: %s", fd.get(), errno,
                                                     errno_str().c_str());
            return false;
        } else {
            DLOG(RWX) << android::base::StringPrintf("readx: fd=%d disconnected", fd.get());
            errno = 0;
            return false;
        }
    }

    DLOG(RWX) << "readx: fd=" << fd.get() << " wanted=" << buf.size() << " got=" << got << " "
              << dump_hex(buf);

    return true;
}

bool WriteFdExactly(borrowed_fd fd, std::span<const char> buf) {
    DLOG(RWX) << "writex: fd=" << fd.get() << " len=" << buf.size() << " " << dump_hex(buf);

    size_t sent = 0;
    while (sent < buf.size()) {
        int r = WriteFd(fd, buf.subspan(sent));
        if (r == -1) {
            DLOG(RWX) << android::base::StringPrintf("writex: fd=%d error %d: %s", fd.get(), errno,
                                                     errno_str().c_str());
            if (errno == EAGAIN) {
                std::this_thread::yield();
                continue;
            } else if (errno == EPIPE) {
                DLOG(RWX) << android::base::StringPrintf("writex: fd=%d disconnected", fd.get());
                errno = 0;
                return false;
            } else {
                return false;
            }
        } else {
            sent += r;
        }
    }
    return true;
}

bool WriteFdExactly(borrowed_fd fd, const std::string& str) {
    return WriteFdExactly(fd, std::span<const char>(str));
}

bool ReadOrderlyShutdown(borrowed_fd fd) {
    std::array<char, 16> buf{};

    // Only call this function if you're sure that the peer does
    // orderly/graceful shutdown of the socket, closing the socket so that
    // adb_read() will return 0. If the peer keeps the socket open, adb_read()
    // will never return.
    int result = ReadFd(fd, buf);
    if (result == -1) {
        // If errno is EAGAIN, that means this function was called on a
        // nonblocking socket and it would have blocked (which would be bad
        // because we'd probably block the main thread where nonblocking IO is
        // done). Don't do that. If you have a nonblocking socket, use the
        // fdevent APIs to get called on FDE_READ, and then call this function
        // if you really need to, but it shouldn't be needed for server sockets.
        CHECK_NE(errno, EAGAIN);

        // Note that on Windows, orderly shutdown sometimes causes
        // recv() == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET. That
        // can be ignored.
        return false;
    } else if (result == 0) {
        // Peer has performed an orderly/graceful shutdown.
        return true;
    } else {
        // Unexpectedly received data. This is essentially a protocol error
        // because you should not call this function unless you expect no more
        // data. We don't repeatedly call adb_read() until we get zero because
        // we don't know how long that would take, but we do know that the
        // caller wants to close the socket soon.
        DLOG(RWX) << "ReadOrderlyShutdown(" << fd.get() << ") unexpectedly read "
                  << dump_hex(std::span<const char>(buf).first(result));
        // Shutdown the socket to prevent the caller from reading or writing to
        // it which doesn't make sense if we just read and discarded some data.
        adb_shutdown(fd);
        errno = EINVAL;
        return false;
    }
}
