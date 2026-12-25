/*
 * Copyright (C) 2019 The Android Open Source Project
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
#include "fdevent_poll.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <deque>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include <android-base/chrono_utils.h>
#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android-base/threads.h>

#include "adb_io.h"
#include "adb_trace.h"
#include "adb_unique_fd.h"
#include "adb_utils.h"
#include "fdevent.h"
#include "sysdeps/chrono.h"

static void fdevent_interrupt(int fd, unsigned, void*) {
    std::array<char, BUFSIZ> buf{};
    ssize_t rc;
    do {
        rc = ReadFd(fd, buf);
    } while (rc == -1 && errno == EINTR);
    if (rc == -1) {
        PLOG(FATAL) << "failed to read from fdevent interrupt fd";
    }
}

__unsafe static bool make_socketpair(unique_fd& a, unique_fd& b) {
    int s[2];
    if (adb_socketpair(s) != 0) {
        return false;
    }
    a.reset(s[0]);
    b.reset(s[1]);
    return true;
}

fdevent_context_poll::fdevent_context_poll() {
    unique_fd interrupt;
    unique_fd wakeup;
    if (!make_socketpair(interrupt, wakeup)) {
        PLOG(FATAL) << "failed to create fdevent interrupt socketpair";
    }

    if (!set_file_block_mode(interrupt, false) || !set_file_block_mode(wakeup, false)) {
        PLOG(FATAL) << "failed to make fdevent interrupt socket nonblocking";
    }

    this->interrupt_fd_ = std::move(interrupt);
    InstallInterrupt(std::move(wakeup));
}

void fdevent_context_poll::InstallInterrupt(unique_fd fd) {
    fdevent* fde = this->Create(std::move(fd), fdevent_interrupt, nullptr);
    CHECK(fde != nullptr);
    this->Add(fde, FDE_READ);
}

void fdevent_context_poll::DestroyInterrupt() {
    this->Destroy(this->interrupt_fde_.get());
}

fdevent_context_poll::~fdevent_context_poll() {
    // Destroy calls virtual methods, but this class is final, so that's okay.
    DestroyInterrupt();
}

void fdevent_context_poll::Set(fdevent* fde, unsigned events) {
    CheckLooperThread();
    fde->state = events;
    DLOG(FDEVENT) << android::base::StringPrintf("fdevent_set: %s, events = %u",
                                                 dump_fde(*fde).c_str(), events);
}

static std::string dump_pollfds(const std::vector<adb_pollfd>& pollfds) {
    std::string result;
    for (const auto& pollfd : pollfds) {
        std::string op;
        if (pollfd.events & POLLIN) {
            op += "R";
        }
        if (pollfd.events & POLLOUT) {
            op += "W";
        }
        result += android::base::StringPrintf(" %d(%s)", pollfd.fd, op.c_str());
    }
    return result;
}

__unsafe static int poll_fds(std::vector<adb_pollfd>& fds, int timeout_ms) {
    return adb_poll(fds.data(), fds.size(), timeout_ms);
}

void fdevent_context_poll::Loop() {
    looper_thread_id_ = android::base::GetThreadId();

    std::vector<adb_pollfd> pollfds;
    std::vector<fdevent_event> poll_events;

    while (true) {
        if (terminate_loop_) {
            break;
        }

        DLOG(FDEVENT) << "--- --- waiting for events";
        pollfds.clear();
        for (const auto& [fd, fde] : this->installed_fdevents_) {
            adb_pollfd pfd{};
            pfd.fd = fd;
            pfd.events = 0;
            if (fde.state & FDE_READ) {
                pfd.events |= POLLIN;
            }
            if (fde.state & FDE_WRITE) {
                pfd.events |= POLLOUT;
            }
            if (fde.state & FDE_ERROR) {
                pfd.events |= POLLERR;
            }
#if defined(__linux__)
            pfd.events |= POLLRDHUP;
#endif
            pfd.revents = 0;
            pollfds.push_back(pfd);
        }
        CHECK_GT(pollfds.size(), 0u);
        DLOG(FDEVENT) << android::base::StringPrintf("poll(), pollfds = %s",
                                                     dump_pollfds(pollfds).c_str());

        std::optional<std::chrono::milliseconds> timeout = CalculatePollDuration();
        int timeout_ms;
        if (!timeout) {
            timeout_ms = -1;
        } else {
            timeout_ms = timeout->count();
        }

        int ret = poll_fds(pollfds, timeout_ms);
        if (ret == -1) {
            PLOG(ERROR) << "poll(), ret = " << ret;
            return;
        }

        auto post_poll = std::chrono::steady_clock::now();

        for (const auto& pollfd : pollfds) {
            unsigned events = 0;
            if (pollfd.revents & POLLIN) {
                events |= FDE_READ;
            }
            if (pollfd.revents & POLLOUT) {
                events |= FDE_WRITE;
            }
            if (pollfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                // We fake a read, as the rest of the code assumes that errors will
                // be detected at that point.
                events |= FDE_READ | FDE_ERROR;
            }
#if defined(__linux__)
            if (pollfd.revents & POLLRDHUP) {
                events |= FDE_READ | FDE_ERROR;
            }
#endif

            CHECK(this->installed_fdevents_.contains(pollfd.fd));
            fdevent& fde = this->installed_fdevents_[pollfd.fd];

            if (events == 0) {
                if (fde.timeout) {
                    auto deadline = fde.last_active + *fde.timeout;
                    if (deadline < post_poll) {
                        events |= FDE_TIMEOUT;
                    }
                }
            }

            if (events != 0) {
                DLOG(FDEVENT) << android::base::StringPrintf("%s got events %x",
                                                             dump_fde(fde).c_str(), events);
                poll_events.push_back(fdevent_event(fde, events));
                fde.last_active = post_poll;
            }
        }
        this->HandleEvents(poll_events);
        poll_events.clear();
    }

    looper_thread_id_.reset();
}

size_t fdevent_context_poll::InstalledCount() {
    // We always have an installed fde for interrupt.
    return this->installed_fdevents_.size() - 1;
}

void fdevent_context_poll::Interrupt() {
    int rc = WriteFd(this->interrupt_fd_, std::string_view("\0", 1));

    // It's possible that we get EAGAIN here, if lots of notifications came in while handling.
    if (rc == 0) {
        PLOG(FATAL) << "fdevent interrupt fd was closed?";
    } else if (rc == -1 && errno != EAGAIN) {
        PLOG(FATAL) << "failed to write to fdevent interrupt fd";
    }
}

void fdevent_context_poll::Register(fdevent*) {}

void fdevent_context_poll::Unregister(fdevent*) {}
