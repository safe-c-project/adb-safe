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

#include "sysdeps.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <android-base/strings.h>

#if !ADB_HOST
#include <android-base/properties.h>
#include <log/log_properties.h>
#endif

#include "adb.h"
#include "adb_io.h"
#include "adb_utils.h"
#include "transport.h"
#include "types.h"

#ifndef __SAFE_CXX__
#define __unsafe
#endif

using namespace std::chrono_literals;

// adb_trace.h's DLOG indexes the C array adb_trace_severity. Read it through one unchecked
// accessor so the log statements in this file stay checked.
__unsafe static bool sockets_trace_on(AdbTrace tag) {
    return ADB_TRACE_IS_ON(tag, android::base::DEBUG);
}
#undef DLOG
#define DLOG(TAG)                           \
    if (LIKELY(!sockets_trace_on(TAG))) \
        ;                                   \
    else                                    \
        LOG(DEBUG)

// The socket lists used to sit behind a std::recursive_mutex. Every caller runs on the fdevent
// looper thread (handle_packet, the listeners and fdevent callbacks are all dispatched there,
// and the fdevent_create/add/del calls on each path already CHECK it), so the lock never
// excluded anything. Its recursion only served close_all_sockets -> close -> remove_socket.
// (CHECK_LOOPER_THREAD() would state this here, but the checker refuses its read of
// fdevent_context::looper_thread_id_ even inside __unsafe.)
//
// asockets own themselves (their close() frees them) and are reachable only through these
// lists and raw peer pointers. Checked code has no type for that, so the lists, and the
// allocation and freeing of asockets, live in this trusted class.
class __unsafe SocketRegistry {
  public:
    __unsafe static asocket* find(unsigned local_id, unsigned peer_id) {
        for (asocket* s : lists().live) {
            if (s->id != local_id) {
                continue;
            }
            if (peer_id == 0 || (s->peer && s->peer->id == peer_id)) {
                return s;
            }
            break;
        }
        return nullptr;
    }

    __unsafe static asocket* first_on_transport(atransport* t) {
        for (asocket* s : lists().live) {
            if (s->transport == t || (s->peer && s->peer->transport == t)) {
                return s;
            }
        }
        return nullptr;
    }

    __unsafe static void install(asocket* s) {
        Lists& l = lists();
        s->id = l.next_id++;

        // Socket ids should never be 0.
        if (l.next_id == 0) {
            LOG(FATAL) << "local socket id overflow";
        }

        l.live.push_back(s);
    }

    __unsafe static void remove(asocket* s) {
        Lists& l = lists();
        std::erase(l.live, s);
        std::erase(l.closing, s);
    }

    __unsafe static void add_closing(asocket* s) { lists().closing.push_back(s); }

    // No owner a std::unique_ptr could sit in: an asocket is freed by its own close().
    __unsafe static asocket* make() { return new asocket(); }
    __unsafe static void free(asocket* s) { delete s; }

  private:
    struct Lists {
        unsigned next_id = 1;
        // Installed local sockets.
        std::vector<asocket*> live;
        // Closed local sockets: no peer anymore, but packets still to write to their fd.
        std::vector<asocket*> closing;
    };

    // Leaked on purpose, like the globals it replaces, so exit() never runs a destructor.
    __unsafe static Lists& lists() {
        static Lists& l = *new Lists();
        return l;
    }
};

// asocket's methods are C function pointers chosen per socket kind (local, remote, smart,
// daemon service). The checker refuses a call through one because it cannot see what the callee
// does with the borrow it is given; every such call in this file goes through these four.
__unsafe static int socket_enqueue(asocket* s, apacket::payload_type data) {
    return s->enqueue(s, std::move(data));
}
__unsafe static void socket_ready(asocket* s) {
    s->ready(s);
}
__unsafe static void socket_shutdown(asocket* s) {
    s->shutdown(s);
}
__unsafe static void socket_close(asocket* s) {
    s->close(s);
}

// adb_writev takes a raw iovec array pointing into the queued blocks.
__unsafe static ssize_t write_packet_queue(int fd, const IOVector& queue) {
    std::vector<adb_iovec> iov = queue.iovecs();
    return adb_writev(fd, iov.data(), iov.size());
}

// adb_read (the sysdeps read) takes a pointer and a length; these give it a checked bound.
__unsafe static int read_into(int fd, std::span<char> buf) {
    return adb_read(fd, buf.data(), buf.size());
}
__unsafe static int read_into_block(int fd, apacket::payload_type& block, size_t offset) {
    CHECK_LE(offset, block.size());
    return adb_read(fd, block.data() + offset, block.size() - offset);
}

// adbd restarts itself for root:, usb:, tcpip: by exiting; exit() is not on the checked list.
__unsafe static void exit_for_restart() {
    exit(0);
}

asocket* find_local_socket(unsigned local_id, unsigned peer_id) {
    return SocketRegistry::find(local_id, peer_id);
}

void install_local_socket(asocket* s) {
    SocketRegistry::install(s);
}

void remove_socket(asocket* s) {
    SocketRegistry::remove(s);
}

void close_all_sockets(atransport* t) {
    // close() takes the socket off the live list (and may close others), so rescan from the
    // start after each one.
    while (asocket* s = SocketRegistry::first_on_transport(t)) {
        socket_close(s);
    }
}

enum class SocketFlushResult {
    Destroyed,
    TryAgain,
    Completed,
};

static SocketFlushResult local_socket_flush_incoming(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%u) %s: %zu bytes in queue", s->id, __func__,
                                                 s->packet_queue.size());
    uint32_t bytes_flushed = 0;
    if (!s->packet_queue.empty()) {
        ssize_t rc = write_packet_queue(s->fd, s->packet_queue);
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%u) %s: rc = %zd", s->id, __func__, rc);
        if (rc > 0) {
            bytes_flushed = rc;
            if (static_cast<size_t>(rc) == s->packet_queue.size()) {
                s->packet_queue.clear();
            } else {
                s->packet_queue.drop_front(rc);
            }
        } else if (rc == -1 && errno == EAGAIN) {
            // fd is full.
        } else {
            // rc == 0, probably.
            // The other side closed its read side of the fd, but it's possible that we can still
            // read from the socket. Give that a try before giving up.
            s->has_write_error = true;
        }
    }

    bool fd_full = !s->packet_queue.empty() && !s->has_write_error;
    if (s->transport && s->peer) {
        if (s->available_send_bytes.has_value()) {
            // Deferred acks are available. In this mode, packet_queue can contain any number of
            // A_WRTE payloads. But A_OKAY is used to communicate back the "send window" size. If
            // no bytes were flushed, the window did not change and there is no need to send A_OKAY.
            // The sender will keep on sending even without receiving an A_OKAY.
            if (bytes_flushed > 0) {
                send_ready(s->id, s->peer->id, s->transport, bytes_flushed);
            }
        } else {
            // Legacy mode (deferred acks aren't available): The legacy protocol relies on
            // a strict 1-to-1 A_WRTE to A_OKAY ratio. In this mode, the `packet_queue` holds
            // the incoming A_WRTE payload (and only one). By waiting for the queue to fully
            // empty before sending the A_OKAY, we prevent spamming multiple acks for partial
            // writes of a single packet.
            if (bytes_flushed > 0 && s->packet_queue.empty()) {
                send_ready(s->id, s->peer->id, s->transport, 0);
            }
        }
    }

    // If we sent the last packet of a closing socket, we can now destroy it.
    if (s->closing && !fd_full) {
        socket_close(s);
        return SocketFlushResult::Destroyed;
    }

    if (fd_full) {
        fdevent_add(s->fde, FDE_WRITE);
        return SocketFlushResult::TryAgain;
    } else {
        fdevent_del(s->fde, FDE_WRITE);
        return SocketFlushResult::Completed;
    }
}

// Returns false if the socket has been closed and destroyed as a side-effect of this function.
static bool local_socket_flush_outgoing(asocket* s) {
    const size_t max_payload = s->get_max_payload();
    apacket::payload_type data(max_payload);
    size_t filled = 0;
    int r = 0;
    int is_eof = 0;

    while (filled < max_payload) {
        r = read_into_block(s->fd, data, filled);
        DLOG(SOCKETS) << android::base::StringPrintf(
                "LS(%d): post adb_read(fd=%d,...) r=%d (errno=%d) avail=%zu", s->id, s->fd, r,
                r < 0 ? errno : 0, max_payload - filled);
        if (r == -1) {
            if (errno == EAGAIN) {
                break;
            }
        } else if (r > 0) {
            filled += r;
            continue;
        }

        /* r = 0 or unhandled error */
        is_eof = 1;
        break;
    }
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): fd=%d post avail loop. r=%d is_eof=%d",
                                                 s->id, s->fd, r, is_eof);

    if (filled != 0 && s->peer) {
        data.resize(filled);

        // s->peer->enqueue() may call s->close() and free s,
        // so save variables for debug printing below.
        unsigned saved_id = s->id;
        int saved_fd = s->fd;

        if (s->available_send_bytes) {
            *s->available_send_bytes -= data.size();
        }

        r = socket_enqueue(s->peer, std::move(data));
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%u): fd=%d post peer->enqueue(). r=%d",
                                                     saved_id, saved_fd, r);

        if (r < 0) {
            // Error return means they closed us as a side-effect and we must
            // return immediately.
            //
            // Note that if we still have buffered packets, the socket will be
            // placed on the closing socket list. This handler function will be
            // called again to process FDE_WRITE events.
            return false;
        }

        if (r > 0) {
            if (s->available_send_bytes) {
                if (*s->available_send_bytes <= 0) {
                    DLOG(SOCKETS) << android::base::StringPrintf(
                            "LS(%u): send buffer full (%" PRId64 ")", saved_id,
                            *s->available_send_bytes);
                    fdevent_del(s->fde, FDE_READ);
                }
            } else {
                DLOG(SOCKETS) << android::base::StringPrintf("LS(%u): acks not deferred, blocking",
                                                             saved_id);
                fdevent_del(s->fde, FDE_READ);
            }
        }
    }

    if (is_eof) {
        DLOG(SOCKETS) << android::base::StringPrintf(" closing because is_eof=%d", is_eof);
        socket_close(s);
        return false;
    }

    return true;
}

static int local_socket_enqueue(asocket* s, apacket::payload_type data) {
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): enqueue %zu", s->id, data.size());

    s->packet_queue.append(std::move(data));
    switch (local_socket_flush_incoming(s)) {
        case SocketFlushResult::Destroyed:
            return -1;

        case SocketFlushResult::TryAgain:
            return 1;

        case SocketFlushResult::Completed:
            return 0;
    }

    return !s->packet_queue.empty();
}

static void local_socket_ready(asocket* s) {
    /* far side is ready for data, pay attention to
       readable events */
    fdevent_add(s->fde, FDE_READ);
}

struct ClosingSocket {
    std::chrono::steady_clock::time_point begin;
};

// Returns true once the closing fd is done (EOF, an error, or the timeout) and can be destroyed.
static bool drain_closing_socket(int fd, unsigned event,
                                 std::chrono::steady_clock::time_point begin) {
    if (event & FDE_READ) {
        ssize_t rc;
        std::array<char, BUFSIZ> buf{};
        while ((rc = read_into(fd, buf)) > 0) {
            continue;
        }

        if (rc == -1 && errno == EAGAIN) {
            // There's potentially more data to read.
            auto duration = std::chrono::steady_clock::now() - begin;
            if (duration > 1s) {
                LOG(WARNING) << "timeout expired while reading data after flushing socket, closing";
            } else {
                return false;
            }
        }
    } else if (event & FDE_TIMEOUT) {
        LOG(WARNING) << "timeout expired while flushing socket, closing";
    }

    // Either there was an error, we hit the end of the socket, or our timeout expired.
    return true;
}

// fdevent hands the ClosingSocket back as a void*; the fdevent owns it, and it is freed here
// together with the fdevent.
__unsafe static void closing_socket_event(fdevent* fde, unsigned event, void* arg) {
    auto socket_info = static_cast<ClosingSocket*>(arg);
    if (drain_closing_socket(fde->fd.get(), event, socket_info->begin)) {
        fdevent_destroy(fde);
        delete socket_info;
    }
}

__unsafe static void watch_closing_fd(unique_fd fd) {
    ClosingSocket* socket_info = new ClosingSocket{
            .begin = std::chrono::steady_clock::now(),
    };

    fdevent* fde = fdevent_create(fd.release(), closing_socket_event, socket_info);
    fdevent_add(fde, FDE_READ);
    fdevent_set_timeout(fde, 1s);
}

// The standard (RFC 1122 - 4.2.2.13) says that if we call close on a
// socket while we have pending data, a TCP RST should be sent to the
// other end to notify it that we didn't read all of its data. However,
// this can result in data that we've successfully written out to be dropped
// on the other end. To avoid this, instead of immediately closing a
// socket, call shutdown on it instead, and then read from the file
// descriptor until we hit EOF or an error before closing.
static void deferred_close(unique_fd fd) {
    // Shutdown the socket in the outgoing direction only, so that
    // we don't have the same problem on the opposite end.
    adb_shutdown(fd.get(), SHUT_WR);
    watch_closing_fd(std::move(fd));
}

static void local_socket_destroy(asocket* s) {
    int exit_on_close = s->exit_on_close;

    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): destroying fde.fd=%d", s->id, s->fd);

    deferred_close(fdevent_release(s->fde));

    remove_socket(s);
    SocketRegistry::free(s);

    if (exit_on_close) {
        DLOG(SOCKETS) << "local_socket_destroy: exiting";
        exit_for_restart();
    }
}

static void local_socket_close(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf("entered local_socket_close. LS(%d) fd=%d", s->id,
                                                 s->fd);
    if (s->peer) {
        DLOG(SOCKETS) << android::base::StringPrintf(
                "LS(%d): closing peer. peer->id=%d peer->fd=%d", s->id, s->peer->id, s->peer->fd);
        /* Note: it's important to call shutdown before disconnecting from
         * the peer, this ensures that remote sockets can still get the id
         * of the local socket they're connected to, to send a CLOSE()
         * protocol event. */
        if (s->peer->shutdown) {
            socket_shutdown(s->peer);
        }
        s->peer->peer = nullptr;
        socket_close(s->peer);
        s->peer = nullptr;
    }

    /* If we are already closing, or if there are no
    ** pending packets, destroy immediately
    */
    if (s->closing || s->has_write_error || s->packet_queue.empty()) {
        int id = s->id;
        local_socket_destroy(s);
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): closed", id);
        return;
    }

    /* otherwise, put on the closing list
     */
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): closing", s->id);
    s->closing = true;
    fdevent_del(s->fde, FDE_READ);
    remove_socket(s);
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): put on socket_closing_list fd=%d", s->id,
                                                 s->fd);
    SocketRegistry::add_closing(s);
    CHECK_EQ(FDE_WRITE, s->fde->state & FDE_WRITE);
}

static void local_socket_event(asocket* s, int fd, unsigned ev) {
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): event_func(fd=%d(==%d), ev=%04x)", s->id,
                                                 s->fd, fd, ev);

    /* put the FDE_WRITE processing before the FDE_READ
    ** in order to simplify the code.
    */
    if (ev & FDE_WRITE) {
        switch (local_socket_flush_incoming(s)) {
            case SocketFlushResult::Destroyed:
                return;

            case SocketFlushResult::TryAgain:
                break;

            case SocketFlushResult::Completed:
                break;
        }
    }

    if (ev & FDE_READ) {
        if (!local_socket_flush_outgoing(s)) {
            return;
        }
    }

    if (ev & FDE_ERROR) {
        /* this should be caught be the next read or write
        ** catching it here means we may skip the last few
        ** bytes of readable data.
        */
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): FDE_ERROR (fd=%d)", s->id, s->fd);
        return;
    }
}

// fdevent hands the socket back as a void*.
__unsafe static void local_socket_event_func(int fd, unsigned ev, void* _s) {
    local_socket_event(reinterpret_cast<asocket*>(_s), fd, ev);
}

void local_socket_ack(asocket* s, std::optional<int32_t> acked_bytes) {
    // acked_bytes can be negative!
    //
    // In the future, we can use this to preemptively supply backpressure, instead
    // of waiting for the writer to hit its limit.
    if (s->available_send_bytes.has_value() != acked_bytes.has_value()) {
        LOG(ERROR) << "delayed ack mismatch: socket = " << s->available_send_bytes.has_value()
                   << ", payload = " << acked_bytes.has_value();
        return;
    }

    if (s->available_send_bytes.has_value()) {
        DLOG(SOCKETS) << android::base::StringPrintf(
                "LS(%d) received delayed ack, available bytes: %" PRId64 " += %" PRIu32, s->id,
                *s->available_send_bytes, *acked_bytes);

        // This can't (reasonably) overflow: available_send_bytes is 64-bit.
        *s->available_send_bytes += *acked_bytes;
        if (*s->available_send_bytes > 0) {
            socket_ready(s);
        }
    } else {
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%d) received ack", s->id);
        socket_ready(s);
    }
}

asocket* create_local_socket(unique_fd ufd) {
    int fd = ufd.release();
    asocket* s = SocketRegistry::make();
    s->fd = fd;
    s->enqueue = local_socket_enqueue;
    s->ready = local_socket_ready;
    s->shutdown = nullptr;
    s->close = local_socket_close;
    install_local_socket(s);

    s->fde = fdevent_create(fd, local_socket_event_func, s);
    DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): created (fd=%d)", s->id, s->fd);
    return s;
}

asocket* create_local_service_socket(std::string_view name, atransport* transport) {
#if !ADB_HOST
    if (asocket* s = daemon_service_to_socket(name, transport); s) {
        return s;
    }
#endif
    unique_fd fd = service_to_fd(name, transport);
    if (fd < 0) {
        return nullptr;
    }

    int fd_value = fd.get();
    asocket* s = create_local_socket(std::move(fd));
    s->transport = transport;
    DLOG(SOCKETS) << "LS(" << s->id << "): bound to '" << name << "' via " << fd_value;

#if !ADB_HOST
    if ((name.starts_with("root:") && getuid() != 0 && __android_log_is_debuggable()) ||
        (name.starts_with("unroot:") && getuid() == 0) || name.starts_with("usb:") ||
        name.starts_with("tcpip:")) {
        DLOG(SOCKETS) << android::base::StringPrintf("LS(%d): enabling exit_on_close", s->id);
        s->exit_on_close = 1;
    }
#endif

    return s;
}

static int remote_socket_enqueue(asocket* s, apacket::payload_type data) {
    DLOG(SOCKETS) << android::base::StringPrintf(
            "entered remote_socket_enqueue RS(%d) WRITE fd=%d peer.fd=%d", s->id, s->fd,
            s->peer->fd);
    apacket* p = get_apacket();

    p->msg.command = A_WRTE;
    p->msg.arg0 = s->peer->id;
    p->msg.arg1 = s->id;

    if (data.size() > MAX_PAYLOAD) {
        put_apacket(p);
        return -1;
    }

    p->payload = std::move(data);
    p->msg.data_length = p->payload.size();

    send_packet(p, s->transport);
    return 1;
}

static void remote_socket_ready(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf(
            "entered remote_socket_ready RS(%d) OKAY fd=%d peer.fd=%d", s->id, s->fd, s->peer->fd);
    apacket* p = get_apacket();
    p->msg.command = A_OKAY;
    p->msg.arg0 = s->peer->id;
    p->msg.arg1 = s->id;
    send_packet(p, s->transport);
}

static void remote_socket_shutdown(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf(
            "entered remote_socket_shutdown RS(%d) CLOSE fd=%d peer->fd=%d", s->id, s->fd,
            s->peer ? s->peer->fd : -1);
    apacket* p = get_apacket();
    p->msg.command = A_CLSE;
    if (s->peer) {
        p->msg.arg0 = s->peer->id;
    }
    p->msg.arg1 = s->id;
    send_packet(p, s->transport);
}

static void remote_socket_close(asocket* s) {
    if (s->peer) {
        s->peer->peer = nullptr;
        DLOG(SOCKETS) << android::base::StringPrintf(
                "RS(%d) peer->close()ing peer->id=%d peer->fd=%d", s->id, s->peer->id, s->peer->fd);
        socket_close(s->peer);
        // close() freed the peer; the log line below must not read it.
        s->peer = nullptr;
    }
    DLOG(SOCKETS) << android::base::StringPrintf(
            "entered remote_socket_close RS(%d) CLOSE fd=%d peer->fd=%d", s->id, s->fd,
            s->peer ? s->peer->fd : -1);
    DLOG(SOCKETS) << android::base::StringPrintf("RS(%d): closed", s->id);
    SocketRegistry::free(s);
}

// Create a remote socket to exchange packets with a remote service through transport
// |t|. Where |id| is the socket id of the corresponding service on the other
//  side of the transport (it is allocated by the remote side and _cannot_ be 0).
// Returns a new non-NULL asocket handle.
asocket* create_remote_socket(unsigned id, atransport* t) {
    if (id == 0) {
        LOG(FATAL) << "invalid remote socket id (0)";
    }
    asocket* s = SocketRegistry::make();
    s->id = id;
    s->enqueue = remote_socket_enqueue;
    s->ready = remote_socket_ready;
    s->shutdown = remote_socket_shutdown;
    s->close = remote_socket_close;
    s->transport = t;

    DLOG(SOCKETS) << android::base::StringPrintf("RS(%d): created", s->id);
    return s;
}

void connect_to_remote(asocket* s, std::string_view destination) {
#if ADB_HOST
    // Snoop reverse:forward: requests to track them so that an
    // appropriate filter (to figure out whether the remote is
    // allowed to connect locally) can be applied.
    s->transport->UpdateReverseConfig(destination);
#endif
    DLOG(SOCKETS) << android::base::StringPrintf("Connect_to_remote call RS(%d) fd=%d", s->id,
                                                 s->fd);
    apacket* p = get_apacket();

    DLOG(ADB) << "LS(" << s->id << ": connect(" << destination << ")";
    p->msg.command = A_OPEN;
    p->msg.arg0 = s->id;

    if (s->transport->SupportsDelayedAck()) {
        p->msg.arg1 = INITIAL_DELAYED_ACK_BYTES;
        s->available_send_bytes = 0;
    }

    // adbd used to expect a null-terminated string.
    // Keep doing so to maintain backward compatibility.
    p->payload.resize(destination.size() + 1);
    for (size_t i = 0; i < destination.size(); ++i) {
        p->payload[i] = destination[i];
    }
    p->payload[destination.size()] = '\0';
    p->msg.data_length = p->payload.size();

    CHECK_LE(p->msg.data_length, s->get_max_payload());

    send_packet(p, s->transport);
}

#if ADB_HOST
/* this is used by magic sockets to rig local sockets to
   send the go-ahead message when they connect */
static void local_socket_ready_notify(asocket* s) {
    s->ready = local_socket_ready;
    s->shutdown = nullptr;
    s->close = local_socket_close;
    SendOkay(s->fd);
    socket_ready(s);
}

/* this is used by magic sockets to rig local sockets to
   send the failure message if they are closed before
   connected (to avoid closing them without a status message) */
static void local_socket_close_notify(asocket* s) {
    s->ready = local_socket_ready;
    s->shutdown = nullptr;
    s->close = local_socket_close;
    SendFail(s->fd, "closed");
    socket_close(s);
}

static unsigned unhex(std::string_view s) {
    unsigned n = 0, c;

    for (char ch : s) {
        switch ((c = ch)) {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
                c -= '0';
                break;
            case 'a':
            case 'b':
            case 'c':
            case 'd':
            case 'e':
            case 'f':
                c = c - 'a' + 10;
                break;
            case 'A':
            case 'B':
            case 'C':
            case 'D':
            case 'E':
            case 'F':
                c = c - 'A' + 10;
                break;
            default:
                return 0xffffffff;
        }

        n = (n << 4) | c;
    }

    return n;
}

// The rest of |s| after |prefix|, or nullopt if |s| does not start with it.
static std::optional<std::string_view> strip_prefix(std::string_view s [[clang::lifetimebound]],
                                                    std::string_view prefix) {
    if (!s.starts_with(prefix)) {
        return std::nullopt;
    }
    return s.substr(prefix.size());
}

// Same as ParseUint(&id, s, &rest): a run of decimal digits at the start of |s|, failing on
// none or on overflow. Returns the number of characters it used.
static std::optional<size_t> parse_transport_id(std::string_view s, TransportId& id) {
    TransportId value = 0;
    size_t i = 0;
    for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; ++i) {
        TransportId digit = s[i] - '0';
        if (value > (std::numeric_limits<TransportId>::max() - digit) / 10) {
            return std::nullopt;
        }
        value = value * 10 + digit;
    }
    if (i == 0) {
        return std::nullopt;
    }
    id = value;
    return i;
}
#endif

namespace internal {

#if ADB_HOST
// Moves |count| bytes from the front of |command| into the serial; returns the rest.
static std::string_view consume(std::string_view command [[clang::lifetimebound]],
                                size_t& serial_size, size_t count) {
    CHECK_LE(count, command.size());
    serial_size += count;
    return command.substr(count);
}

// The serial ends with the ':' that separates it from the command.
static std::optional<size_t> finish(std::string_view full_service, size_t serial_size,
                                    std::string_view command) {
    if (serial_size == 0 || command.empty()) {
        return std::nullopt;
    }

    CHECK_EQ(':', full_service[serial_size - 1]);
    return serial_size;
}

// Parses a host service string of the following format:
//   * [tcp:|udp:]<serial>[:<port>]:<command>
//   * <prefix>:<serial>:<command>
// Where <port> must be a base-10 number and <prefix> may be any of {usb,product,model,device}.
//
// The serial is always a prefix of |full_service| and the command the rest after one ':', so
// this returns where the command starts: the serial is full_service.substr(0, n - 1) and the
// command full_service.substr(n).
static std::optional<size_t> host_service_command_start(std::string_view full_service) {
    if (full_service.empty()) {
        return std::nullopt;
    }

    // Bytes of |full_service| consumed into the serial so far; |command| is the rest.
    size_t serial_size = 0;
    std::string_view command = full_service;

    static constexpr std::array<std::string_view, 5> prefixes = {
            "usb:", "product:", "model:", "device:", "localfilesystem:"};
    for (std::string_view prefix : prefixes) {
        if (command.starts_with(prefix)) {
            command = consume(command, serial_size, prefix.size());

            size_t offset = command.find_first_of(':');
            if (offset == std::string::npos) {
                return std::nullopt;
            }
            command = consume(command, serial_size, offset + 1);
            return finish(full_service, serial_size, command);
        }
    }

    // For fastboot compatibility, ignore protocol prefixes.
    if (command.starts_with("tcp:") || command.starts_with("udp:")) {
        command = consume(command, serial_size, 4);
        if (command.empty()) {
            return std::nullopt;
        }
    }
    if (command.starts_with("vsock:")) {
        // vsock serials are vsock:cid:port, which have an extra colon compared to tcp.
        size_t next_colon = command.find(':');
        if (next_colon == std::string::npos) {
            return std::nullopt;
        }
        command = consume(command, serial_size, next_colon + 1);
        // "vsock:" alone leaves nothing, and command[0] below would read past the end.
        if (command.empty()) {
            return std::nullopt;
        }
    }

    bool found_address = false;
    if (command[0] == '[') {
        // Read an IPv6 address. `adb connect` creates the serial number from the canonical
        // network address so it will always have the [] delimiters.
        size_t ipv6_end = command.find_first_of(']');
        if (ipv6_end != std::string::npos) {
            command = consume(command, serial_size, ipv6_end + 1);
            if (command.empty()) {
                // Nothing after the IPv6 address.
                return std::nullopt;
            } else if (command[0] != ':') {
                // Garbage after the IPv6 address.
                return std::nullopt;
            }
            command = consume(command, serial_size, 1);
            found_address = true;
        }
    }

    if (!found_address) {
        // Scan ahead to the next colon.
        size_t offset = command.find_first_of(':');
        if (offset == std::string::npos) {
            return std::nullopt;
        }
        command = consume(command, serial_size, offset + 1);
    }

    // We're either at the beginning of a port, or the command itself.
    // Look for a port in between colons.
    size_t next_colon = command.find_first_of(':');
    if (next_colon == std::string::npos) {
        // No colon, we must be at the command.
        return finish(full_service, serial_size, command);
    }

    bool port_valid = true;
    if (command.size() <= next_colon) {
        return std::nullopt;
    }

    std::string_view port = command.substr(0, next_colon);
    for (auto digit : port) {
        if (!isdigit(digit)) {
            // Port isn't a number.
            port_valid = false;
            break;
        }
    }

    if (port_valid) {
        command = consume(command, serial_size, next_colon + 1);
    }
    return finish(full_service, serial_size, command);
}

bool parse_host_service(std::string_view* out_serial, std::string_view* out_command,
                        std::string_view full_service) {
    std::optional<size_t> start = host_service_command_start(full_service);
    if (!start) {
        return false;
    }
    // This pointer-out form is kept for socket_test.cpp; adb itself calls the function above.
    __unsafe {
        *out_serial = full_service.substr(0, *start - 1);
        *out_command = full_service.substr(*start);
    }
    return true;
}
#endif

}  // namespace internal

#if ADB_HOST
// Closes the smart socket, and with it the local socket enqueueing to it, and returns the -1
// that tells that local socket so.
static int smart_socket_fail(asocket* s) {
    socket_close(s);
    return -1;
}

static int smart_socket_enqueue(asocket* s, apacket::payload_type data) {
    std::string_view service;
    std::string_view serial;
    TransportId transport_id = 0;
    TransportType type = kTransportAny;

    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): enqueue %zu", s->id, data.size());

    // TODO: Make this an IOVector?
    for (size_t i = 0; i < data.size(); ++i) {
        s->smart_socket_data.push_back(data[i]);
    }

    /* don't bother if we can't decode the length */
    if (s->smart_socket_data.size() < 4) {
        return 0;
    }

    uint32_t len = unhex(std::string_view(s->smart_socket_data).substr(0, 4));
    if (len == 0 || len > MAX_PAYLOAD) {
        DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): bad size (%u)", s->id, len);
        return smart_socket_fail(s);
    }

    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): len is %u", s->id, len);
    /* can't do anything until we have the full header */
    if ((len + 4) > s->smart_socket_data.size()) {
        DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): waiting for %zu more bytes", s->id,
                                                     len + 4 - s->smart_socket_data.size());
        return 0;
    }

    // Terminate the request for the log line below. When len + 4 == size() that byte is
    // already the string's terminator.
    if (len + 4 < s->smart_socket_data.size()) {
        s->smart_socket_data.at(len + 4) = 0;
    }

    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): '%s'", s->id,
                                                 s->smart_socket_data.substr(4, len).c_str());

    service = std::string_view(s->smart_socket_data).substr(4, len);

    DLOG(SERVICES) << "service request: '" << service << "'";

    // TODO: These should be handled in handle_host_request.
    if (auto rest = strip_prefix(service, "host-serial:")) {
        // serial number should follow "host:" and could be a host:port string.
        std::string_view full_service = *rest;
        std::optional<size_t> start = internal::host_service_command_start(full_service);
        if (!start) {
            LOG(ERROR) << "SS(" << s->id << "): failed to parse host service: " << full_service;
            return smart_socket_fail(s);
        }
        serial = full_service.substr(0, *start - 1);
        service = full_service.substr(*start);
    } else if (auto rest = strip_prefix(service, "host-transport-id:")) {
        service = *rest;
        std::optional<size_t> digits = parse_transport_id(service, transport_id);
        if (!digits) {
            LOG(ERROR) << "SS(" << s->id << "): failed to parse host transport id: " << service;
            return -1;
        }
        service = service.substr(*digits);
        if (auto command = strip_prefix(service, ":")) {
            service = *command;
        } else {
            LOG(ERROR) << "SS(" << s->id << "): host-transport-id without command";
            return -1;
        }
    } else if (auto rest = strip_prefix(service, "host-usb:")) {
        service = *rest;
        type = kTransportUsb;
    } else if (auto rest = strip_prefix(service, "host-local:")) {
        service = *rest;
        type = kTransportLocal;
    } else if (auto rest = strip_prefix(service, "host:")) {
        service = *rest;
        type = kTransportAny;
    } else {
        service = std::string_view{};
    }

    if (!service.empty()) {
        asocket* s2;

        // Some requests are handled immediately -- in that case the handle_host_request() routine
        // has sent the OKAY or FAIL message and all we have to do is clean up.
        //
        // service and serial view s->smart_socket_data, and handle_host_request also gets s;
        // copying them keeps the views out of a call that could change s.
        // host_service_to_socket below gets the copies too: its result is assumed to borrow its
        // arguments, and s (which the views point into) is freed before s2 is last used.
        std::string service_copy(service);
        std::string serial_copy(serial);
        int reply_fd = s->peer->fd;
        auto host_request_result = handle_host_request(
                service_copy, type, serial_copy.empty() ? nullptr : serial_copy.c_str(),
                transport_id, reply_fd, s);

        switch (host_request_result) {
            case HostRequestResult::Handled:
                DLOG(SERVICES) << "SS(" << s->id << "): handled host service '" << service_copy << "'";
                return smart_socket_fail(s);

            case HostRequestResult::SwitchedTransport:
                DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): okay transport", s->id);
                s->smart_socket_data.clear();
                return 0;

            case HostRequestResult::Unhandled:
                break;
        }

        /* try to find a local service with this name.
        ** if no such service exists, we'll fail out
        ** and tear down here.
        */
        // TODO: Convert to string_view.
        s2 = host_service_to_socket(service_copy, serial_copy, transport_id);
        if (s2 == nullptr) {
            DLOG(SERVICES) << "SS(" << s->id << "): couldn't create host service '" << service_copy
                           << "'";
            std::string msg = std::string("unknown host service '") + service_copy + "'";
            SendFail(s->peer->fd, msg);
            return smart_socket_fail(s);
        }

        /* we've connected to a local host service,
        ** so we make our peer back into a regular
        ** local socket and bind it to the new local
        ** service socket, acknowledge the successful
        ** connection, and close this smart socket now
        ** that its work is done.
        */
        SendOkay(s->peer->fd);

        s->peer->ready = local_socket_ready;
        s->peer->shutdown = nullptr;
        s->peer->close = local_socket_close;
        s->peer->peer = s2;
        s2->peer = s->peer;
        s->peer = nullptr;
        DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): okay", s->id);
        socket_close(s);

        /* initial state is "ready" */
        socket_ready(s2);
        return 0;
    }

    if (!s->transport) {
        SendFail(s->peer->fd, "device offline (no transport)");
        return smart_socket_fail(s);
    } else if (!ConnectionStateIsOnline(s->transport->GetConnectionState())) {
        /* if there's no remote we fail the connection
         ** right here and terminate it
         */
        SendFail(s->peer->fd, "device offline (transport offline)");
        return smart_socket_fail(s);
    }

    /* instrument our peer to pass the success or fail
    ** message back once it connects or closes, then
    ** detach from it, request the connection, and
    ** tear down
    */
    s->peer->ready = local_socket_ready_notify;
    s->peer->shutdown = nullptr;
    s->peer->close = local_socket_close_notify;
    s->peer->peer = nullptr;
    /* give them our transport and upref it */
    s->peer->transport = s->transport;

    connect_to_remote(s->peer, std::string_view(s->smart_socket_data).substr(4, len));
    s->peer = nullptr;
    socket_close(s);
    return 1;
}

static void smart_socket_ready(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): ready", s->id);
}

static void smart_socket_close(asocket* s) {
    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d): closed", s->id);
    if (s->peer) {
        s->peer->peer = nullptr;
        socket_close(s->peer);
        s->peer = nullptr;
    }
    SocketRegistry::free(s);
}

static asocket* create_smart_socket() {
    DLOG(SOCKETS) << "Creating smart socket";
    asocket* s = SocketRegistry::make();
    s->enqueue = smart_socket_enqueue;
    s->ready = smart_socket_ready;
    s->shutdown = nullptr;
    s->close = smart_socket_close;

    DLOG(SOCKETS) << android::base::StringPrintf("SS(%d)", s->id);
    return s;
}

void connect_to_smartsocket(asocket* s) {
    DLOG(SOCKETS) << "Connecting to smart socket";
    asocket* ss = create_smart_socket();
    s->peer = ss;
    ss->peer = s;
    socket_ready(s);
}
#endif

size_t asocket::get_max_payload() const {
    size_t max_payload = MAX_PAYLOAD;
    if (transport) {
        max_payload = std::min(max_payload, transport->get_max_payload());
    }
    if (peer && peer->transport) {
        max_payload = std::min(max_payload, peer->transport->get_max_payload());
    }
    return max_payload;
}
