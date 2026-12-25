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

#include "transport.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <algorithm>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>

#include <adb/crypto/rsa_2048_key.h>
#include <adb/crypto/x509_generator.h>
#include <adb/tls/tls_connection.h>
#include <android-base/logging.h>
#include <android-base/parsenetaddress.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/thread_annotations.h>
#if defined(__ANDROID__) && !defined(__ANDROID_RECOVERY__)
#include <com_android_adbd_flags.h>
#endif
#include <diagnose_usb.h>
#include <fmt/format.h>

#include "adb.h"
#include "adb_auth.h"
#include "adb_io.h"
#include "adb_trace.h"
#include "adb_utils.h"
#include "fdevent/fdevent.h"
#include "sysdeps/chrono.h"

#if ADB_HOST
#include <google/protobuf/text_format.h>
#include "adb_host.pb.h"
#include "client/detach.h"
#include "client/usb.h"
#endif

using namespace adb::crypto;
using namespace adb::tls;
using namespace std::string_literals;
using android::base::ScopedLockAssertion;
using TlsError = TlsConnection::TlsError;

// CHECK_LOOPER_THREAD() reads fdevent_context::looper_thread_id_, which the checker refuses
// even inside __unsafe (PORT.md, sockets.cpp finding 6). A pointer to member is not a member
// expression, so the read goes through one here and the assertions stay.
__unsafe static void check_looper_thread(bool on_looper) {
    constexpr auto field = &fdevent_context::looper_thread_id_;
    const std::optional<uint64_t>& id = fdevent_get_ambient()->*field;
    if (!id) return;
    if (on_looper) {
        CHECK_EQ(*id, android::base::GetThreadId());
    } else {
        CHECK_NE(*id, android::base::GetThreadId());
    }
}
#undef CHECK_LOOPER_THREAD
#undef CHECK_NOT_LOOPER_THREAD
#define CHECK_LOOPER_THREAD() check_looper_thread(true)
#define CHECK_NOT_LOOPER_THREAD() check_looper_thread(false)

static void remove_transport(atransport* transport);
static void transport_destroy(atransport* transport);

// An atransport's Connection is shared through std::shared_ptr by the transport, the reconnect
// thread and the TLS handshake threads, and each implementation synchronizes itself
// (BlockingConnectionAdapter with its mutex). The checker refuses a non-const call through a
// shared_ptr unless the class is a monitor, which a class with subclasses cannot be, and it treats
// the shared_ptr as a borrow because Connection keeps a raw atransport*. These forwarders are
// where that trust is stated.
struct __unsafe ConnectionOf {
    // Upstream dereferenced a transport with no connection; this stops with a message instead.
    __unsafe static std::shared_ptr<Connection> of(const atransport* t) {
        std::shared_ptr<Connection> connection = const_cast<atransport*>(t)->connection();
        if (!connection) LOG(FATAL) << t->serial_name() << " has no connection";
        return connection;
    }

    __unsafe static void set_transport_to_self(atransport* t) {
        of(t)->SetTransport(t);
    }
    __unsafe static void clear_transport(atransport* t) {
        of(t)->SetTransport(nullptr);
    }
    __unsafe static bool start(atransport* t) {
        return of(t)->Start();
    }
    __unsafe static void stop(atransport* t) {
        of(t)->Stop();
    }
    __unsafe static void reset(atransport* t) {
        of(t)->Reset();
    }
    __unsafe static bool write(atransport* t, std::unique_ptr<apacket> p) {
        return of(t)->Write(std::move(p));
    }
    __unsafe static bool supports_detach(atransport* t) {
        return of(t)->SupportsDetach();
    }
    __unsafe static bool attach(atransport* t, std::string* error) {
        return of(t)->Attach(error);
    }
    __unsafe static bool detach(atransport* t, std::string* error) {
        return of(t)->Detach(error);
    }
    __unsafe static uint64_t negotiated_speed(const atransport* t) {
        return of(t)->NegotiatedSpeedMbps();
    }
    __unsafe static uint64_t max_speed(const atransport* t) {
        return of(t)->MaxSpeedMbps();
    }
#if ADB_HOST
    __unsafe static bool should_start_detached(atransport* t) {
        return ::should_start_detached(*of(t));
    }
#endif
};

// atransports are owned by these lists in all but name: they are created by `new` when a device
// shows up and freed by fdevent_unregister_transport on the main thread. Checked code has no
// owner type for that (other threads hold raw atransport* while they live), so the lists, the
// lock and the new/delete live in this trusted class. The lock is still recursive:
// transport_destroy holds it across Stop() and TrackTransport(), and kick_transport across Kick().
class __unsafe TransportRegistry {
  public:
    // By-value parameters: the checker takes a result to borrow from any reference argument.
    __unsafe static atransport* make_local() { return new atransport(kTransportLocal, kCsOffline); }
    __unsafe static atransport* make_usb(ConnectionState state) {
        return new atransport(kTransportUsb, state);
    }
    __unsafe static void free(atransport* t) { delete t; }

    // Runs f(t) with the lock held.
    template <class F>
    __unsafe static void locked(atransport* t, [[clang::noescape]] const F& f) {
        std::lock_guard<std::recursive_mutex> lock(lists().lock);
        f(t);
    }

    // Calls f on each registered transport (then each pending one, if asked) with the lock held,
    // until f returns false. Returns false if f did.
    template <class F>
    __unsafe static bool each(bool with_pending, [[clang::noescape]] const F& f) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        for (atransport* t : l.live) {
            if (!f(t)) return false;
        }
        if (with_pending) {
            for (atransport* t : l.pending) {
                if (!f(t)) return false;
            }
        }
        return true;
    }

    // each(), with a state object f may change: f(state, t).
    template <class S, class F>
    __unsafe static void each_with(bool with_pending, S& state, [[clang::noescape]] const F& f) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        for (atransport* t : l.live) {
            if (!f(state, t)) return;
        }
        if (with_pending) {
            for (atransport* t : l.pending) {
                if (!f(state, t)) return;
            }
        }
    }

    __unsafe static atransport* find_name(std::string name) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        for (atransport* t : l.live) {
            if (t->name == name) return t;
        }
        return nullptr;
    }

    __unsafe static atransport* find_id(TransportId id) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        for (atransport* t : l.live) {
            if (t->id == id) return t;
        }
        return nullptr;
    }

    __unsafe static bool contains(atransport* t) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        return std::find(l.live.begin(), l.live.end(), t) != l.live.end();
    }

    __unsafe static void add_pending(atransport* t) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        l.pending.push_front(t);
    }

    // Moves t from the pending list to the live one, if it is pending.
    __unsafe static void promote(atransport* t) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        auto it = std::find(l.pending.begin(), l.pending.end(), t);
        if (it != l.pending.end()) {
            l.pending.remove(t);
            l.live.push_front(t);
        }
    }

    __unsafe static void remove(atransport* t) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        l.live.remove(t);
        l.pending.remove(t);
    }

    // Adds t to the pending list unless a transport of the same name is pending or registered.
    // On a clash, returns the name of the list that has it and frees t.
    __unsafe static std::optional<std::string> add_pending_unless_named(atransport* t) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        for (const auto* list : {&l.pending, &l.live}) {
            for (atransport* other : *list) {
                if (other->name == t->name) {
                    delete t;
                    return std::string(list == &l.pending ? "pending" : "transport");
                }
            }
        }
        l.pending.push_front(t);
        return std::nullopt;
    }

#if ADB_HOST
    // Calls f(t) on the registered transports, in each_sorted order.
    template <class F>
    __unsafe static void each_sorted([[clang::noescape]] const F& f) {
        int unused = 0;
        each_sorted(unused, [&f](int&, const atransport* t) { f(t); });
    }

    // Calls f(state, t) on the registered transports, sorted by type and then name (stable, as
    // std::list::sort was), with the lock held.
    template <class S, class F>
    __unsafe static void each_sorted(S& state, [[clang::noescape]] const F& f) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        std::vector<const atransport*> v(l.live.begin(), l.live.end());
        std::stable_sort(v.begin(), v.end(), [](const atransport* x, const atransport* y) {
            if (x->type != y->type) {
                return x->type < y->type;
            }
            return x->name < y->name;
        });
        for (const atransport* t : v) f(state, t);
    }

    __unsafe static void remove_noperm_usb(usb_handle* usb) {
        Lists& l = lists();
        std::lock_guard<std::recursive_mutex> lock(l.lock);
        l.live.remove_if([usb](atransport* t) {
            return t->GetUsbHandle() == usb && t->GetConnectionState() == kCsNoPerm;
        });
    }
#endif

  private:
    struct Lists {
        std::recursive_mutex lock;
        // When a tranport is created, it is not started yet (and in the case of the host side,
        // it has not yet sent CNXN). These transports are staged in the pending list.
        std::list<atransport*> pending;
        std::list<atransport*> live;
    };

    // Leaked on purpose, like the globals it replaces, so exit() never runs a destructor.
    __unsafe static Lists& lists() {
        static Lists& l = *new Lists();
        return l;
    }
};


const char* const kFeatureDeviceTrackerProtoFormat = "devicetracker_proto_format";
const char* const kFeatureAppInfo = "app_info";  // Add information to track-app (package name, ...)
const char* const kFeatureServerStatus = "server_status";  // Ability to output server status
const char* const kFeatureTrackMdns = "track_mdns";        // Track and stream mdns services.

namespace {

#if ADB_HOST

// Tracks and handles atransport*s that are attempting reconnection.
// Trusted: it runs a std::thread (not on the checked list) over a queue of non-owning
// atransport*. Queued transports stay alive because only Run() and Stop() take them off the queue
// and only then post remove_transport. See PORT.md (transport.cpp findings) for its races.
class __unsafe ReconnectHandler {
  public:
    ReconnectHandler() = default;
    ~ReconnectHandler() = default;

    // Starts the ReconnectHandler thread.
    __unsafe void Start();

    // Requests the ReconnectHandler thread to stop.
    __unsafe void Stop();

    // Adds the atransport* to the queue of reconnect attempts.
    __unsafe void TrackTransport(atransport* transport);

    // Wake up the ReconnectHandler thread to have it check for kicked transports.
    __unsafe void CheckForKicked();

    // The one handler; leaked on purpose, like the global it replaces, so exit() never runs its
    // destructor.
    __unsafe static ReconnectHandler& Get();

  private:
    // The main thread loop.
    __unsafe void Run();

    // Tracks a reconnection attempt.
    struct ReconnectAttempt {
        atransport* transport;
        std::chrono::steady_clock::time_point reconnect_time;
        size_t attempts_left = 0;
    };
    // The queue order: due time, then the transport's address, as the original set compared.
    // A key of its own because a comparison taking an attempt (which holds a raw pointer) is
    // refused even when trusted.
    struct QueueKey {
        std::chrono::steady_clock::time_point reconnect_time;
        uintptr_t transport = 0;
        auto operator<=>(const QueueKey&) const = default;
    };
    __unsafe void Enqueue(ReconnectAttempt attempt) REQUIRES(reconnect_mutex_) {
        reconnect_queue_.emplace(
                QueueKey{attempt.reconnect_time, reinterpret_cast<uintptr_t>(attempt.transport)},
                attempt);
    }

    enum class Wake { Stop, Again, Due };
    struct Wakeup {
        Wake wake = Wake::Again;
        ReconnectAttempt attempt;
    };
    __unsafe Wakeup WaitForAttempt();

    // Only retry for up to one minute.
    static constexpr const std::chrono::seconds kDefaultTimeout = 3s;
    static constexpr const size_t kMaxAttempts = 20;

    // Protects all members.
    std::mutex reconnect_mutex_;
    bool running_ GUARDED_BY(reconnect_mutex_) = true;
    std::thread handler_thread_;
    std::condition_variable reconnect_cv_;
    std::map<QueueKey, ReconnectAttempt> reconnect_queue_ GUARDED_BY(reconnect_mutex_);

    DISALLOW_COPY_AND_ASSIGN(ReconnectHandler);
};

__unsafe void ReconnectHandler::Start() {
    CHECK_LOOPER_THREAD();
    handler_thread_ = std::thread(&ReconnectHandler::Run, this);
}

__unsafe void ReconnectHandler::Stop() {
    CHECK_LOOPER_THREAD();
    {
        std::lock_guard<std::mutex> lock(reconnect_mutex_);
        running_ = false;
    }
    reconnect_cv_.notify_one();
    handler_thread_.join();

    // Drain the queue to free all resources.
    std::lock_guard<std::mutex> lock(reconnect_mutex_);
    while (!reconnect_queue_.empty()) {
        ReconnectAttempt attempt = reconnect_queue_.begin()->second;
        reconnect_queue_.erase(reconnect_queue_.begin());
        remove_transport(attempt.transport);
    }
}

__unsafe void ReconnectHandler::TrackTransport(atransport* transport) {
    CHECK_LOOPER_THREAD();
    {
        std::lock_guard<std::mutex> lock(reconnect_mutex_);
        if (!running_) return;
        // Arbitrary sleep to give adbd time to get ready, if we disconnected because it exited.
        auto reconnect_time = std::chrono::steady_clock::now() + 250ms;
        Enqueue(ReconnectAttempt{transport, reconnect_time, ReconnectHandler::kMaxAttempts});
    }
    reconnect_cv_.notify_one();
}

__unsafe void ReconnectHandler::CheckForKicked() {
    reconnect_cv_.notify_one();
}

// One wait of Run(), split out so the condition variable wait starts a locked method.
__unsafe ReconnectHandler::Wakeup ReconnectHandler::WaitForAttempt() {
    // FIXME: libstdc++ (used on Windows) implements condition_variable with
    //        system_clock as its clock, so we're probably hosed if the clock changes,
    //        even if we use steady_clock throughout. This problem goes away once we
    //        switch to libc++.
    std::unique_lock<std::mutex> lock(reconnect_mutex_);
    // The first queued attempt's due time, or an hour from now when none is: the original waited
    // with no timeout then; waking hourly to find nothing is harmless.
    auto deadline = reconnect_queue_.empty() ? std::chrono::steady_clock::now() + 1h
                                             : reconnect_queue_.begin()->first.reconnect_time;
    reconnect_cv_.wait_until(lock, deadline);

    if (!running_) return {Wake::Stop, {}};

    // Scan the whole list for kicked transports, so that we immediately handle an explicit
    // disconnect request.
    for (auto it = reconnect_queue_.begin(); it != reconnect_queue_.end();) {
        if (it->second.transport->kicked()) {
            DLOG(TRANSPORT) << android::base::StringPrintf(
                    "transport %s was kicked. giving up on it.", it->second.transport->name.c_str());
            remove_transport(it->second.transport);
            it = reconnect_queue_.erase(it);
        } else {
            ++it;
        }
    }

    if (reconnect_queue_.empty()) return {Wake::Again, {}};

    // Go back to sleep if we either woke up spuriously, or we were woken up to remove
    // a kicked transport, and the first transport isn't ready for reconnection yet.
    auto now = std::chrono::steady_clock::now();
    if (reconnect_queue_.begin()->first.reconnect_time > now) {
        return {Wake::Again, {}};
    }

    Wakeup due{Wake::Due, reconnect_queue_.begin()->second};
    reconnect_queue_.erase(reconnect_queue_.begin());
    return due;
}

__unsafe void ReconnectHandler::Run() {
    while (true) {
        Wakeup wakeup = WaitForAttempt();
        if (wakeup.wake == Wake::Stop) return;
        if (wakeup.wake == Wake::Again) continue;
        ReconnectAttempt attempt = wakeup.attempt;
        DLOG(TRANSPORT) << android::base::StringPrintf("attempting to reconnect %s",
                                                       attempt.transport->name.c_str());

        switch (attempt.transport->Reconnect()) {
            case ReconnectResult::Retry: {
                DLOG(TRANSPORT) << android::base::StringPrintf("attempting to reconnect %s failed.",
                                                               attempt.transport->name.c_str());
                if (attempt.attempts_left == 0) {
                    DLOG(TRANSPORT) << android::base::StringPrintf(
                            "transport %s exceeded the number of retry attempts. giving up on it.",
                            attempt.transport->name.c_str());
                    remove_transport(attempt.transport);
                    continue;
                }

                std::lock_guard<std::mutex> lock(reconnect_mutex_);
                Enqueue(ReconnectAttempt{
                        attempt.transport,
                        std::chrono::steady_clock::now() + ReconnectHandler::kDefaultTimeout,
                        attempt.attempts_left - 1});
                continue;
            }

            case ReconnectResult::Success:
                DLOG(TRANSPORT) << android::base::StringPrintf("reconnection to %s succeeded.",
                                                               attempt.transport->name.c_str());
                register_transport(attempt.transport);
                continue;

            case ReconnectResult::Abort:
                DLOG(TRANSPORT) << android::base::StringPrintf(
                        "cancelling reconnection attempt to %s.", attempt.transport->name.c_str());
                remove_transport(attempt.transport);
                continue;
        }
    }
}

__unsafe ReconnectHandler& ReconnectHandler::Get() {
    static ReconnectHandler& h = *new ReconnectHandler();
    return h;
}

// Trusted: the handler keeps |t| until it reconnects or gives up, and destroys it only then.
__unsafe static void track_reconnect(atransport* t) {
    ReconnectHandler::Get().TrackTransport(t);
}

#endif

}  // namespace

// A process-wide counter: the checker has no non-thread_local mutable static.
__unsafe TransportId NextTransportId() {
    static std::atomic<TransportId> next(1);
    return next++;
}

void Connection::Reset() {
    LOG(INFO) << "Connection::Reset(): stopping";
    Stop();
}

// Trusted: reads the owner back pointer, the raw storage of an owner class.
__unsafe std::string Connection::Serial() const {
    return transport_.get() ? transport_->serial_name() : "<unknown>";
}


BlockingConnectionAdapter::BlockingConnectionAdapter(std::unique_ptr<BlockingConnection> connection)
    : state_(new State(std::move(connection))) {}

uint64_t BlockingConnectionAdapter::NegotiatedSpeedMbps() {
    return state_->underlying_->NegotiatedSpeedMbps();
}
uint64_t BlockingConnectionAdapter::MaxSpeedMbps() {
    return state_->underlying_->MaxSpeedMbps();
}


__unsafe BlockingConnectionAdapter::~BlockingConnectionAdapter() {
    DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): destructing";
    Stop();
    delete state_;
}

__unsafe bool BlockingConnectionAdapter::Start() {
    std::lock_guard<std::mutex> lock(state_->mutex_);
    if (state_->started_) {
        LOG(FATAL) << "BlockingConnectionAdapter(" << Serial() << "): started multiple times";
    }

    StartReadThread();

    state_->write_thread_ = std::thread([this]() {
        DLOG(ADB) << Serial() << ": write thread spawning";
        while (true) {
            std::unique_ptr<apacket> packet = NextWrite();
            if (!packet) {
                return;
            }

            if (!state_->underlying_->Write(packet.get())) {
                break;
            }
        }
        std::call_once(state_->error_flag_, [this]() { transport_->HandleError("write failed"); });
    });

    state_->started_ = true;
    return true;
}

// Waits for a packet to write; null once stopped.
__unsafe std::unique_ptr<apacket> BlockingConnectionAdapter::NextWrite() {
    std::unique_lock<std::mutex> lock(state_->mutex_);
    while (!state_->stopped_ && state_->write_queue_.empty()) state_->cv_.wait(lock);

    if (state_->stopped_) {
        return nullptr;
    }

    std::unique_ptr<apacket> packet = std::move(state_->write_queue_.front());
    state_->write_queue_.pop_front();
    return packet;
}

__unsafe void BlockingConnectionAdapter::StartReadThread() {
    state_->read_thread_ = std::thread([this]() {
        DLOG(ADB) << Serial() << ": read thread spawning";
        while (true) {
            auto packet = std::make_unique<apacket>();
            if (!state_->underlying_->Read(packet.get())) {
                DLOG(ADB) << Serial() << ": read failed";
                break;
            }

            bool got_stls_cmd = false;
            if (packet->msg.command == A_STLS) {
                got_stls_cmd = true;
            }

            transport_->HandleRead(std::move(packet));

            // If we received the STLS packet, we are about to perform the TLS
            // handshake. So this read thread must stop and resume after the
            // handshake completes otherwise this will interfere in the process.
            if (got_stls_cmd) {
                DLOG(ADB) << Serial() << ": Received STLS packet. Stopping read thread.";
                return;
            }
        }
        std::call_once(state_->error_flag_, [this]() { transport_->HandleError("read failed"); });
    });
}

__unsafe bool BlockingConnectionAdapter::DoTlsHandshake(RSA* key, std::string* auth_key) {
    std::lock_guard<std::mutex> lock(state_->mutex_);
    if (state_->read_thread_.joinable()) {
        state_->read_thread_.join();
    }
    // A Stop() that ran between the STLS packet and this lock has already taken and joined the
    // threads; a read thread started now would never be joined, and ~std::thread on it aborts.
    if (state_->stopped_) {
        return false;
    }
    bool success = state_->underlying_->DoTlsHandshake(key, auth_key);
    StartReadThread();
    return success;
}

__unsafe void BlockingConnectionAdapter::Reset() {
    {
        std::lock_guard<std::mutex> lock(state_->mutex_);
        if (!state_->started_) {
            DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): not started";
            return;
        }

        if (state_->stopped_) {
            DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): already stopped";
            return;
        }
    }

    DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): resetting";
    state_->underlying_->Reset();
    Stop();
}

__unsafe void BlockingConnectionAdapter::Stop() {
    {
        std::lock_guard<std::mutex> lock(state_->mutex_);
        if (!state_->started_) {
            DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): not started";
            return;
        }

        if (state_->stopped_) {
            DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): already stopped";
            return;
        }

        state_->stopped_ = true;
    }

    DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): stopping";

    state_->underlying_->Close();
    state_->cv_.notify_one();

    // Move the threads out into locals with the lock taken, and then unlock to let them exit.
    std::thread read_thread;
    std::thread write_thread;

    {
        std::lock_guard<std::mutex> lock(state_->mutex_);
        read_thread = std::move(state_->read_thread_);
        write_thread = std::move(state_->write_thread_);
    }

    read_thread.join();
    write_thread.join();

    DLOG(ADB) << "BlockingConnectionAdapter(" << Serial() << "): stopped";
    std::call_once(state_->error_flag_, [this]() { transport_->HandleError("requested stop"); });
}

__unsafe bool BlockingConnectionAdapter::Write(std::unique_ptr<apacket> packet) {
    {
        std::lock_guard<std::mutex> lock(state_->mutex_);
        state_->write_queue_.emplace_back(std::move(packet));
    }

    state_->cv_.notify_one();
    return true;
}

ConnectionSlot::ConnectionSlot() : state_(new State()) {}
ConnectionSlot::~ConnectionSlot() {
    delete state_;
}
std::shared_ptr<Connection> ConnectionSlot::get() const {
    std::lock_guard<std::mutex> lock(state_->mutex_);
    return state_->connection_;
}
void ConnectionSlot::set(std::shared_ptr<Connection> connection) {
    std::lock_guard<std::mutex> lock(state_->mutex_);
    state_->connection_ = std::move(connection);
}

FdConnection::FdConnection(unique_fd fd) : fd_(std::move(fd)) {}

FdConnection::~FdConnection() {}

__unsafe bool FdConnection::DispatchRead(std::span<char> buf) {
    if (tls_ != nullptr) {
        // The TlsConnection doesn't allow 0 byte reads
        if (buf.empty()) {
            return true;
        }
        return tls_->ReadFully(buf.data(), buf.size());
    }

    return ReadFdExactly(fd_.get(), buf.data(), buf.size());
}

__unsafe bool FdConnection::DispatchWrite(std::span<const char> buf) {
    if (tls_ != nullptr) {
        // The TlsConnection doesn't allow 0 byte writes
        if (buf.empty()) {
            return true;
        }
        return tls_->WriteFully(std::string_view(buf.data(), buf.size()));
    }

    return WriteFdExactly(fd_.get(), buf.data(), buf.size());
}

// The wire header is the in-memory amessage, read and written as its bytes.
__unsafe static std::span<char> message_bytes(amessage& msg [[clang::lifetimebound]]) {
    return {reinterpret_cast<char*>(&msg), sizeof(msg)};
}

// The first len bytes of a payload. Write sends msg.data_length bytes, not payload.size(); every
// sender sets the two equal, which the CHECK states.
__unsafe static std::span<char> payload_bytes(apacket::payload_type& payload
                                              [[clang::lifetimebound]],
                                              size_t len) {
    CHECK_LE(len, payload.size());
    return {payload.data(), len};
}

bool FdConnection::Read(apacket* packet) {
    if (!DispatchRead(message_bytes(packet->msg))) {
        DLOG(TRANSPORT) << "remote local: read terminated (message)";
        return false;
    }

    if (packet->msg.data_length > MAX_PAYLOAD) {
        DLOG(TRANSPORT) << android::base::StringPrintf(
                "remote local: read overflow (data length = %" PRIu32 ")", packet->msg.data_length);
        return false;
    }

    packet->payload.resize(packet->msg.data_length);

    if (!DispatchRead(payload_bytes(packet->payload, packet->payload.size()))) {
        DLOG(TRANSPORT) << "remote local: terminated (data)";
        return false;
    }

    return true;
}

bool FdConnection::Write(apacket* packet) {
    if (!DispatchWrite(message_bytes(packet->msg))) {
        DLOG(TRANSPORT) << "remote local: write terminated";
        return false;
    }

    if (packet->msg.data_length) {
        if (!DispatchWrite(payload_bytes(packet->payload, packet->msg.data_length))) {
            DLOG(TRANSPORT) << "remote local: write terminated";
            return false;
        }
    }

    return true;
}

#if ADB_HOST
__unsafe bool FdConnection::DoTlsHandshake(RSA* key, std::string*) {
    // DoTlsHandshake can be a long operation, and should not block the fdevent thread.
    CHECK_NOT_LOOPER_THREAD();

    bssl::UniquePtr<EVP_PKEY> evp_pkey(EVP_PKEY_new());
    if (!EVP_PKEY_set1_RSA(evp_pkey.get(), key)) {
        LOG(ERROR) << "EVP_PKEY_set1_RSA failed";
        return false;
    }
    auto x509 = GenerateX509Certificate(evp_pkey.get());
    auto x509_str = X509ToPEMString(x509.get());
    auto evp_str = Key::ToPEMString(evp_pkey.get());

    int osh = cast_handle_to_int(adb_get_os_handle(fd_));
    tls_ = TlsConnection::Create(TlsConnection::Role::Client, x509_str, evp_str, osh);
    CHECK(tls_);
    // Unreachable after the CHECK; the checker does not read CHECK as a null test.
    if (!tls_) return false;

    // TLS 1.3 gives the client no message if the server rejected the
    // certificate. This will enable a check in the tls connection to check
    // whether the client certificate got rejected. Note that this assumes
    // that, on handshake success, the server speaks first.
    tls_->EnableClientPostHandshakeCheck(true);
    // Add callback to set the certificate when server issues the
    // CertificateRequest.
    tls_->SetCertificateCallback(adb_tls_set_certificate);
    // Allow any server certificate
    tls_->SetCertVerifyCallback([](X509_STORE_CTX*) { return 1; });

    // Time the handshake out as adbd does: BlockingConnectionAdapter holds its mutex for the
    // whole handshake, so a peer that sends STLS and then stalls would block every Kick() and
    // Stop() of this transport, and with them the fdevent thread, for as long as it stalls.
    struct timeval timeout;
    timeout.tv_sec = 3;
    timeout.tv_usec = 0;
    if (adb_setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        PLOG(ERROR) << "failed to set TLS handshake read timeout";
    }
    if (adb_setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        PLOG(ERROR) << "failed to set TLS handshake write timeout";
    }

    auto err = tls_->DoHandshake();

    timeout.tv_sec = 0;
    timeout.tv_usec = 0;
    adb_setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    adb_setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (err == TlsError::Success) {
        return true;
    }

    tls_.reset();
    return false;
}
#else
__unsafe bool FdConnection::DoTlsHandshake(RSA* key, std::string* auth_key) {
    // DoTlsHandshake can be a long operation, and should not block the fdevent thread.
    CHECK_NOT_LOOPER_THREAD();

    bssl::UniquePtr<EVP_PKEY> evp_pkey(EVP_PKEY_new());
    if (!EVP_PKEY_set1_RSA(evp_pkey.get(), key)) {
        LOG(ERROR) << "EVP_PKEY_set1_RSA failed";
        return false;
    }
    auto x509 = GenerateX509Certificate(evp_pkey.get());
    auto x509_str = X509ToPEMString(x509.get());
    auto evp_str = Key::ToPEMString(evp_pkey.get());

    int osh = cast_handle_to_int(adb_get_os_handle(fd_));
    tls_ = TlsConnection::Create(TlsConnection::Role::Server, x509_str, evp_str, osh);
    CHECK(tls_);

    // Add callback to check certificate against a list of known public keys
    tls_->SetCertVerifyCallback(
            [auth_key](X509_STORE_CTX* ctx) { return adbd_tls_verify_cert(ctx, auth_key); });
    // Add the list of allowed client CA issuers
    auto ca_list = adbd_tls_client_ca_list();
    tls_->SetClientCAList(ca_list.get());

    // Set a timeout for the TLS handshake to prevent a malicious or slow client
    // from blocking this thread indefinitely.
    struct timeval timeout;
    timeout.tv_sec = 3;
    timeout.tv_usec = 0;
    if (adb_setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        PLOG(ERROR) << "failed to set TLS handshake read timeout";
    }
    if (adb_setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        PLOG(ERROR) << "failed to set TLS handshake write timeout";
    }

    auto err = tls_->DoHandshake();

    // Reset the timeout after the handshake is done.
    timeout.tv_sec = 0;
    timeout.tv_usec = 0;
    adb_setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    adb_setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (err == TlsError::Success) {
        return true;
    }

    tls_.reset();
    return false;
}
#endif

void FdConnection::Close() {
    adb_shutdown(fd_.get());
    fd_.reset();
}

// The command word as its four ASCII bytes, for packet logs.
__unsafe static std::string command_chars(const uint32_t& command) {
    const char* c = reinterpret_cast<const char*>(&command);
    return std::string(c, 4);
}

void send_packet(apacket* p, atransport* t) {
    DLOG(PACKETS) << "packet --> " << command_chars(p->msg.command);

    p->msg.magic = p->msg.command ^ 0xffffffff;
    // compute a checksum for connection/auth packets for compatibility reasons
    if (t->get_protocol_version() >= A_VERSION_SKIP_CHECKSUM) {
        p->msg.data_check = 0;
    } else {
        p->msg.data_check = calculate_apacket_checksum(p);
    }

    DLOG(TRANSPORT) << dump_packet(t->name, "to remote", *p);

    if (t == nullptr) {
        LOG(FATAL) << "Transport is null";
    }

    if (t->Write(p) != 0) {
        DLOG(TRANSPORT) << android::base::StringPrintf(
                "%s: failed to enqueue packet, closing transport", t->name.c_str());
        t->Kick();
    }
}

void kick_transport(atransport* t, bool reset) {
    // As kick_transport() can be called from threads without guarantee that t is valid,
    // check if the transport is in transport_list first. The lock is held across the Kick so
    // fdevent_unregister_transport cannot take t off the list and free it meanwhile.
    //
    // TODO(jmgao): WTF? Is this actually true?
    TransportRegistry::locked(t, [reset](atransport* t) {
        if (TransportRegistry::contains(t)) {
            if (reset) {
                t->Reset();
            } else {
                t->Kick();
            }
        }
    });

#if ADB_HOST
    ReconnectHandler::Get().CheckForKicked();
#endif
}

// fdevent_run_on_looper takes a std::function, which the checker refuses to hold a raw
// atransport*. The transports passed here are freed only on the looper, by
// fdevent_unregister_transport, which is itself posted behind them.
__unsafe static void run_on_looper(void (*fn)(atransport*), atransport* t) {
    // Carried as an integer: the std::function rule is enforced even in __unsafe code.
    uintptr_t addr = reinterpret_cast<uintptr_t>(t);
    fdevent_run_on_looper([fn, addr]() { fn(reinterpret_cast<atransport*>(addr)); });
}

#if ADB_HOST

/* this adds support required by the 'track-devices' service.
 * this is used to send the content of "list_transport" to any
 * number of client connections that want it through a single
 * live TCP connection
 */
static void device_tracker_close(asocket* socket);
static int device_tracker_enqueue(asocket* socket, apacket::payload_type);
static void device_tracker_ready(asocket* socket);

// A device_tracker embeds its asocket first, is reached back from that asocket*, frees itself
// in close(), and sits on an intrusive list: the casts, the list and new/delete live here.
// All of it runs on the main thread (the socket layer and update_transports are looper-only).
class __unsafe DeviceTrackers {
    struct device_tracker {
        asocket socket;
        bool update_needed = false;
        TrackerOutputType output_type = SHORT_TEXT;
        device_tracker* next = nullptr;
    };

  public:
    __unsafe static asocket* make(TrackerOutputType output_type) {
        device_tracker* tracker = new device_tracker();
        tracker->socket.enqueue = device_tracker_enqueue;
        tracker->socket.ready = device_tracker_ready;
        tracker->socket.close = device_tracker_close;
        tracker->update_needed = true;
        tracker->output_type = output_type;

        tracker->next = lists().head;
        lists().head = tracker;
        return &tracker->socket;
    }

    __unsafe static void remove_and_free(asocket* socket) {
        device_tracker* tracker = from(socket);
        device_tracker** pnode = &lists().head;
        while (*pnode) {
            if (*pnode == tracker) {
                *pnode = tracker->next;
                break;
            }
            pnode = &(*pnode)->next;
        }
        delete tracker;
    }

    __unsafe static bool take_update_needed(asocket* socket) {
        return std::exchange(from(socket)->update_needed, false);
    }

    __unsafe static TrackerOutputType output_type(asocket* socket) {
        return from(socket)->output_type;
    }

    // Calls f on each tracker's socket. f may free that tracker (and only that one), so the
    // next one is read first.
    template <class F>
    __unsafe static void each([[clang::noescape]] F&& f) {
        device_tracker* tracker = lists().head;
        while (tracker != nullptr) {
            device_tracker* next = tracker->next;
            f(&tracker->socket);
            tracker = next;
        }
    }

    // Closes the peer of a closing tracker, as the peer would otherwise point at freed memory.
    __unsafe static void close_peer(asocket* socket) {
        asocket* peer = socket->peer.get();
        if (peer) {
            peer->peer = nullptr;
            peer->close(peer);
        }
    }

    __unsafe static int enqueue_to_peer(asocket* socket, apacket::payload_type data) {
        asocket* peer = socket->peer.get();
        return peer->enqueue(peer, std::move(data));
    }

  private:
    __unsafe static device_tracker* from(asocket* socket) {
        return reinterpret_cast<device_tracker*>(socket);
    }
    struct Lists {
        device_tracker* head = nullptr;
    };
    __unsafe static Lists& lists() {
        static Lists l;
        return l;
    }
};

static void device_tracker_close(asocket* socket) {
    DLOG(TRANSPORT) << "device tracker removed";
    DeviceTrackers::close_peer(socket);
    DeviceTrackers::remove_and_free(socket);
}

static int device_tracker_enqueue(asocket* socket, apacket::payload_type) {
    /* you can't read from a device tracker, close immediately */
    device_tracker_close(socket);
    return -1;
}

// The 4-hex-digit length prefix as snprintf("%04x") into a 5-byte buffer wrote it: a length
// past 0xffff keeps only its first four digits.
static std::string length_prefix(size_t n) {
    const std::string_view digits = "0123456789abcdef";
    std::string hex;
    do {
        hex.insert(0, 1, digits[n % 16]);
        n /= 16;
    } while (n != 0);
    while (hex.size() < 4) hex.insert(0, 1, '0');
    return hex.substr(0, 4);
}

static int device_tracker_send(asocket* socket, const std::string& string) {
    std::string prefix = length_prefix(string.size());
    apacket::payload_type data(4 + string.size());
    for (size_t i = 0; i < 4; ++i) data[i] = prefix[i];
    for (size_t i = 0; i < string.size(); ++i) data[4 + i] = string[i];
    return DeviceTrackers::enqueue_to_peer(socket, std::move(data));
}

static void device_tracker_ready(asocket* socket) {
    // We want to send the device list when the tracker connects
    // for the first time, even if no update occurred.
    if (DeviceTrackers::take_update_needed(socket)) {
        device_tracker_send(socket, list_transports(DeviceTrackers::output_type(socket)));
    }
}

asocket* create_device_tracker(TrackerOutputType output_type) {
    DLOG(TRANSPORT) << "device tracker created";
    return DeviceTrackers::make(output_type);
}

using TransportPredicate = std::function<bool(const atransport*)>;

// Trusted: a std::function given a raw pointer. The caller's predicate may read |t| during the call.
__unsafe static bool holds(const TransportPredicate& predicate, const atransport* t) {
    return predicate(t);
}

// Check if all of the USB transports are connected.
bool iterate_transports(std::function<bool(const atransport*)> fn) {
    const auto& f = fn;
    return TransportRegistry::each(true, [&f](atransport* t) { return holds(f, t); });
}

// Call this function each time the transport list has changed.
void update_transports() {
    update_transport_status();

    // Notify `adb track-devices` clients.
    // This may destroy the tracker if the connection is closed.
    DeviceTrackers::each([](asocket* socket) {
        device_tracker_send(socket, list_transports(DeviceTrackers::output_type(socket)));
    });
}

#else

void update_transports() {
    // Nothing to do on the device side.
}

#endif  // ADB_HOST

static void fdevent_unregister_transport(atransport* t) {
    DLOG(TRANSPORT) << "unregistering transport: " << t->name;

    TransportRegistry::remove(t);

    ConnectionOf::clear_transport(t);
    TransportRegistry::free(t);

    update_transports();
}

static void fdevent_register_transport(atransport* t) {
#if ADB_HOST
    // A kick that lands while the reconnect thread is inside Reconnect() stops a connection that
    // was not started yet, so it does nothing; starting it now would bring back a transport the
    // user disconnected, and leave it unkickable (kicked_ is already set).
    if (t->kicked()) {
        DLOG(TRANSPORT) << "transport " << t->name << " was kicked before it started";
        remove_transport(t);
        return;
    }
#endif
    auto state = to_string(t->GetConnectionState());
    DLOG(TRANSPORT) << "registering: " << t->name << " state=" << state << " type=" << t->type;

    /* don't create transport threads for inaccessible devices */
    if (t->GetConnectionState() != kCsNoPerm) {
        ConnectionOf::set_transport_to_self(t);

#if ADB_HOST
        if (t->type == kTransportUsb && ConnectionOf::should_start_detached(t)) {
            DLOG(TRANSPORT) << "Force-detaching transport:" << t->name;
            t->SetConnectionState(kCsDetached);
        }

        DLOG(TRANSPORT) << "transport:" << t->name << "(" << state << ")";
        if (t->GetConnectionState() != kCsDetached) {
            DLOG(TRANSPORT) << "Starting transport:" << t->name;
            if (ConnectionOf::start(t)) {
                send_connect(t);
            } else {
                DLOG(TRANSPORT) << "transport:" << t->name << " failed to start.";
                // Unregister it: left in pending_list, it would never be freed and would make
                // every later connect to the same serial fail with EALREADY.
                remove_transport(t);
                return;
            }
        }
#else
        DLOG(TRANSPORT) << "Starting transport:" << t->name;
        ConnectionOf::start(t);
#endif
    }

    TransportRegistry::promote(t);

    update_transports();
}

#if ADB_HOST
void init_reconnect_handler() {
    ReconnectHandler::Get().Start();
}
#endif

void kick_all_transports() {
#if ADB_HOST
    ReconnectHandler::Get().Stop();
#endif
    // To avoid only writing part of a packet to a transport after exit, kick all transports.
    TransportRegistry::each(false, [](atransport* t) {
        t->Kick();
        return true;
    });
}

void kick_all_tcp_tls_transports() {
    TransportRegistry::each(false, [](atransport* t) {
        if (t->IsTcpDevice() && t->use_tls) {
            t->Kick();
        }
        return true;
    });
}

#if !ADB_HOST
void kick_all_transports_by_auth_key(std::string_view auth_key) {
    TransportRegistry::each(false, [auth_key](atransport* t) {
        if (auth_key == t->auth_key) {
            t->Kick();
        }
        return true;
    });
}
#endif

void register_transport(atransport* transport) {
    run_on_looper(fdevent_register_transport, transport);
}

static void remove_transport(atransport* transport) {
    run_on_looper(fdevent_unregister_transport, transport);
}

static void transport_destroy(atransport* t) {
    CHECK_LOOPER_THREAD();
    CHECK(t != nullptr);

    TransportRegistry::locked(t, [](atransport* t) {
        DLOG(TRANSPORT) << "destroying transport " << t->serial_name();
        ConnectionOf::stop(t);
#if ADB_HOST
        if (t->IsTcpDevice() && !t->kicked()) {
            DLOG(TRANSPORT) << "transport: " << t->name << " destroy (attempting reconnection)";

            // We need to clear the transport's keys, so that on the next connection, it tries
            // again from the beginning.
            t->ResetKeys();
            track_reconnect(t);
            return;
        }
#endif

        DLOG(TRANSPORT) << "transport: " << t->name << " destroy (kicking and closing)";
        remove_transport(t);
    });
}

#if ADB_HOST
// True if to_test is prefix followed by qual (with non-alphanumerics as '_' if sanitize_qual).
// The original walked to_test.c_str() in step with qual, so a qual with an embedded NUL (the
// device's banner is not checked for one) matched the terminator and read past it.
static bool qual_match(std::string_view to_test, std::string_view prefix, const std::string& qual,
                       bool sanitize_qual) {
    if (to_test.empty()) /* Return true if both the qual and to_test are empty strings. */
        return qual.empty();

    if (qual.empty()) return false;

    if (!to_test.starts_with(prefix)) return false;
    to_test.remove_prefix(prefix.size());
    if (to_test.size() != qual.size()) return false;

    for (size_t i = 0; i < qual.size(); ++i) {
        char ch = qual[i];
        if (sanitize_qual && !isalnum(ch)) ch = '_';
        if (ch != to_test[i]) return false;
    }
    return true;
}

// Contains either a device serial string or a USB device address like "usb:2-6". Set once by
// main() before any thread starts, then read from the USB threads.
struct __unsafe OneDevice {
    struct State {
        const char* device = nullptr;
    };
    __unsafe static State& state() {
        static State s;
        return s;
    }
    __unsafe static std::optional<std::string> get() {
        if (!state().device) return std::nullopt;
        return std::string(state().device);
    }
};

__unsafe void transport_set_one_device(const char* adb_one_device) {
    OneDevice::state().device = adb_one_device;
}

__unsafe const char* transport_get_one_device() {
    return OneDevice::state().device;
}

bool transport_server_owns_device(std::string_view serial) {
    std::optional<std::string> one = OneDevice::get();
    if (!one) {
        // If the server doesn't own one device, server owns all devices.
        return true;
    }
    return serial == *one;
}

bool transport_server_owns_device(std::string_view dev_path, std::string_view serial) {
    std::optional<std::string> one = OneDevice::get();
    if (!one) {
        // If the server doesn't own one device, server owns all devices.
        return true;
    }
    return serial == *one || dev_path == *one;
}

namespace {
// What acquire_one_transport's scan has found so far; held by id, the lambda cannot keep a
// pointer.
struct TransportChoice {
    TransportId id = 0;
    ConnectionState state = kCsAny;
    bool ambiguous = false;
    std::string error;
};
}  // namespace

static bool choose_transport(TransportChoice& c, const atransport* t, TransportType type,
                             const std::optional<std::string>& transport_name,
                             TransportId transport_id) {
    if (t->GetConnectionState() == kCsNoPerm) {
        c.error = UsbNoPermissionsLongHelpText();
        return true;
    }

    if (transport_id) {
        if (t->id == transport_id) {
            c.id = t->id;
            c.state = t->GetConnectionState();
            return false;
        }
    } else if (transport_name) {
        if (t->MatchesTarget(*transport_name)) {
            if (c.id) {
                c.error = "more than one device with serial " + *transport_name;
                c.ambiguous = true;
                c.id = 0;
                return false;
            }
            c.id = t->id;
            c.state = t->GetConnectionState();
        }
    } else {
        if (type == kTransportUsb && t->type == kTransportUsb) {
            if (c.id) {
                c.error = "more than one USB device";
                c.ambiguous = true;
                c.id = 0;
                return false;
            }
            c.id = t->id;
            c.state = t->GetConnectionState();
        } else if (type == kTransportLocal && t->type == kTransportLocal) {
            if (c.id) {
                c.error = "more than one emulator";
                c.ambiguous = true;
                c.id = 0;
                return false;
            }
            c.id = t->id;
            c.state = t->GetConnectionState();
        } else if (type == kTransportAny) {
            if (c.id) {
                c.error = "more than one device/emulator";
                c.ambiguous = true;
                c.id = 0;
                return false;
            }
            c.id = t->id;
            c.state = t->GetConnectionState();
        }
    }
    return true;
}

// The C-string arguments of acquire_one_transport, as owned strings.
__unsafe static std::optional<std::string> opt_string(const char* s) {
    if (!s) return std::nullopt;
    return std::string(s);
}
__unsafe static void set_flag(bool* flag) {
    if (flag) *flag = true;
}

atransport* acquire_one_transport(TransportType type, const char* transport_name_arg,
                                  TransportId transport_id, bool* is_ambiguous,
                                  std::string* error_out, bool accept_any_state,
                                  ConnectionState* state_out) {
    const std::optional<std::string> transport_name = opt_string(transport_name_arg);
    TransportChoice choice;
    if (transport_id != 0) {
        choice.error = "no device with transport id '" + std::to_string(transport_id) + "'";
    } else if (transport_name) {
        choice.error = "device '" + *transport_name + "' not found";
    } else if (type == kTransportLocal) {
        choice.error = "no emulators found";
    } else if (type == kTransportAny) {
        choice.error = "no devices/emulators found";
    } else {
        choice.error = "no devices found";
    }

    TransportRegistry::each_with(
            false, choice,
            [type, &transport_name, transport_id](TransportChoice& c, const atransport* t) {
                TransportChoice next = std::move(c);
                const bool more = choose_transport(next, t, type, transport_name, transport_id);
                c = std::move(next);
                return more;
            });
    if (choice.ambiguous) set_flag(is_ambiguous);
    atransport* result = choice.id ? TransportRegistry::find_id(choice.id) : nullptr;

    if (result && !accept_any_state) {
        // The caller requires an active transport.
        // Make sure that we're actually connected. The state was read under the transport lock:
        // callers off the main thread (wait-for-*) may see result freed by now.
        ConnectionState state = choice.state;
        switch (state) {
            case kCsConnecting:
                choice.error = "device still connecting";
                result = nullptr;
                break;

            case kCsAuthorizing:
                choice.error = "device still authorizing";
                result = nullptr;
                break;

            case kCsUnauthorized: {
                choice.error = "device unauthorized.\n";
                choice.error += "This adb server's $ADB_VENDOR_KEYS is ";
                if (const char* keys = std::getenv("ADB_VENDOR_KEYS")) {
                    choice.error += std::string(keys);
                } else {
                    choice.error += "not set";
                }
                choice.error += "\n";
                choice.error += "Try 'adb kill-server' if that seems wrong.\n";
                choice.error += "Otherwise check for a confirmation dialog on your device.";
                result = nullptr;
                break;
            }

            case kCsOffline:
                choice.error = "device offline";
                result = nullptr;
                break;

            default:
                break;
        }
    }

    if (result) {
        if (state_out) *state_out = choice.state;
        choice.error = "success";
    }
    *error_out = std::move(choice.error);

    return result;
}

std::optional<ConnectionState> ConnectionWaitable::WaitForConnection(
        std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex_);
    bool ready = cv_.wait_for(lock, timeout,
                              [this]() REQUIRES(mutex_) { return connection_established_ready_; });
    if (!ready || !connection_established_) return std::nullopt;
    return state_;
}

void ConnectionWaitable::SetConnectionEstablished(bool success, ConnectionState state) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (connection_established_ready_) return;
    connection_established_ready_ = true;
    connection_established_ = success;
    state_ = state;
    DLOG(TRANSPORT) << "connection established with " << success;
    // Notified with the lock held now; the waiter still wakes once the lock is released.
    cv_.notify_one();
}
#endif

atransport::~atransport() {
#if ADB_HOST
    // If the connection callback had not been run before, run it now.
    // (atransport cannot be moved, so the pointer is set; the checker cannot see that.)
    if (connection_waitable_) connection_waitable_->SetConnectionEstablished(false);
#endif
}

// send_packet hands over a raw apacket it owns from here on.
__unsafe static std::unique_ptr<apacket> adopt_packet(apacket* p) {
    return std::unique_ptr<apacket>(p);
}

int atransport::Write(apacket* p) {
    return ConnectionOf::write(this, adopt_packet(p)) ? 0 : -1;
}

void atransport::Reset() {
    if (!kicked_.exchange(true)) {
        LOG(INFO) << "resetting transport " << id << " " << this->name;
        ConnectionOf::reset(this);
    }
}

void atransport::Kick() {
    if (!kicked_.exchange(true)) {
        LOG(INFO) << "kicking transport " << id << " " << this->name;
        ConnectionOf::stop(this);
    }
}

ConnectionState atransport::GetConnectionState() const {
    return connection_state_;
}

void atransport::SetConnectionState(ConnectionState state) {
    CHECK_LOOPER_THREAD();
    connection_state_ = state;
    update_transports();
}

#if ADB_HOST
bool atransport::Attach(std::string* error) {
    DLOG(TRANSPORT) << android::base::StringPrintf("%s: attach", name.c_str());
    CHECK_LOOPER_THREAD();

    if (!ConnectionOf::supports_detach(this)) {
        *error = "attach/detach not supported";
        return false;
    }

    if (GetConnectionState() != ConnectionState::kCsDetached) {
        *error = android::base::StringPrintf("transport %s is not detached", name.c_str());
        return false;
    }

    ResetKeys();

    if (!ConnectionOf::attach(this, error)) {
        return false;
    }

    send_connect(this);
    return true;
}

bool atransport::Detach(std::string* error) {
    DLOG(TRANSPORT) << android::base::StringPrintf("%s: detach", name.c_str());
    CHECK_LOOPER_THREAD();

    if (!ConnectionOf::supports_detach(this)) {
        *error = "attach/detach not supported!";
        return false;
    }

    if (GetConnectionState() == ConnectionState::kCsDetached) {
        *error = android::base::StringPrintf("transport %s is already detached", name.c_str());
        return false;
    }

    handle_offline(this);

    if (!ConnectionOf::detach(this, error)) {
        return false;
    }

    this->SetConnectionState(kCsDetached);
    return true;
}
#endif  // ADB_HOST

void atransport::SetConnection(std::shared_ptr<Connection> connection) {
    connection_.set(std::move(connection));
}

// Posts handle_packet(p, t) to the looper, which takes ownership of p. t outlives it: t is freed by
// fdevent_unregister_transport, posted only after Stop() has joined the thread calling this.
__unsafe static void post_packet(atransport* t, std::unique_ptr<apacket> p) {
    uintptr_t packet = reinterpret_cast<uintptr_t>(p.release());
    uintptr_t addr = reinterpret_cast<uintptr_t>(t);
    fdevent_run_on_looper([packet, addr]() {
        handle_packet(reinterpret_cast<apacket*>(packet), reinterpret_cast<atransport*>(addr));
    });
}

static void offline_and_destroy(atransport* t) {
    handle_offline(t);
    transport_destroy(t);
}

bool atransport::HandleRead(std::unique_ptr<apacket> p) {
    if (!check_header(p.get(), this)) {
        DLOG(TRANSPORT) << android::base::StringPrintf("%s: remote read: bad header", name.c_str());
        return false;
    }

    DLOG(TRANSPORT) << dump_packet(name, "from remote", *p);

    // This needs to run on the looper thread since the associated fdevent
    // message pump exists in that context.
    post_packet(this, std::move(p));

    return true;
}

void atransport::HandleError(const std::string& error) {
    LOG(INFO) << serial_name() << ": connection terminated: " << error;
    run_on_looper(offline_and_destroy, this);
}

void atransport::update_version(int version, size_t payload) {
    protocol_version = std::min(version, A_VERSION);
    max_payload = std::min(payload, MAX_PAYLOAD);
}

int atransport::get_protocol_version() const {
    return protocol_version;
}

int atransport::get_tls_version() const {
    return tls_version;
}

size_t atransport::get_max_payload() const {
    return max_payload;
}

#if ADB_HOST
static bool read_burst_mode() {
    if (const char* env = std::getenv("ADB_BURST_MODE")) {
        std::string value = env;
        return value == "1";
    }
    return false;
}

bool burst_mode_enabled() {
    static const bool result = read_burst_mode();
    return result;
}
#endif

const FeatureSet& supported_features() {
    [[clang::no_destroy]] static const FeatureSet features([]() {
        // Increment ADB_SERVER_VERSION when adding a feature that adbd needs
        // to know about. Otherwise, the client can be stuck running an old
        // version of the server even after upgrading their copy of adb.
        // (http://b/24370690)

        // clang-format off
        FeatureSet result {
            kFeatureShell2,
            kFeatureCmd,
            kFeatureStat2,
            kFeatureLs2,
            kFeatureFixedPushMkdir,
            kFeatureApex,
            kFeatureAbb,
            kFeatureFixedPushSymlinkTimestamp,
            kFeatureAbbExec,
            kFeatureRemountShell,
            kFeatureTrackApp,
            kFeatureSendRecv2,
            kFeatureSendRecv2Brotli,
            kFeatureSendRecv2LZ4,
            kFeatureSendRecv2Zstd,
            kFeatureSendRecv2DryRunSend,

            kFeatureDeviceTrackerProtoFormat,
            kFeatureDevRaw,
            kFeatureAppInfo,
            kFeatureServerStatus,
            kFeatureTrackMdns,
        };
        // clang-format on

#if defined(__ANDROID__) && !defined(__ANDROID_RECOVERY__)
        if (com_android_adbd_flags_support_auto_setup_adb_over_wifi()) {
            if (__builtin_available(android 38, *)) {
                result.push_back(kFeatureAutoSetupAdbOverWifi);
            }
        }
#endif
#if ADB_HOST
        if (burst_mode_enabled()) {
            result.push_back(kFeatureDelayedAck);
        }
#else
        result.push_back(kFeatureDelayedAck);
#endif
        return result;
    }());

    return features;
}

std::string FeatureSetToString(const FeatureSet& features) {
    return android::base::Join(features, ',');
}

FeatureSet StringToFeatureSet(const std::string& features_string) {
    if (features_string.empty()) {
        return FeatureSet();
    }

    return android::base::Split(features_string, ",");
}

template <class Range, class Value>
static bool contains(const Range& r, const Value& v) {
    return std::find(std::begin(r), std::end(r), v) != std::end(r);
}

bool CanUseFeature(const FeatureSet& feature_set, const std::string& feature) {
    return contains(feature_set, feature) && contains(supported_features(), feature);
}

bool atransport::has_feature(const std::string& feature) const {
    return contains(features_, feature);
}

void atransport::SetFeatures(const std::string& features_string) {
    features_ = StringToFeatureSet(features_string);
    delayed_ack_ = CanUseFeature(features_, kFeatureDelayedAck);
}

__unsafe void atransport::AddDisconnect(adisconnect* disconnect) {
    disconnects_.push_back(disconnect);
}

__unsafe void atransport::RemoveDisconnect(adisconnect* disconnect) {
    disconnects_.remove(disconnect);
}

__unsafe void atransport::RunDisconnects() {
    for (const auto& disconnect : disconnects_) {
        disconnect->func(disconnect->opaque.get(), this);
    }
    disconnects_.clear();
}

#if ADB_HOST
// ParseNetAddress takes its outputs by pointer.
__unsafe static bool parse_net_address(const std::string& address, std::string& host, int& port) {
    std::string error;
    return android::base::ParseNetAddress(address, &host, &port, nullptr, &error);
}

bool atransport::MatchesTarget(const std::string& target) const {
    if (!name.empty()) {
        if (target == name) {
            return true;
        } else if (type == kTransportLocal) {
            // Local transports can match [tcp:|udp:]<hostname>[:port].
            std::string local_target = target;

            // For fastboot compatibility, ignore protocol prefixes.
            if (target.starts_with("tcp:") || target.starts_with("udp:")) {
                local_target = target.substr(4);
            }

            // Parse our |serial| and the given |target| to check if the hostnames and ports match.
            std::string serial_host;
            int serial_port = -1;
            if (parse_net_address(name, serial_host, serial_port)) {
                // |target| may omit the port to default to ours.
                std::string target_host;
                int target_port = serial_port;
                if (parse_net_address(local_target, target_host, target_port) &&
                    serial_host == target_host && serial_port == target_port) {
                    return true;
                }
            }
        }
    }

    return (target == devpath) || qual_match(target, "product:", product, false) ||
           qual_match(target, "model:", model, true) ||
           qual_match(target, "device:", device, false);
}

void atransport::SetConnectionEstablished(bool success) {
    connection_waitable_->SetConnectionEstablished(success, GetConnectionState());
}

// reconnect_ is a std::function the caller supplied; it is handed the raw transport.
__unsafe ReconnectResult atransport::Reconnect() {
    return reconnect_(this);
}

// We use newline as our delimiter, make sure to never output it.
static std::string sanitize(std::string str, bool alphanumeric) {
    for (size_t i = 0; i < str.size(); ++i) {
        if (alphanumeric ? !isalnum(str[i]) : str[i] == '\n') str.at(i) = '_';
    }
    return str;
}

static adb::proto::ConnectionState adbStateFromProto(ConnectionState state) {
    switch (state) {
        case kCsConnecting:
            return adb::proto::ConnectionState::CONNECTING;
        case kCsAuthorizing:
            return adb::proto::ConnectionState::AUTHORIZING;
        case kCsUnauthorized:
            return adb::proto::ConnectionState::UNAUTHORIZED;
        case kCsNoPerm:
            return adb::proto::ConnectionState::NOPERMISSION;
        case kCsDetached:
            return adb::proto::ConnectionState::DETACHED;
        case kCsOffline:
            return adb::proto::ConnectionState::OFFLINE;
        case kCsBootloader:
            return adb::proto::ConnectionState::BOOTLOADER;
        case kCsDevice:
            return adb::proto::ConnectionState::DEVICE;
        case kCsHost:
            return adb::proto::ConnectionState::HOST;
        case kCsRecovery:
            return adb::proto::ConnectionState::RECOVERY;
        case kCsSideload:
            return adb::proto::ConnectionState::SIDELOAD;
        case kCsRescue:
            return adb::proto::ConnectionState::RESCUE;
        case kCsAny:
            return adb::proto::ConnectionState::ANY;
    }
}

// Protobuf glue: add_device() returns a raw pointer into the message, and the serializers write
// through std::string*. One function, since a parameter of the message type (it holds pointers)
// is refused even in trusted code.
__unsafe static std::string transportListToProto(bool text_version) {
    adb::proto::Devices devices;
    TransportRegistry::each_sorted([&devices](const atransport* t) {
        auto* device = devices.add_device();
        device->set_serial(t->name.c_str());
        device->set_connection_type(t->type == kTransportUsb ? adb::proto::ConnectionType::USB
                                                             : adb::proto::ConnectionType::SOCKET);
        device->set_state(adbStateFromProto(t->GetConnectionState()));
        device->set_bus_address(sanitize(t->devpath, false));
        device->set_product(sanitize(t->product, false));
        device->set_model(sanitize(t->model, true));
        device->set_device(sanitize(t->device, false));
        device->set_negotiated_speed(ConnectionOf::negotiated_speed(t));
        device->set_max_speed(ConnectionOf::max_speed(t));
        device->set_transport_id(t->id);
    });
    std::string proto;
    if (text_version) {
        google::protobuf::TextFormat::PrintToString(devices, &proto);
    } else {
        devices.SerializeToString(&proto);
    }
    return proto;
}

static void append_transport_info(std::string& result, std::string_view key,
                                  const std::string& value, bool alphanumeric) {
    if (value.empty()) {
        return;
    }

    result += ' ';
    result += key;
    result += sanitize(value, alphanumeric);
}

static std::string transport_line(const atransport* t, bool long_listing) {
    std::string result;
    std::string serial = t->name;
    if (serial.empty()) {
        serial = "(no serial number)";
    }

    if (!long_listing) {
        result += serial;
        result += '\t';
        result += to_string(t->GetConnectionState());
    } else {
        // StringAppendF("%-22s %s") before: the serial left-aligned in 22 columns.
        result += serial;
        if (serial.size() < 22) result.append(22 - serial.size(), ' ');
        result += ' ';
        result += to_string(t->GetConnectionState());

        append_transport_info(result, "", t->devpath, false);
        append_transport_info(result, "product:", t->product, false);
        append_transport_info(result, "model:", t->model, true);
        append_transport_info(result, "device:", t->device, false);

        // Put id at the end, so that anyone parsing the output here can always find it by scanning
        // backwards from newlines, even with hypothetical devices named 'transport_id:1'.
        result += " transport_id:";
        result += std::to_string(t->id);
    }
    result += '\n';
    return result;
}

static std::string transportListToText(bool long_listing) {
    std::string result;
    if (long_listing) {
        TransportRegistry::each_sorted(
                result, [](std::string& r, const atransport* t) { r += transport_line(t, true); });
    } else {
        TransportRegistry::each_sorted(
                result, [](std::string& r, const atransport* t) { r += transport_line(t, false); });
    }
    return result;
}

std::string list_transports(TrackerOutputType outputType) {
    switch (outputType) {
        case SHORT_TEXT:
        case LONG_TEXT: {
            return transportListToText(outputType == LONG_TEXT);
        }
        case PROTOBUF:
        case TEXT_PROTOBUF: {
            return transportListToProto(outputType == TEXT_PROTOBUF);
        }
    }
}

void close_devices(std::function<bool(const atransport*)> predicate, bool reset) {
    const auto& pred = predicate;
    TransportRegistry::each(false, [&pred, reset](atransport* t) {
        if (!holds(pred, t)) {
            return true;
        }

        if (reset) {
            t->Reset();
        } else {
            t->Kick();
        }
        return true;
    });
}

void close_usb_devices(bool reset) {
    DLOG(USB) << "Closing USB devices reset=" << reset;
    close_devices([](const atransport* t) { return t->type == kTransportUsb; }, reset);
}
#endif

// errno and the optional out-parameter of register_socket_transport.
__unsafe static void set_error(int* error, int value) {
    if (error) *error = value;
}
__unsafe static int last_errno() {
    return errno;
}

bool register_socket_transport(unique_fd s, std::string transport_name, int port, bool is_emulator,
                               atransport::ReconnectCallback reconnect, bool use_tls, int* error) {
#if ADB_HOST
    // Below in this method, we block up to 10s on the waitable. This should never run on the
    // fdevent thread.
    CHECK_NOT_LOOPER_THREAD();
#endif

    atransport* t = TransportRegistry::make_local();
    // Set after construction: passing the callback to the factory made the checker take t to
    // borrow from it (PORT.md, transport.cpp rule gaps).
    t->SetReconnect(std::move(reconnect));
    t->use_tls = use_tls;
    t->name = std::move(transport_name);

    DLOG(TRANSPORT) << "transport: " << t->name << " init'ing for socket " << s.get()
                    << ", on port " << port;
    if (init_socket_transport(t, std::move(s), port, is_emulator) < 0) {
        TransportRegistry::free(t);
        set_error(error, last_errno());
        return false;
    }

    // Before proceeding with this transport, make sure it is not already present in our established
    // or pending list of transports. This is done to reject attempts to connect to a device we are
    // already connected to (e.g.: An adb device with a tcp port 5555 should only be connected to
    // once.
    std::string name = t->name;
    if (std::optional<std::string> list = TransportRegistry::add_pending_unless_named(t)) {
        DLOG(TRANSPORT) << "socket transport " << name << " is already in the " << *list
                        << " list and fails to register";
        set_error(error, EALREADY);
        return false;
    }

#if ADB_HOST
    auto waitable = t->connection_waitable();
#endif
    register_transport(t);

    if (is_emulator) {
        return true;
    }

#if ADB_HOST
    // Not t->GetConnectionState(): once the waitable is set, the main thread may kick and
    // delete t (adb disconnect from another client) before this thread runs.
    std::optional<ConnectionState> state = waitable->WaitForConnection(std::chrono::seconds(10));
    if (!state) {
        set_error(error, ETIMEDOUT);
        return false;
    }

    if (*state == kCsUnauthorized) {
        set_error(error, EPERM);
        return false;
    }
#endif

    return true;
}

#if ADB_HOST
atransport* find_transport(const char* transport_name) {
    std::optional<std::string> name = opt_string(transport_name);
    if (!name) return nullptr;
    return TransportRegistry::find_name(std::move(*name));
}

void kick_all_tcp_devices() {
    TransportRegistry::each(false, [](atransport* t) {
        if (t->IsTcpDevice()) {
            // Kicking breaks the read_transport thread of this transport out of any read, then
            // the read_transport thread will notify the main thread to make this transport
            // offline. Then the main thread will notify the write_transport thread to exit.
            // Finally, this transport will be closed and freed in the main thread.
            t->Kick();
        }
        return true;
    });
    ReconnectHandler::Get().CheckForKicked();
}

#if ADB_HOST
void register_libusb_transport(std::shared_ptr<Connection> connection, const char* transport_name,
                               const char* devpath, unsigned writeable) {
    atransport* t = TransportRegistry::make_usb(writeable ? kCsOffline : kCsNoPerm);
    if (std::optional<std::string> name = opt_string(transport_name)) {
        t->name = *name;
    }
    if (std::optional<std::string> path = opt_string(devpath)) {
        t->devpath = *path;
    }

    t->SetConnection(std::move(connection));

    TransportRegistry::add_pending(t);

    register_transport(t);
}

void register_usb_transport(usb_handle* usb, const char* serial, const char* devpath,
                            unsigned writeable) {
    atransport* t = TransportRegistry::make_usb(writeable ? kCsOffline : kCsNoPerm);
    std::optional<std::string> serial_str = opt_string(serial);

    DLOG(TRANSPORT) << "transport: " << t->id << " init'ing for usb_handle (sn='"
                    << serial_str.value_or(std::string()) << "')";
    init_usb_transport(t, usb);
    if (serial_str) {
        t->name = *serial_str;
    }

    if (std::optional<std::string> path = opt_string(devpath)) {
        t->devpath = *path;
    }

    TransportRegistry::add_pending(t);

    register_transport(t);
}

// This should only be used for transports with connection_state == kCsNoPerm.
void unregister_usb_transport(usb_handle* usb) {
    TransportRegistry::remove_noperm_usb(usb);
}
#endif

// Track reverse:forward commands, so that info can be used to develop
// an 'allow-list':
//   - adb reverse tcp:<device_port> localhost:<host_port> : responds with the
//   device_port
//   - adb reverse --remove tcp:<device_port> : responds OKAY
//   - adb reverse --remove-all : responds OKAY
void atransport::UpdateReverseConfig(std::string_view service_addr) {
    CHECK_LOOPER_THREAD();
    if (!service_addr.starts_with("reverse:")) {
        return;
    }
    service_addr.remove_prefix(std::string_view("reverse:").size());

    if (service_addr.starts_with("forward:")) {
        service_addr.remove_prefix(std::string_view("forward:").size());
        // forward:[norebind:]<remote>;<local>
        bool norebind = service_addr.starts_with("norebind:");
        if (norebind) service_addr.remove_prefix(std::string_view("norebind:").size());
        auto it = service_addr.find(';');
        if (it == std::string::npos) {
            return;
        }
        std::string remote(service_addr.substr(0, it));

        if (norebind && reverse_forwards_.contains(remote)) {
            // This will fail, don't update the map.
            LOG(DEBUG) << "ignoring reverse forward that will fail due to norebind";
            return;
        }

        std::string local(service_addr.substr(it + 1));
        reverse_forwards_[remote] = local;
    } else if (service_addr.starts_with("killforward:")) {
        service_addr.remove_prefix(std::string_view("killforward:").size());
        // kill-forward:<remote>
        auto it = service_addr.find(';');
        if (it != std::string::npos) {
            return;
        }
        reverse_forwards_.erase(std::string(service_addr));
    } else if (service_addr == "killforward-all") {
        reverse_forwards_.clear();
    } else if (service_addr == "list-forward") {
        LOG(DEBUG) << __func__ << " ignoring --list";
    } else {  // Anything else we need to know about?
        LOG(FATAL) << "unhandled reverse service: " << service_addr;
    }
}

// Is this an authorized :connect request?
bool atransport::IsReverseConfigured(const std::string& local_addr) {
    CHECK_LOOPER_THREAD();
    for (const auto& [remote, local] : reverse_forwards_) {
        if (local == local_addr) {
            return true;
        }
    }
    return false;
}

#endif

bool check_header(apacket* p, atransport* t) {
    if (p->msg.magic != (p->msg.command ^ 0xffffffff)) {
        DLOG(RWX) << "check_header(): invalid magic command = " << std::hex << p->msg.command
                  << ", magic = " << p->msg.magic;
        return false;
    }

    if (p->msg.data_length > t->get_max_payload()) {
        DLOG(RWX) << "check_header(): " << p->msg.data_length
                  << " atransport::max_payload = " << t->get_max_payload();
        return false;
    }

    return true;
}

#if ADB_HOST
std::shared_ptr<RSA> atransport::Key() {
    if (keys_.empty()) {
        return nullptr;
    }

    std::shared_ptr<RSA> result = keys_[0];
    return result;
}

std::shared_ptr<RSA> atransport::NextKey() {
    if (keys_.empty()) {
        DLOG(ADB) << "fetching keys for transport " << this->serial_name();
        keys_ = adb_auth_get_private_keys();

        // We should have gotten at least one key: the one that's automatically generated.
        CHECK(!keys_.empty());
    } else {
        keys_.pop_front();
    }

    return Key();
}

void atransport::ResetKeys() {
    keys_.clear();
}
#endif
