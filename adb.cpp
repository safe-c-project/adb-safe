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
#include "adb.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include <array>
#include <bit>
#include <optional>
#include <span>

#include <android-base/errors.h>
#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/macros.h>
#include <android-base/parsenetaddress.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/utf8.h>
#include <fmt/format.h>
#include <diagnose_usb.h>

#include <build/version.h>
#include <platform_tools_version.h>

#include "adb_auth.h"
#include "adb_io.h"
#include "adb_listeners.h"
#include "adb_mdns.h"
#include "adb_unique_fd.h"
#include "adb_utils.h"
#include "socket_spec.h"
#include "sysdeps/chrono.h"
#include "transport.h"

#if !ADB_HOST
#include <sys/capability.h>
#include <sys/mount.h>
#include <android-base/properties.h>
using namespace std::chrono_literals;

#include "daemon/logging.h"
#endif

#if ADB_HOST
#include "adb_host.pb.h"
#include "client/adbusb/adb_usb_connection.h"
#include "client/blame_kill.h"
#include "client/detach.h"
#include "client/mdns_utils.h"
#include "client/usb.h"
#endif

#if !ADB_HOST && defined(__ANDROID__)
#include "daemon/watchdog.h"

static std::atomic<int> active_connections = 0;

static void IncrementActiveConnections() {
    if (active_connections++ == 0) {
        watchdog::Stop();
    }
}

static void DecrementActiveConnections() {
    if (--active_connections == 0) {
        watchdog::Start();
    }
}

#endif

// Packet payloads are Blocks: a heap buffer of exactly size() bytes, not NUL-terminated.
// Checked code cannot form a view of it, so these adapters do, with the length.
__unsafe static std::string_view payload_view(
        const apacket::payload_type& payload [[clang::lifetimebound]]) {
    return std::string_view(payload.data(), payload.size());
}

__unsafe static void payload_assign(apacket::payload_type& payload, std::span<const char> bytes) {
    payload.assign(bytes.begin(), bytes.end());
}

#if ADB_HOST
// send_auth_response takes pointer + length.
__unsafe static void send_auth_token_response(std::string_view token, atransport* t) {
    send_auth_response(token.data(), token.size(), t);
}

#endif  // ADB_HOST

// Out-parameter APIs, returning their results instead. The one returning a transport pointer
// is a static member of a trusted class (sockets finding 12). The checker takes its result
// to borrow error too (G3), so callers do not write error while they use the transport.
class __unsafe TransportLookup {
  public:
    __unsafe static atransport* acquire(TransportType type, const char* serial,
                                        TransportId transport_id, std::string& error,
                                        bool accept_any_state = false) {
        return acquire_one_transport(type, serial, transport_id, nullptr, &error,
                                     accept_any_state);
    }
};

#if ADB_HOST
__unsafe static bool attach_transport(atransport* t, std::string& error) {
    return t->Attach(&error);
}

__unsafe static bool detach_transport(atransport* t, std::string& error) {
    return t->Detach(&error);
}

__unsafe static bool parse_net_address(const std::string& address, std::string& host, int& port,
                                       std::string& serial, std::string& error) {
    return android::base::ParseNetAddress(address, &host, &port, &serial, &error);
}

#endif  // ADB_HOST

struct ListenerResult {
    InstallStatus status = INSTALL_STATUS_INTERNAL_ERROR;
    int resolved_tcp_port = 0;
};

__unsafe static ListenerResult install_forward_listener(const std::string& local,
                                                        const std::string& remote,
                                                        atransport* transport, int flags,
                                                        std::string& error) {
    int resolved_tcp_port = 0;
    InstallStatus r =
            install_listener(local, remote.c_str(), transport, flags, &resolved_tcp_port, &error);
    return {r, resolved_tcp_port};
}

#if ADB_HOST
__unsafe static std::optional<std::string> read_fd_to_string(int fd) {
    std::string content;
    if (!android::base::ReadFdToString(fd, &content)) return std::nullopt;
    return content;
}

__unsafe static bool make_pipe(unique_fd& read_end, unique_fd& write_end) {
    return Pipe(&read_end, &write_end);
}

__unsafe static int read_into(int fd, std::span<char> buf) {
    return adb_read(fd, buf.data(), buf.size());
}

__unsafe static bool write_bytes(int fd, std::span<const char> buf) {
    return WriteFdExactly(fd, buf.data(), buf.size());
}

// fork + execv of the server; in the child, closes read_end, clears O_CLOEXEC on keep_fd and
// never returns. argv is built here because execv takes a NULL-terminated char* array.
__unsafe static pid_t fork_exec(const std::string& path, const std::vector<std::string>& args,
                                unique_fd& read_end, int keep_fd) {
    std::vector<const char*> child_argv;
    for (const std::string& arg : args) child_argv.push_back(arg.c_str());
    child_argv.push_back(nullptr);

    pid_t pid = fork();
    if (pid != 0) return pid;

    // child side of the fork
    read_end.reset();

    // android::base::Pipe unconditionally opens the pipe with O_CLOEXEC.
    // Undo this manually.
    fcntl(keep_fd, F_SETFD, 0);

    int result = execv(path.c_str(), const_cast<char* const*>(child_argv.data()));
    // this should not return
    fprintf(stderr, "adb: execl returned %d: %s\n", result, strerror(errno));
    _exit(127);
}

// connect_emulator can block for 10 s, so it runs off the looper on a detached thread; it
// takes only the port by value.
__unsafe static void connect_emulator_in_background(unsigned int port) {
    std::thread([=] { connect_emulator(port); }).detach();
}

// close_devices takes a std::function; the predicate writes the reply into a local, and
// close_devices calls it synchronously and drops it before returning.
__unsafe static std::string reconnect_offline_devices() {
    std::string response;
    close_devices(
            [&response](const atransport* transport) {
                if (!ConnectionStateIsOnline(transport->GetConnectionState())) {
                    response += "reconnecting " + transport->serial_name() + "\n";
                    return true;
                }
                return false;
            },
            true);
    return response;
}

// Set once from ADB_REJECT_KILL_SERVER in adb_server_main (client/main.cpp) before the
// looper runs, read on the looper. A mutable static, so it lives behind this accessor.
__unsafe static bool reject_kill_server_flag(std::optional<bool> set = std::nullopt) {
    static bool g_reject_kill_server = false;
    if (set) g_reject_kill_server = *set;
    return g_reject_kill_server;
}
#endif

// Calls through asocket's C function pointers.
__unsafe static void socket_ready(asocket* s) {
    s->ready(s);
}

__unsafe static void socket_close(asocket* s) {
    s->close(s);
}

__unsafe static void socket_enqueue(asocket* s, apacket::payload_type data) {
    s->enqueue(s, std::move(data));
}

// adb_utils.h's ParseUint writes through a pointer; this returns the value instead.
template <typename T>
__unsafe static std::optional<T> parse_uint(std::string_view s) {
    T value;
    if (!ParseUint(&value, s)) return std::nullopt;
    return value;
}

// libc and C-string APIs, each with its arguments in owned or sized form.
__unsafe static bool path_exists(const std::string& path) {
    return access(path.c_str(), F_OK) == 0;
}

__unsafe static std::optional<std::string> env_value(const std::string& name) {
    const char* v = getenv(name.c_str());
    if (v == nullptr) return std::nullopt;
    return std::string(v);
}

__unsafe static std::string_view c_string_view(const char* s [[clang::lifetimebound]]) {
    return std::string_view(s);
}

// exit(0), not _Exit: kill-server relies on atexit handlers and stdio flushing.
__unsafe static void exit_for_kill_server() {
    exit(0);
}

__unsafe static std::string build_number() { return android::build::GetBuildNumber(); }

std::string adb_version() {
    // Don't change the format of this --- it's parsed by ddmlib.
    return android::base::StringPrintf(
            "Android Debug Bridge version %d.%d.%d\n"
            "Version %s-%s\n"
            "Installed as %s\n"
            "Running on %s\n",
            ADB_VERSION_MAJOR, ADB_VERSION_MINOR, ADB_SERVER_VERSION, PLATFORM_TOOLS_VERSION,
            build_number().c_str(), android::base::GetExecutablePath().c_str(),
            GetOSVersion().c_str());
}

uint32_t calculate_apacket_checksum(const apacket* p) {
    uint32_t sum = 0;
    for (size_t i = 0; i < p->msg.data_length; ++i) {
        sum += static_cast<uint8_t>(p->payload[i]);
    }
    return sum;
}

std::string command_to_string(uint32_t cmd) {
    switch (cmd) {
        case A_SYNC:
            return "A_SYNC";
        case A_CNXN:
            return "A_CNXN";
        case A_OPEN:
            return "A_OPEN";
        case A_OKAY:
            return "A_OKAY";
        case A_CLSE:
            return "A_CLSE";
        case A_WRTE:
            return "A_WRTE";
        case A_AUTH:
            return "A_AUTH";
        case A_STLS:
            return "A_STLS";
        default:
            return "UNKNOWN (" + std::to_string(cmd) + ")";
    }
}

std::string to_string(ConnectionState state) {
    switch (state) {
        case kCsOffline:
            return "offline";
        case kCsBootloader:
            return "bootloader";
        case kCsDevice:
            return "device";
        case kCsHost:
            return "host";
        case kCsRecovery:
            return "recovery";
        case kCsRescue:
            return "rescue";
        case kCsNoPerm:
            return UsbNoPermissionsShortHelpText();
        case kCsSideload:
            return "sideload";
        case kCsUnauthorized:
            return "unauthorized";
        case kCsAuthorizing:
            return "authorizing";
        case kCsConnecting:
            return "connecting";
        case kCsDetached:
            return "detached";
        case kCsAny:
            return "any";
    }
}

// apackets are handed around as raw pointers and freed by whoever consumes them (the
// transport's write path, or handle_packet), so there is no owner type to give them.
// get_apacket/put_apacket are declared in adb.h without __unsafe, so new/delete sit in this
// trusted class (an __unsafe free function may not return a fresh pointer, sockets finding 12).
class __unsafe PacketHeap {
  public:
    __unsafe static apacket* make() {
        apacket* p = new apacket();
        if (p == nullptr) {
            LOG(FATAL) << "failed to allocate an apacket";
        }

        memset(&p->msg, 0, sizeof(p->msg));
        return p;
    }

    __unsafe static void free(apacket* p) { delete p; }
};

apacket* get_apacket() {
    return PacketHeap::make();
}

void put_apacket(apacket* p) {
    PacketHeap::free(p);
}

void handle_online(atransport *t)
{
    DLOG(ADB) << "adb: online";
    t->online = 1;
#if ADB_HOST
    t->SetConnectionEstablished(true);
#elif defined(__ANDROID__)
    IncrementActiveConnections();
#endif
}

void handle_offline(atransport *t)
{
    if (t->GetConnectionState() == kCsOffline) {
        DLOG(ADB) << t->serial_name() << ": already offline";
        return;
    }

    DLOG(ADB) << t->serial_name() << ": offline";

#if !ADB_HOST && defined(__ANDROID__)
    DecrementActiveConnections();
#endif

    t->SetConnectionState(kCsOffline);

    // Close the associated usb
    t->online = 0;

    // This is necessary to avoid a race condition that occurred when a transport closes
    // while a client socket is still active.
    close_all_sockets(t);

    t->RunDisconnects();
}

#if DEBUG_PACKETS
#define DUMPMAX 32
void print_packet(const char *label, apacket *p)
{
    const char* tag;
    unsigned count;

    switch(p->msg.command){
    case A_SYNC: tag = "SYNC"; break;
    case A_CNXN: tag = "CNXN" ; break;
    case A_OPEN: tag = "OPEN"; break;
    case A_OKAY: tag = "OKAY"; break;
    case A_CLSE: tag = "CLSE"; break;
    case A_WRTE: tag = "WRTE"; break;
    case A_AUTH: tag = "AUTH"; break;
    case A_STLS:
        tag = "STLS";
        break;
    default: tag = "????"; break;
    }

    fprintf(stderr, "%s: %s %08x %08x %04x \"",
            label, tag, p->msg.arg0, p->msg.arg1, p->msg.data_length);
    count = p->msg.data_length;
    const char* x = p->payload.data();
    if (count > DUMPMAX) {
        count = DUMPMAX;
        tag = "\n";
    } else {
        tag = "\"\n";
    }
    while (count-- > 0) {
        if ((*x >= ' ') && (*x < 127)) {
            fputc(*x, stderr);
        } else {
            fputc('.', stderr);
        }
        x++;
    }
    fputs(tag, stderr);
}
#endif

void send_ready(unsigned local, unsigned remote, atransport* t, uint32_t ack_bytes) {
    DLOG(ADB) << "Calling send_ready";
    apacket *p = get_apacket();
    p->msg.command = A_OKAY;
    p->msg.arg0 = local;
    p->msg.arg1 = remote;
    if (t->SupportsDelayedAck()) {
        // Host byte order, as the memcpy this replaces wrote it.
        auto bytes = std::bit_cast<std::array<char, sizeof(ack_bytes)>>(ack_bytes);
        p->msg.data_length = bytes.size();
        payload_assign(p->payload, bytes);
    }

    send_packet(p, t);
}

static void send_close(unsigned local, unsigned remote, atransport *t)
{
    DLOG(ADB) << "Calling send_close";
    apacket *p = get_apacket();
    p->msg.command = A_CLSE;
    p->msg.arg0 = local;
    p->msg.arg1 = remote;
    send_packet(p, t);
}

std::string get_connection_string() {
    std::vector<std::string> connection_properties;

#if !ADB_HOST
    static const char* cnxn_props[] = {
        "ro.product.name",
        "ro.product.model",
        "ro.product.device",
    };

    for (const auto& prop : cnxn_props) {
        std::string value = std::string(prop) + "=" + android::base::GetProperty(prop, "");
        connection_properties.push_back(value);
    }
#endif

    connection_properties.push_back(android::base::StringPrintf(
        "features=%s", FeatureSetToString(supported_features()).c_str()));

    return android::base::StringPrintf(
        "%s::%s", get_device_banner().c_str(),
        android::base::Join(connection_properties, ';').c_str());
}

void send_tls_request(atransport* t) {
    DLOG(ADB) << "Calling send_tls_request";
    apacket* p = get_apacket();
    p->msg.command = A_STLS;
    p->msg.arg0 = A_STLS_VERSION;
    p->msg.data_length = 0;
    send_packet(p, t);
}

void send_connect(atransport* t) {
    DLOG(ADB) << "Calling send_connect";
    apacket* cp = get_apacket();
    cp->msg.command = A_CNXN;
    // Send the max supported version, but because the transport is
    // initialized to A_VERSION_MIN, this will be compatible with every
    // device.
    cp->msg.arg0 = A_VERSION;
    cp->msg.arg1 = t->get_max_payload();

    std::string connection_str = get_connection_string();
    // Connect and auth packets are limited to MAX_PAYLOAD_V1 because we don't
    // yet know how much data the other size is willing to accept.
    if (connection_str.length() > MAX_PAYLOAD_V1) {
        LOG(FATAL) << "Connection banner is too long (length = "
                   << connection_str.length() << ")";
    }

    cp->payload.assign(connection_str.begin(), connection_str.end());
    cp->msg.data_length = cp->payload.size();

    send_packet(cp, t);
}

void parse_banner(const std::string& banner, atransport* t) {
    DLOG(ADB) << android::base::StringPrintf("parse_banner: %s", banner.c_str());

    // The format is something like:
    // "device::ro.product.name=x;ro.product.model=y;ro.product.device=z;".
    std::vector<std::string> pieces = android::base::Split(banner, ":");

    // Reset the features list or else if the server sends no features we may
    // keep the existing feature set (http://b/24405971).
    t->SetFeatures("");

    if (pieces.size() > 2) {
        const std::string& props = pieces[2];
        for (const auto& prop : android::base::Split(props, ";")) {
            // The list of properties was traditionally ;-terminated rather than ;-separated.
            if (prop.empty()) continue;

            std::vector<std::string> key_value = android::base::Split(prop, "=");
            if (key_value.size() != 2) continue;

            const std::string& key = key_value[0];
            const std::string& value = key_value[1];
            if (key == "ro.product.name") {
                t->product = value;
            } else if (key == "ro.product.model") {
                t->model = value;
            } else if (key == "ro.product.device") {
                t->device = value;
            } else if (key == "features") {
                t->SetFeatures(value);
            }
        }
    }

    const std::string& type = pieces[0];
    if (type == "bootloader") {
        DLOG(ADB) << "setting connection_state to kCsBootloader";
        t->SetConnectionState(kCsBootloader);
    } else if (type == "device") {
        DLOG(ADB) << "setting connection_state to kCsDevice";
        t->SetConnectionState(kCsDevice);
    } else if (type == "recovery") {
        DLOG(ADB) << "setting connection_state to kCsRecovery";
        t->SetConnectionState(kCsRecovery);
    } else if (type == "sideload") {
        DLOG(ADB) << "setting connection_state to kCsSideload";
        t->SetConnectionState(kCsSideload);
    } else if (type == "rescue") {
        DLOG(ADB) << "setting connection_state to kCsRescue";
        t->SetConnectionState(kCsRescue);
    } else {
        DLOG(ADB) << "setting connection_state to kCsHost";
        t->SetConnectionState(kCsHost);
    }
}

// Takes the header by value and the banner as an owned string: handle_offline(t) is a call the
// checker must assume may free the packet.
static void handle_new_connection(atransport* t, const amessage msg, const std::string banner) {
    handle_offline(t);

    t->update_version(msg.arg0, msg.arg1);
    parse_banner(banner, t);

#if ADB_HOST
    handle_online(t);
#else
    ADB_LOG(Connection) << "received CNXN: version=" << msg.arg0 << ", maxdata = " << msg.arg1
                        << ", banner = '" << banner << "'";

    if (t->use_tls) {
        // We still handshake in TLS mode. If auth_required is disabled,
        // we'll just not verify the client's certificate. This should be the
        // first packet the client receives to indicate the new protocol.
        send_tls_request(t);
    } else if (!auth_required) {
        LOG(INFO) << "authentication not required";
        handle_online(t);
        send_connect(t);
    } else {
        send_auth_request(t);
    }
#endif
}

// The header is read once, by value: the calls below take t mutable, and the checker must assume
// any of them may free p.
void handle_packet(apacket* p, atransport* t) {
    const amessage msg = p->msg;
    // The command word's bytes in memory order, as the char casts this replaces printed them.
    const auto command_chars = std::bit_cast<std::array<char, sizeof(msg.command)>>(msg.command);
    DLOG(PACKETS) << "packet <-- " << std::string(command_chars.begin(), command_chars.end());

    print_packet("recv", p);
    CHECK_EQ(p->payload.size(), msg.data_length);

    switch(msg.command){
    case A_CNXN:  // CONNECT(version, maxdata, "system-id-string")
        handle_new_connection(t, msg, std::string(payload_view(p->payload)));
        break;
    case A_STLS:  // TLS(version, "")
        t->use_tls = true;
#if ADB_HOST
        send_tls_request(t);
        adb_auth_tls_handshake(t);
#else
        adbd_auth_tls_handshake(t);
#endif
        break;

    case A_AUTH:
        // All AUTH commands are ignored in TLS mode
        if (t->use_tls) {
            break;
        }
        switch (msg.arg0) {
#if ADB_HOST
            case ADB_AUTH_TOKEN:
                if (t->GetConnectionState() != kCsAuthorizing) {
                    t->SetConnectionState(kCsAuthorizing);
                }
                send_auth_token_response(payload_view(p->payload), t);
                break;
#else
            case ADB_AUTH_SIGNATURE: {
                // TODO: Switch to string_view.
                std::string signature(p->payload.begin(), p->payload.end());
                std::string auth_key;
                if (adbd_auth_verify(t->token, sizeof(t->token), signature, &auth_key)) {
                    adbd_auth_verified(t);
                    t->failed_auth_attempts = 0;
                    t->auth_key = auth_key;
                    adbd_notify_framework_connected_key(t);
                } else {
                    if (t->failed_auth_attempts++ > 256) std::this_thread::sleep_for(1s);
                    send_auth_request(t);
                }
                break;
            }

            case ADB_AUTH_RSAPUBLICKEY:
                t->auth_key = std::string(p->payload.data());
                adbd_auth_confirm_key(t);
                break;
#endif
            default:
                t->SetConnectionState(kCsOffline);
                handle_offline(t);
                break;
        }
        break;

    case A_OPEN: {
        /* OPEN(local-id, [send-buffer], "destination") */
        if (!t->online || msg.arg0 == 0) {
            break;
        }

        uint32_t send_bytes = static_cast<uint32_t>(msg.arg1);
        if (t->SupportsDelayedAck() != static_cast<bool>(send_bytes)) {
            LOG(ERROR) << "unexpected value of A_OPEN arg1: " << send_bytes
                       << " (delayed acks = " << t->SupportsDelayedAck() << ")";
            send_close(0, msg.arg0, t);
            break;
        }

        // Historically, we received service names as a char*, and stopped at the first NUL
        // byte. The client sent strings with null termination, which post-string_view, start
        // being interpreted as part of the string, unless we explicitly strip them.
        // An owned copy: the calls below may free p.
        const std::string address_storage(StripTrailingNulls(payload_view(p->payload)));
        std::string_view address = address_storage;
#if ADB_HOST
        // The incoming address (from the payload) might be some other
        // target (e.g tcp:<ip>:8000), however we do not allow *any*
        // such requests - namely, those from (a potentially compromised)
        // adbd (reverse:forward: source) port transport.
        // The whole address, not address.data() as a C string: the payload need not hold a
        // NUL (strlen ran past the buffer) and is null when empty.
        if (!t->IsReverseConfigured(std::string(address))) {
            LOG(FATAL) << __func__ << " disallowed connect to " << address << " from "
                       << t->serial_name();
        }
#endif
        asocket* s = create_local_service_socket(address, t);
        if (s == nullptr) {
            send_close(0, msg.arg0, t);
            break;
        }

        connect_peers(s, create_remote_socket(msg.arg0, t));
        const unsigned local_id = s->id;
        const unsigned remote_id = s->peer->id;

        if (t->SupportsDelayedAck()) {
            DLOG(PACKETS) << "delayed ack available: send buffer = " << send_bytes;
            s->available_send_bytes = send_bytes;

            // TODO: Make this adjustable at connection time?
            send_ready(local_id, remote_id, t, INITIAL_DELAYED_ACK_BYTES);
        } else {
            DLOG(PACKETS) << "delayed ack unavailable";
            send_ready(local_id, remote_id, t, 0);
        }

        socket_ready(s);
        break;
    }

    case A_OKAY: /* READY(local-id, remote-id, "") */
        if (t->online && msg.arg0 != 0 && msg.arg1 != 0) {
            asocket* s = find_local_socket(msg.arg1, 0);
            if (s) {
                std::optional<int32_t> acked_bytes;
                const std::string_view payload = payload_view(p->payload);
                if (payload.size() == sizeof(int32_t)) {
                    std::array<char, sizeof(int32_t)> bytes{};
                    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = payload[i];
                    const int32_t value = std::bit_cast<int32_t>(bytes);
                    // acked_bytes can be negative!
                    //
                    // In the future, we can use this to preemptively supply backpressure, instead
                    // of waiting for the writer to hit its limit.
                    acked_bytes = value;
                } else if (payload.size() != 0) {
                    LOG(ERROR) << "invalid A_OKAY payload size: " << payload.size();
                    // break, not return: the packet is freed after the switch.
                    break;
                }

                if (s->peer.get() == nullptr) {
                    /* On first READY message, create the connection. */
                    s->peer = create_remote_socket(msg.arg0, t);
                    s->peer->peer = s;

                    local_socket_ack(s, acked_bytes);
                } else if (s->peer->id == msg.arg0) {
                    /* Other READY messages must use the same local-id */
                    local_socket_ack(s, acked_bytes);
                } else {
                    DLOG(ADB) << android::base::StringPrintf(
                            "Invalid A_OKAY(%d,%d), expected A_OKAY(%d,%d) on transport %s",
                            msg.arg0, msg.arg1, s->peer->id, msg.arg1, t->name.c_str());
                }
            } else {
                // When receiving A_OKAY from device for A_OPEN request, the host server may
                // have closed the local socket because of client disconnection. Then we need
                // to send A_CLSE back to device to close the service on device.
                send_close(msg.arg1, msg.arg0, t);
            }
        }
        break;

    case A_CLSE: /* CLOSE(local-id, remote-id, "") or CLOSE(0, remote-id, "") */
        if (t->online && msg.arg1 != 0) {
            asocket* s = find_local_socket(msg.arg1, msg.arg0);
            if (s) {
                /* According to protocol.txt, p->msg.arg0 might be 0 to indicate
                 * a failed OPEN only. However, due to a bug in previous ADB
                 * versions, CLOSE(0, remote-id, "") was also used for normal
                 * CLOSE() operations.
                 *
                 * This is bad because it means a compromised adbd could
                 * send packets to close connections between the host and
                 * other devices. To avoid this, only allow this if the local
                 * socket has a peer on the same transport.
                 */
                if (msg.arg0 == 0 && s->peer.get() && s->peer->transport.get() != t) {
                    DLOG(ADB) << android::base::StringPrintf(
                            "Invalid A_CLSE(0, %u) from transport %s, expected transport %s",
                            msg.arg1, t->name.c_str(), s->peer->transport->name.c_str());
                } else {
                    socket_close(s);
                }
            }
        }
        break;

    case A_WRTE: /* WRITE(local-id, remote-id, <data>) */
        if (t->online && msg.arg0 != 0 && msg.arg1 != 0) {
            asocket* s = find_local_socket(msg.arg1, msg.arg0);
            if (s) {
                // exchange, not move: same result (a moved-from Block is empty), and the packet
                // is not left with a moved-from member the checker cannot track.
                socket_enqueue(s, std::exchange(p->payload, apacket::payload_type()));
            }
        }
        break;

    default:
        printf("handle_packet: what is %08x?!\n", msg.command);
    }

    put_apacket(p);
}

#if ADB_HOST

#ifdef _WIN32

// Try to make a handle non-inheritable and if there is an error, don't output
// any error info, but leave GetLastError() for the caller to read. This is
// convenient if the caller is expecting that this may fail and they'd like to
// ignore such a failure.
static bool _try_make_handle_noninheritable(HANDLE h) {
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        return SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) ? true : false;
    }

    return true;
}

// Try to make a handle non-inheritable with the expectation that this should
// succeed, so if this fails, output error info.
static bool _make_handle_noninheritable(HANDLE h) {
    if (!_try_make_handle_noninheritable(h)) {
        // Show the handle value to give us a clue in case we have problems
        // with pseudo-handle values.
        fprintf(stderr, "adb: cannot make handle 0x%p non-inheritable: %s\n", h,
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return false;
    }

    return true;
}

// Create anonymous pipe, preventing inheritance of the read pipe and setting
// security of the write pipe to sa.
static bool _create_anonymous_pipe(unique_handle* pipe_read_out,
                                   unique_handle* pipe_write_out,
                                   SECURITY_ATTRIBUTES* sa) {
    HANDLE pipe_read_raw = NULL;
    HANDLE pipe_write_raw = NULL;
    if (!CreatePipe(&pipe_read_raw, &pipe_write_raw, sa, 0)) {
        fprintf(stderr, "adb: CreatePipe failed: %s\n",
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return false;
    }

    unique_handle pipe_read(pipe_read_raw);
    pipe_read_raw = NULL;
    unique_handle pipe_write(pipe_write_raw);
    pipe_write_raw = NULL;

    if (!_make_handle_noninheritable(pipe_read.get())) {
        return false;
    }

    *pipe_read_out = std::move(pipe_read);
    *pipe_write_out = std::move(pipe_write);

    return true;
}

// Read from a pipe (that we take ownership of) and write the result to stdout/stderr. Return on
// error or when the pipe is closed. Internally makes inheritable handles, so this should not be
// called if subprocesses may be started concurrently.
static unsigned _redirect_pipe_thread(HANDLE h, DWORD nStdHandle) {
    // Take ownership of the HANDLE and close when we're done.
    unique_handle   read_pipe(h);
    const char*     output_name = nStdHandle == STD_OUTPUT_HANDLE ? "stdout" : "stderr";
    const int       original_fd = fileno(nStdHandle == STD_OUTPUT_HANDLE ? stdout : stderr);
    std::unique_ptr<FILE, decltype(&fclose)> stream(nullptr, fclose);

    if (original_fd == -1) {
        fprintf(stderr, "adb: failed to get file descriptor for %s: %s\n", output_name,
                strerror(errno));
        return EXIT_FAILURE;
    }

    // If fileno() is -2, stdout/stderr is not associated with an output stream, so we should read,
    // but don't write. Otherwise, make a FILE* identical to stdout/stderr except that it is in
    // binary mode with no CR/LR translation since we're reading raw.
    if (original_fd >= 0) {
        // This internally makes a duplicate file handle that is inheritable, so callers should not
        // call this function if subprocesses may be started concurrently.
        const int fd = dup(original_fd);
        if (fd == -1) {
            fprintf(stderr, "adb: failed to duplicate file descriptor for %s: %s\n", output_name,
                    strerror(errno));
            return EXIT_FAILURE;
        }

        // Note that although we call fdopen() below with a binary flag, it may not adhere to that
        // flag, so we have to set the mode manually.
        if (_setmode(fd, _O_BINARY) == -1) {
            fprintf(stderr, "adb: failed to set binary mode for duplicate of %s: %s\n", output_name,
                    strerror(errno));
            unix_close(fd);
            return EXIT_FAILURE;
        }

        stream.reset(fdopen(fd, "wb"));
        if (stream.get() == nullptr) {
            fprintf(stderr, "adb: failed to open duplicate stream for %s: %s\n", output_name,
                    strerror(errno));
            unix_close(fd);
            return EXIT_FAILURE;
        }

        // Unbuffer the stream because it will be buffered by default and we want subprocess output
        // to be shown immediately.
        if (setvbuf(stream.get(), NULL, _IONBF, 0) == -1) {
            fprintf(stderr, "adb: failed to unbuffer %s: %s\n", output_name, strerror(errno));
            return EXIT_FAILURE;
        }

        // fd will be closed when stream is closed.
    }

    while (true) {
        char    buf[64 * 1024];
        DWORD   bytes_read = 0;
        if (!ReadFile(read_pipe.get(), buf, sizeof(buf), &bytes_read, NULL)) {
            const DWORD err = GetLastError();
            // ERROR_BROKEN_PIPE is expected when the subprocess closes
            // the other end of the pipe.
            if (err == ERROR_BROKEN_PIPE) {
                return EXIT_SUCCESS;
            } else {
                fprintf(stderr, "adb: failed to read from %s: %s\n", output_name,
                        android::base::SystemErrorCodeToString(err).c_str());
                return EXIT_FAILURE;
            }
        }

        // Don't try to write if our stdout/stderr was not setup by the parent process.
        if (stream) {
            // fwrite() actually calls adb_fwrite() which can write UTF-8 to the console.
            const size_t bytes_written = fwrite(buf, 1, bytes_read, stream.get());
            if (bytes_written != bytes_read) {
                fprintf(stderr, "adb: error: only wrote %zu of %lu bytes to %s\n", bytes_written,
                        bytes_read, output_name);
                return EXIT_FAILURE;
            }
        }
    }
}

static unsigned __stdcall _redirect_stdout_thread(HANDLE h) {
    adb_thread_setname("stdout redirect");
    return _redirect_pipe_thread(h, STD_OUTPUT_HANDLE);
}

static unsigned __stdcall _redirect_stderr_thread(HANDLE h) {
    adb_thread_setname("stderr redirect");
    return _redirect_pipe_thread(h, STD_ERROR_HANDLE);
}

#endif

static void ReportServerStartupFailure(pid_t pid) {
    fprintf(stderr, "ADB server didn't ACK\n");
    fprintf(stderr, "Full server startup log: %s\n", GetLogFilePath().c_str());
    fprintf(stderr, "Server had pid: %d\n", pid);

    android::base::unique_fd fd(unix_open(GetLogFilePath(), O_RDONLY));
    if (fd == -1) return;

    // Let's not show more than 128KiB of log...
    unix_lseek(fd, -128 * 1024, SEEK_END);
    std::optional<std::string> log = read_fd_to_string(fd);
    if (!log) return;
    const std::string& content = *log;

    std::string header = android::base::StringPrintf("--- adb starting (pid %d) ---", pid);
    std::vector<std::string> lines = android::base::Split(content, "\n");
    int i = lines.size() - 1;
    while (i >= 0 && lines[i] != header) --i;
    while (static_cast<size_t>(i) < lines.size()) fprintf(stderr, "%s\n", lines[i++].c_str());
}

bool is_one_device_mandatory() {
    return path_exists("/etc/adb/one_device_required");
}

int launch_server(const std::string& socket_spec, const char* one_device) {
#if defined(_WIN32)
    /* we need to start the server in the background                    */
    /* we create a PIPE that will be used to wait for the server's "OK" */
    /* message since the pipe handles must be inheritable, we use a     */
    /* security attribute                                               */
    SECURITY_ATTRIBUTES   sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    // Redirect stdin to Windows /dev/null. If we instead pass an original
    // stdin/stdout/stderr handle and it is a console handle, when the adb
    // server starts up, the C Runtime will see a console handle for a process
    // that isn't connected to a console and it will configure
    // stdin/stdout/stderr to be closed. At that point, freopen() could be used
    // to reopen stderr/out, but it would take more massaging to fixup the file
    // descriptor number that freopen() uses. It's simplest to avoid all of this
    // complexity by just redirecting stdin to `nul' and then the C Runtime acts
    // as expected.
    unique_handle   nul_read(CreateFileW(L"nul", GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, NULL));
    if (nul_read.get() == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "adb: CreateFileW 'nul' failed: %s\n",
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return -1;
    }

    // Create pipes with non-inheritable read handle, inheritable write handle. We need to connect
    // the subprocess to pipes instead of just letting the subprocess inherit our existing
    // stdout/stderr handles because a DETACHED_PROCESS cannot write to a console that it is not
    // attached to.
    unique_handle   ack_read, ack_write;
    if (!_create_anonymous_pipe(&ack_read, &ack_write, &sa)) {
        return -1;
    }
    unique_handle   stdout_read, stdout_write;
    if (!_create_anonymous_pipe(&stdout_read, &stdout_write, &sa)) {
        return -1;
    }
    unique_handle   stderr_read, stderr_write;
    if (!_create_anonymous_pipe(&stderr_read, &stderr_write, &sa)) {
        return -1;
    }

    /* Some programs want to launch an adb command and collect its output by
     * calling CreateProcess with inheritable stdout/stderr handles, then
     * using read() to get its output. When this happens, the stdout/stderr
     * handles passed to the adb client process will also be inheritable.
     * When starting the adb server here, care must be taken to reset them
     * to non-inheritable.
     * Otherwise, something bad happens: even if the adb command completes,
     * the calling process is stuck while read()-ing from the stdout/stderr
     * descriptors, because they're connected to corresponding handles in the
     * adb server process (even if the latter never uses/writes to them).
     * Note that even if we don't pass these handles in the STARTUPINFO struct,
     * if they're marked inheritable, they're still inherited, requiring us to
     * deal with this.
     *
     * If we're still having problems with inheriting random handles in the
     * future, consider using PROC_THREAD_ATTRIBUTE_HANDLE_LIST to explicitly
     * specify which handles should be inherited: http://blogs.msdn.com/b/oldnewthing/archive/2011/12/16/10248328.aspx
     *
     * Older versions of Windows return console pseudo-handles that cannot be
     * made non-inheritable, so ignore those failures.
     */
    _try_make_handle_noninheritable(GetStdHandle(STD_INPUT_HANDLE));
    _try_make_handle_noninheritable(GetStdHandle(STD_OUTPUT_HANDLE));
    _try_make_handle_noninheritable(GetStdHandle(STD_ERROR_HANDLE));

    STARTUPINFOW    startup;
    ZeroMemory( &startup, sizeof(startup) );
    startup.cb = sizeof(startup);
    startup.hStdInput  = nul_read.get();
    startup.hStdOutput = stdout_write.get();
    startup.hStdError  = stderr_write.get();
    startup.dwFlags    = STARTF_USESTDHANDLES;

    // Verify that the pipe_write handle value can be passed on the command line
    // as %d and that the rest of adb code can pass it around in an int.
    const int ack_write_as_int = cast_handle_to_int(ack_write.get());
    if (cast_int_to_handle(ack_write_as_int) != ack_write.get()) {
        // If this fires, either handle values are larger than 32-bits or else
        // there is a bug in our casting.
        // https://msdn.microsoft.com/en-us/library/windows/desktop/aa384203%28v=vs.85%29.aspx
        fprintf(stderr, "adb: cannot fit pipe handle value into 32-bits: 0x%p\n", ack_write.get());
        return -1;
    }

    // get path of current program
    WCHAR       program_path[MAX_PATH];
    const DWORD module_result = GetModuleFileNameW(NULL, program_path,
                                                   arraysize(program_path));
    if ((module_result >= arraysize(program_path)) || (module_result == 0)) {
        // String truncation or some other error.
        fprintf(stderr, "adb: cannot get executable path: %s\n",
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return -1;
    }

    std::vector<std::string> child_argv = {"adb", "-L", socket_spec};
    if (listen_all()) {
        child_argv.push_back("-a");
    }
    child_argv.push_back("fork-server");
    child_argv.push_back("server");
    child_argv.push_back("--reply-fd");
    child_argv.push_back(std::to_string(ack_write_as_int));
    if (one_device) {
        child_argv.push_back("--one-device");
        child_argv.push_back(one_device);
    }
    // Ideally we'd do CommandLineToArgvW-like quoting, but this is probably
    // sufficient for the arguments we have.
    std::string cmdline = android::base::Join(child_argv, ' ');
    std::wstring cmdline_wide;
    if (!android::base::UTF8ToWide(cmdline, &cmdline_wide)) {
        fprintf(stderr, "adb: could not convert cmdline from UTF-8 to UTF-16: %s\n",
                cmdline.c_str());
        return -1;
    }

    PROCESS_INFORMATION   pinfo;
    ZeroMemory(&pinfo, sizeof(pinfo));

    if (!CreateProcessW(
            program_path,                              /* program path  */
            cmdline_wide.data(),
                                    /* the fork-server argument will set the
                                       debug = 2 in the child           */
            NULL,                   /* process handle is not inheritable */
            NULL,                    /* thread handle is not inheritable */
            TRUE,                          /* yes, inherit some handles */
            DETACHED_PROCESS, /* the new process doesn't have a console */
            NULL,                     /* use parent's environment block */
            NULL,                    /* use parent's starting directory */
            &startup,                 /* startup info, i.e. std handles */
            &pinfo )) {
        fprintf(stderr, "adb: CreateProcessW failed: %s\n",
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return -1;
    }

    unique_handle   process_handle(pinfo.hProcess);
    pinfo.hProcess = NULL;

    // Close handles that we no longer need to complete the rest.
    CloseHandle(pinfo.hThread);
    pinfo.hThread = NULL;

    nul_read.reset();
    ack_write.reset();
    stdout_write.reset();
    stderr_write.reset();

    // Start threads to read from subprocess stdout/stderr and write to ours to make subprocess
    // errors easier to diagnose. Note that the threads internally create inheritable handles, but
    // that is ok because we've already spawned the subprocess.

    // In the past, reading from a pipe before the child process's C Runtime
    // started up and called GetFileType() caused a hang: http://blogs.msdn.com/b/oldnewthing/archive/2011/12/02/10243553.aspx#10244216
    // This is reportedly fixed in Windows Vista: https://support.microsoft.com/en-us/kb/2009703
    // I was unable to reproduce the problem on Windows XP. It sounds like a
    // Windows Update may have fixed this: https://www.duckware.com/tech/peeknamedpipe.html
    unique_handle   stdout_thread(reinterpret_cast<HANDLE>(
            _beginthreadex(NULL, 0, _redirect_stdout_thread, stdout_read.get(),
                           0, NULL)));
    if (stdout_thread.get() == nullptr) {
        fprintf(stderr, "adb: cannot create thread: %s\n", strerror(errno));
        return -1;
    }
    stdout_read.release();  // Transfer ownership to new thread

    unique_handle   stderr_thread(reinterpret_cast<HANDLE>(
            _beginthreadex(NULL, 0, _redirect_stderr_thread, stderr_read.get(),
                           0, NULL)));
    if (stderr_thread.get() == nullptr) {
        fprintf(stderr, "adb: cannot create thread: %s\n", strerror(errno));
        return -1;
    }
    stderr_read.release();  // Transfer ownership to new thread

    bool    got_ack = false;

    // Wait for the "OK\n" message, for the pipe to be closed, or other error.
    {
        char    temp[3];
        DWORD   count = 0;

        if (ReadFile(ack_read.get(), temp, sizeof(temp), &count, NULL)) {
            const CHAR  expected[] = "OK\n";
            const DWORD expected_length = arraysize(expected) - 1;
            if (count == expected_length &&
                memcmp(temp, expected, expected_length) == 0) {
                got_ack = true;
            } else {
                ReportServerStartupFailure(pinfo.dwProcessId);
                return -1;
            }
        } else {
            const DWORD err = GetLastError();
            // If the ACK was not written and the process exited, GetLastError()
            // is probably ERROR_BROKEN_PIPE, in which case that info is not
            // useful to the user.
            fprintf(stderr, "could not read ok from ADB Server%s\n",
                    err == ERROR_BROKEN_PIPE ? "" :
                    android::base::StringPrintf(": %s",
                            android::base::SystemErrorCodeToString(err).c_str()).c_str());
        }
    }

    // Always try to wait a bit for threads reading stdout/stderr to finish.
    // If the process started ok, it should close the pipes causing the threads
    // to finish. If the process had an error, it should exit, also causing
    // the pipes to be closed. In that case we want to read all of the output
    // and write it out so that the user can diagnose failures.
    const DWORD     thread_timeout_ms = 15 * 1000;
    const HANDLE    threads[] = { stdout_thread.get(), stderr_thread.get() };
    const DWORD     wait_result = WaitForMultipleObjects(arraysize(threads),
            threads, TRUE, thread_timeout_ms);
    if (wait_result == WAIT_TIMEOUT) {
        // Threads did not finish after waiting a little while. Perhaps the
        // server didn't close pipes, or it is hung.
        fprintf(stderr, "adb: timed out waiting for threads to finish reading from ADB server\n");
        // Process handles are signaled when the process exits, so if we wait
        // on the handle for 0 seconds and it returns 'timeout', that means that
        // the process is still running.
        if (WaitForSingleObject(process_handle.get(), 0) == WAIT_TIMEOUT) {
            // We could TerminateProcess(), but that seems somewhat presumptive.
            fprintf(stderr, "adb: server is running with process id %lu\n", pinfo.dwProcessId);
        }
        return -1;
    }

    if (wait_result != WAIT_OBJECT_0) {
        fprintf(stderr, "adb: unexpected result waiting for threads: %lu: %s\n", wait_result,
                android::base::SystemErrorCodeToString(GetLastError()).c_str());
        return -1;
    }

    // For now ignore the thread exit codes and assume they worked properly.

    if (!got_ack) {
        return -1;
    }
#else /* !defined(_WIN32) */
    // set up a pipe so the child can tell us when it is ready.
    unique_fd pipe_read, pipe_write;
    if (!make_pipe(pipe_read, pipe_write)) {
        fprintf(stderr, "pipe failed in launch_server, errno: %d\n", errno);
        return -1;
    }

    std::string path = android::base::GetExecutablePath();

    std::string reply_fd = std::to_string(pipe_write.get());
    // child process arguments
    std::vector<std::string> child_argv;
    child_argv.push_back(std::string("adb"));
    child_argv.push_back(std::string("-L"));
    child_argv.push_back(socket_spec);
    if (listen_all()) {
        child_argv.push_back(std::string("-a"));
    }
    child_argv.push_back(std::string("fork-server"));
    child_argv.push_back(std::string("server"));
    child_argv.push_back(std::string("--reply-fd"));
    child_argv.push_back(reply_fd);
    if (one_device) {
        child_argv.push_back(std::string("--one-device"));
        child_argv.push_back(std::string(c_string_view(one_device)));
    } else if (is_one_device_mandatory()) {
        fprintf(stderr,
                "adb: cannot start server: --one-device option is required for this system in "
                "order to start adb.\n");
        return -1;
    }

    pid_t pid = fork_exec(path, child_argv, pipe_read, pipe_write.get());
    if (pid < 0) return -1;

    {
        // parent side of the fork
        std::array<char, 3> temp = {};
        // wait for the "OK\n" message
        pipe_write.reset();
        int ret = read_into(pipe_read.get(), temp);
        int saved_errno = errno;
        pipe_read.reset();
        if (ret < 0) {
            fprintf(stderr, "could not read ok from ADB Server, errno = %d\n", saved_errno);
            return -1;
        }
        if (ret != 3 || temp[0] != 'O' || temp[1] != 'K' || temp[2] != '\n') {
            ReportServerStartupFailure(pid);
            return -1;
        }
    }
#endif /* !defined(_WIN32) */
    return 0;
}
#endif /* ADB_HOST */

// "forward:(norebind:)?local;remote" or "killforward:local", parsed.
struct ForwardRequest {
    bool kill_forward = false;
    bool no_rebind = false;
    // The service after the "forward:", "norebind:" or "killforward:" prefix.
    std::string rest;
    std::vector<std::string> pieces;
    // false: the parameter format is wrong; the reply is "bad forward: " or "bad killforward: ".
    bool well_formed = false;
};

// nullopt when the service is not a forward or killforward request.
static std::optional<ForwardRequest> parse_forward_request(std::string_view service) {
    if (!service.starts_with("forward:") && !service.starts_with("killforward:")) {
        return std::nullopt;
    }
    std::optional<ForwardRequest> parsed(std::in_place);
    ForwardRequest& req = *parsed;
    if (service.starts_with("killforward:")) {
        req.kill_forward = true;
        service.remove_prefix(12);
    } else {
        service.remove_prefix(8);  // skip past "forward:"
        if (service.starts_with("norebind:")) {
            req.no_rebind = true;
            service.remove_prefix(9);
        }
    }
    req.rest = std::string(service);
    req.pieces = android::base::Split(req.rest, ";");

    if (req.kill_forward) {
        // Check killforward: parameter format: '<local>'
        req.well_formed = req.pieces.size() == 1 && !req.pieces[0].empty();
    } else {
        // Check forward: parameter format: '<local>;<remote>'
        req.well_formed = req.pieces.size() == 2 && !req.pieces[0].empty() &&
                          !req.pieces[1].empty() && req.pieces[1][0] != '*';
    }
    return parsed;
}

// The transport a forward request applies to, chosen only for forward/killforward: `fixed`
// when the caller already has one (even null), else looked up by type, serial and id. This
// replaces a std::function acquirer: a closure holding a mutable pointer is refused.
static atransport* forward_transport(bool fixed, atransport* transport, TransportType type,
                                     const char* serial, TransportId transport_id,
                                     std::string& lookup_error) {
    if (fixed) {
        return transport;
    }
    return TransportLookup::acquire(type, serial, transport_id, lookup_error);
}

// Try to handle a network forwarding request.
static bool handle_forward_request_impl(std::string_view service, bool fixed,
                                        atransport* fixed_transport, TransportType type,
                                        const char* serial, TransportId transport_id,
                                        int reply_fd) {
    if (service == "list-forward") {
        // Create the list of forward redirections.
        std::string listeners = format_listeners();
#if ADB_HOST
        SendOkay(reply_fd);
#endif
        SendProtocolString(reply_fd, listeners);
        return true;
    }

    if (service == "killforward-all") {
        remove_all_listeners();
#if ADB_HOST
        /* On the host: 1st OKAY is connect, 2nd OKAY is status */
        SendOkay(reply_fd);
#endif
        SendOkay(reply_fd);
        return true;
    }

    if (std::optional<ForwardRequest> req = parse_forward_request(service)) {
        // killforward:local
        // forward:(norebind:)?local;remote
        std::string error;
        // The lookup's error. Before the port, the acquirer wrote it to a local of its own and
        // the client got an empty FAIL message.
        std::string lookup_error;
        atransport* transport =
                forward_transport(fixed, fixed_transport, type, serial, transport_id, lookup_error);
        if (!transport) {
            SendFail(reply_fd, lookup_error);
            return true;
        }

        const std::vector<std::string>& pieces = req->pieces;
        if (!req->well_formed) {
            SendFail(reply_fd, (req->kill_forward ? "bad killforward: " : "bad forward: ") +
                                       req->rest);
            return true;
        }

        // A copy: the call below writes it while transport is in use.
        std::string install_error = error;
        InstallStatus r;
        int resolved_tcp_port = 0;
        if (req->kill_forward) {
            r = remove_listener(pieces[0].c_str(), transport);
        } else {
            int flags = 0;
            if (req->no_rebind) {
                flags |= INSTALL_LISTENER_NO_REBIND;
            }
            ListenerResult installed =
                    install_forward_listener(pieces[0], pieces[1], transport, flags, install_error);
            r = installed.status;
            resolved_tcp_port = installed.resolved_tcp_port;
        }
        if (r == INSTALL_STATUS_OK) {
#if ADB_HOST
            // On the host: 1st OKAY is connect, 2nd OKAY is status.
            SendOkay(reply_fd);
#endif
            SendOkay(reply_fd);

            // If a TCP port was resolved, send the actual port number back.
            if (resolved_tcp_port != 0) {
                SendProtocolString(reply_fd, android::base::StringPrintf("%d", resolved_tcp_port));
            }

            return true;
        }

        std::string message;
        switch (r) {
          case INSTALL_STATUS_OK: message = "success (!)"; break;
          case INSTALL_STATUS_INTERNAL_ERROR: message = "internal error"; break;
          case INSTALL_STATUS_CANNOT_BIND:
            message = android::base::StringPrintf("cannot bind listener: %s",
                                                  install_error.c_str());
            break;
          case INSTALL_STATUS_CANNOT_REBIND:
            message = android::base::StringPrintf("cannot rebind existing socket");
            break;
          case INSTALL_STATUS_LISTENER_NOT_FOUND:
            message = "listener '" + req->rest + "' not found";
            break;
        }
        SendFail(reply_fd, message);
        return true;
    }

    return false;
}

bool handle_forward_request(const char* service, atransport* transport, int reply_fd) {
    return handle_forward_request_impl(c_string_view(service), true, transport, kTransportAny,
                                       nullptr, 0, reply_fd);
}

#if ADB_HOST
static int SendOkay(int fd, const std::string& s) {
    SendOkay(fd);
    SendProtocolString(fd, s);
    return 0;
}

void adb_set_reject_kill_server(bool value) {
    reject_kill_server_flag(value);
}

bool is_usb_enabled() {
    std::optional<std::string> v = env_value("ADB_USB");
    return !v || *v != "0";
}

// The transport the "transport*" and "tport:*" services select.
struct TransportSelection {
    TransportType type = kTransportAny;
    // Set when the service names a serial; else the caller's serial stands.
    std::optional<std::string> serial;
    // Set by transport-id:; else the caller's id stands.
    std::optional<TransportId> transport_id;
    bool legacy = true;
    bool bad_transport_id = false;
};

// For a service starting with "transport" or "tport:".
static TransportSelection parse_transport_selection(std::string_view service) {
    TransportSelection sel;
    // New transport selection protocol:
    // This is essentially identical to the previous version, except it returns the selected
    // transport id to the caller as well.
    if (service.starts_with("tport:")) {
        service.remove_prefix(6);
        sel.legacy = false;
        if (service.starts_with("serial:")) {
            service.remove_prefix(7);
            sel.serial = std::string(service);
        } else if (service == "usb") {
            sel.type = kTransportUsb;
        } else if (service == "local") {
            sel.type = kTransportLocal;
        } else if (service == "any") {
            sel.type = kTransportAny;
        }

        // Selection by id is unimplemented, since you obviously already know the transport id
        // you're connecting to.
    } else {
        if (service.starts_with("transport-id:")) {
            service.remove_prefix(13);
            sel.transport_id = parse_uint<TransportId>(service);
            sel.bad_transport_id = !sel.transport_id;
        } else if (service == "transport-usb") {
            sel.type = kTransportUsb;
        } else if (service == "transport-local") {
            sel.type = kTransportLocal;
        } else if (service == "transport-any") {
            sel.type = kTransportAny;
        } else if (service.starts_with("transport:")) {
            service.remove_prefix(10);
            sel.serial = std::string(service);
        }
    }
    return sel;
}

static bool handle_mdns_request(std::string_view service, int reply_fd) {
#if ADB_MDNS
    if (!service.starts_with("mdns:")) {
        return false;
    }
    service.remove_prefix(5);

    if (service == "check") {
        std::string check = mdns_check();
        SendOkay(reply_fd, check);
        return true;
    }
    if (service == "services") {
        std::string services_list = mdns_list_discovered_services();
        SendOkay(reply_fd, services_list);
        return true;
    }
#endif

    return false;
}

// The checker treats the protobuf message as a class holding borrows (it holds pointers), and
// SerializeToString writes through a std::string*.
__unsafe static std::string server_status_string() {
    adb::proto::AdbServerStatus status;

    if (is_usb_enabled()) {
        if (is_libusb_enabled()) {
            status.set_usb_backend(adb::proto::AdbServerStatus::LIBUSB);
        } else if (libadbusbconnection::is_enabled()) {
            status.set_usb_backend(adb::proto::AdbServerStatus::LIBADBUSB);
        } else {
            status.set_usb_backend(adb::proto::AdbServerStatus::NATIVE);
        }
    } else {
        status.set_usb_backend(adb::proto::AdbServerStatus::USB_DISABLED);
    }
    status.set_usb_backend_forced(getenv("ADB_LIBUSB") != nullptr);

    if (mdns::is_enabled()) {
        status.set_mdns_backend(adb::proto::AdbServerStatus::LIBADBMDNS);
    } else {
        status.set_mdns_backend(adb::proto::AdbServerStatus::MDNS_DISABLED);
    }

    status.set_version(std::string(PLATFORM_TOOLS_VERSION));
    status.set_build(android::build::GetBuildNumber());
    status.set_executable_absolute_path(android::base::GetExecutablePath());
    status.set_log_absolute_path(GetLogFilePath());
    status.set_os(GetOSVersion());
    status.set_burst_mode(burst_mode_enabled());
    status.set_trace_level(get_trace_setting());
    status.set_mdns_enabled(mdns::is_enabled());
    status.set_keystore_path(adb_auth_get_userkey_path());
    status.set_known_hosts_path(GetKnownWifiHostsFile().KeyStorePath());

    std::string server_status_string;
    status.SerializeToString(&server_status_string);
    return server_status_string;
}

// Clears s->transport and returns what it was. The transport is not part of the socket; the borrow the
// checker sees is only stricter.
__unsafe static atransport* take_transport(asocket* s ADB_LIFETIMEBOUND) {
    atransport* t = s->transport.get();
    s->transport = nullptr;
    return t;
}

HostRequestResult handle_host_request(std::string_view service, TransportType type,
                                      const char* serial, TransportId transport_id, int reply_fd,
                                      asocket* s) {
    if (service == "kill") {
        if (reject_kill_server_flag()) {
            LOG(WARNING) << "adb server ignoring kill-server";
            SendFail(reply_fd, "kill-server rejected by remote server");
        } else {
            LOG(INFO) << "adb server killed by remote request";
            // Call blame before we send OKAY. This keeps the caller alive while we
            // walk /proc without race condition.
            blame_kill(reply_fd);
            SendOkay(reply_fd);

            // Rely on process exit to close the socket for us.
            exit_for_kill_server();
        }
    }

    DLOG(SERVICES) << "handle_host_request(" << service << ")";

    // Transport selection:
    if (service.starts_with("transport") || service.starts_with("tport:")) {
        const TransportSelection sel = parse_transport_selection(service);
        if (sel.bad_transport_id) {
            SendFail(reply_fd, "invalid transport id");
            return HostRequestResult::Handled;
        }

        std::string error;
        atransport* t =
                TransportLookup::acquire(sel.type, sel.serial ? sel.serial->c_str() : serial,
                                         sel.transport_id.value_or(transport_id), error);
        if (t != nullptr) {
            s->transport = t;
            SendOkay(reply_fd);

            if (!sel.legacy) {
                // Nothing we can do if this fails. The id's bytes in host order, as
                // WriteFdExactly(&t->id, sizeof(t->id)) sent them.
                const auto id_bytes = std::bit_cast<std::array<char, sizeof(t->id)>>(t->id);
                write_bytes(reply_fd, id_bytes);
            }

            return HostRequestResult::SwitchedTransport;
        } else {
            SendFail(reply_fd, error);
            return HostRequestResult::Handled;
        }
    }

    if (service == "server-status") {
        const std::string status = server_status_string();
        SendOkay(reply_fd, status);
        return HostRequestResult::Handled;
    }

    // return a list of all connected devices
    if (service == "devices" || service == "devices-l") {
        TrackerOutputType output_type;
        if (service == "devices-l") {
            output_type = LONG_TEXT;
        } else {
            output_type = SHORT_TEXT;
        }
        DLOG(ADB) << "Getting device list...";
        std::string device_list = list_transports(output_type);
        DLOG(ADB) << "Sending device list...";
        SendOkay(reply_fd, device_list);
        return HostRequestResult::Handled;
    }

    if (service == "reconnect-offline") {
        std::string response = reconnect_offline_devices();
        if (!response.empty()) {
            response.resize(response.size() - 1);
        }
        SendOkay(reply_fd, response);
        return HostRequestResult::Handled;
    }

    if (service == "features") {
        std::string error;
        atransport* t =
                s->transport.get() ? s->transport.get()
                             : TransportLookup::acquire(type, serial, transport_id, error);
        if (t != nullptr) {
            SendOkay(reply_fd, FeatureSetToString(t->features()));
        } else {
            SendFail(reply_fd, error);
        }
        return HostRequestResult::Handled;
    }

    if (service == "host-features") {
        FeatureSet features = supported_features();
        // Abuse features to report libusb status.
        if (is_libusb_enabled()) {
            features.push_back(std::string(c_string_view(kFeatureLibusb)));
        }
        features.push_back(std::string(c_string_view(kFeaturePushSync)));
        SendOkay(reply_fd, FeatureSetToString(features));
        return HostRequestResult::Handled;
    }

    // remove TCP transport
    if (service.starts_with("disconnect:")) {
        std::string address(service.substr(11));
        if (address.empty()) {
            kick_all_tcp_devices();
            SendOkay(reply_fd, "disconnected everything");
            return HostRequestResult::Handled;
        }

        // Mdns instance named device
        atransport* t = find_transport(address.c_str());
        if (t != nullptr) {
            kick_transport(t);
            SendOkay(reply_fd, android::base::StringPrintf("disconnected %s", address.c_str()));
            return HostRequestResult::Handled;
        }

        std::string serial;
        std::string host;
        int port = DEFAULT_ADB_LOCAL_TRANSPORT_PORT;
        std::string error;
        if (address.starts_with("vsock:") || address.starts_with("localfilesystem:")) {
            serial = address;
        } else if (!parse_net_address(address, host, port, serial, error)) {
            SendFail(reply_fd, android::base::StringPrintf("couldn't parse '%s': %s",
                                                           address.c_str(), error.c_str()));
            return HostRequestResult::Handled;
        }
        t = find_transport(serial.c_str());
        if (t == nullptr) {
            SendFail(reply_fd, android::base::StringPrintf("no such device '%s'", serial.c_str()));
            return HostRequestResult::Handled;
        }
        kick_transport(t);
        SendOkay(reply_fd, android::base::StringPrintf("disconnected %s", address.c_str()));
        return HostRequestResult::Handled;
    }

    // Returns our value for ADB_SERVER_VERSION.
    if (service == "version") {
        SendOkay(reply_fd, android::base::StringPrintf("%04x", ADB_SERVER_VERSION));
        return HostRequestResult::Handled;
    }

    // These always report "unknown" rather than the actual error, for scripts.
    if (service == "get-serialno") {
        std::string error;
        atransport* t =
                s->transport.get() ? s->transport.get()
                             : TransportLookup::acquire(type, serial, transport_id, error);
        if (t) {
            SendOkay(reply_fd, !t->name.empty() ? t->name : "unknown");
        } else {
            SendFail(reply_fd, error);
        }
        return HostRequestResult::Handled;
    }
    if (service == "get-devpath") {
        std::string error;
        atransport* t =
                s->transport.get() ? s->transport.get()
                             : TransportLookup::acquire(type, serial, transport_id, error);
        if (t) {
            SendOkay(reply_fd, !t->devpath.empty() ? t->devpath : "unknown");
        } else {
            SendFail(reply_fd, error);
        }
        return HostRequestResult::Handled;
    }
    if (service == "get-state") {
        std::string error;
        atransport* t =
                s->transport.get() ? s->transport.get()
                             : TransportLookup::acquire(type, serial, transport_id, error);
        if (t) {
            SendOkay(reply_fd, to_string(t->GetConnectionState()));
        } else {
            SendFail(reply_fd, error);
        }
        return HostRequestResult::Handled;
    }

    // Indicates a new emulator instance has started.
    if (service.starts_with("emulator:")) {
        service.remove_prefix(9);
        std::optional<unsigned int> port = parse_uint<unsigned int>(service);
        if (!port) {
          LOG(ERROR) << "received invalid port for emulator: " << service;
        } else {
            // We are running on the fdevent thread. Connect is a long operation which
            // can potentially block 10s until connection is established. We must run
            // it on another thread.
            connect_emulator_in_background(*port);
        }

        /* we don't even need to send a reply */
        return HostRequestResult::Handled;
    }

    if (service == "reconnect") {
        std::string response;
        atransport* t = s->transport.get() ? s->transport.get()
                                     : TransportLookup::acquire(type, serial, transport_id,
                                                               response, true);
        if (t != nullptr) {
            kick_transport(t, true);
            response = "reconnecting " + t->serial_name() + " [" +
                       to_string(t->GetConnectionState()) + "]\n";
        }
        SendOkay(reply_fd, response);
        return HostRequestResult::Handled;
    }

    if (service == "attach") {
        std::string error;
        // HACK:
        // Detaching the transport will lead to all of its sockets being closed,
        // but we're handling one of those sockets right now!
        //
        // Mark the socket as not having a transport, knowing that it'll be cleaned up by the
        // function that called us.
        atransport* t = s->transport.get()
                                ? take_transport(s)
                                : TransportLookup::acquire(type, serial, transport_id, error, true);
        if (!t) {
            SendFail(reply_fd, error);
            return HostRequestResult::Handled;
        }

        register_attached_device(t->serial_name());
        std::string attach_error = error;
        if (attach_transport(t, attach_error)) {
            SendOkay(reply_fd,
                     android::base::StringPrintf("%s attached", t->serial_name().c_str()));
        } else {
            SendFail(reply_fd, attach_error);
        }
        return HostRequestResult::Handled;
    }

    if (service == "detach") {
        std::string error;
        atransport* t = s->transport.get() ? s->transport.get()
                                     : TransportLookup::acquire(type, serial, transport_id,
                                                               error, true);
        if (!t) {
            SendFail(reply_fd, error);
            return HostRequestResult::Handled;
        }

        register_detached_device(t->serial_name());
        std::string detach_error = error;
        if (detach_transport(t, detach_error)) {
            SendOkay(reply_fd,
                     android::base::StringPrintf("%s detached", t->serial_name().c_str()));
        } else {
            SendFail(reply_fd, detach_error);
        }
        return HostRequestResult::Handled;
    }

    // The service went through a C string here, so it ends at its first NUL.
    std::string service_str(service);
    // s->transport is read here rather than when the acquirer ran; nothing in between changes it.
    if (handle_forward_request_impl(c_string_view(service_str.c_str()), s->transport.get() != nullptr,
                                    s->transport.get(), type, serial, transport_id, reply_fd)) {
        return HostRequestResult::Handled;
    }

    if (handle_mdns_request(service, reply_fd)) {
        return HostRequestResult::Handled;
    }

    return HostRequestResult::Unhandled;
}

// Shared across threads: the USB scan thread reports the scan done (client/usb_osx.cpp:554,
// usb_linux.cpp:669, usb_libusb_hotplug.cpp:178), transport changes report from the looper
// (transport.cpp update_transports), and adb_server_main waits.
class InitState {
  public:
    // Wakes the waiter once the transports are ready and the scan is complete. The original
    // notified just after unlocking; notifying under the lock wakes the same waiters.
    void set_transports_ready(bool result) {
        std::lock_guard<std::mutex> lock(mutex_);
        transports_ready_ = result;
        if (transports_ready_ && device_scan_complete_) {
            cv_.notify_all();
        }
    }

    // Returns false if the scan was already complete.
    bool mark_device_scan_complete() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (device_scan_complete_) {
            return false;
        }

        device_scan_complete_ = true;
        return true;
    }

    void wait_until_ready(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait_for(lock, timeout,
                     [this]() { return device_scan_complete_ && transports_ready_; });
    }

  private:
    std::mutex mutex_;
    std::condition_variable cv_;
    bool device_scan_complete_ = false;
    bool transports_ready_ = false;
};

// Never destroyed, like the *new globals it replaces: USB threads may still report while the
// process exits.
class __unsafe InitStateHolder {
  public:
    __unsafe static InitState& get() {
        static auto& state = *new InitState();
        return state;
    }
};

void update_transport_status() {
    bool result = iterate_transports([](const atransport* t) {
        if (t->type == kTransportUsb && t->online != 1) {
            return false;
        }
        return true;
    });

    InitStateHolder::get().set_transports_ready(result);
}

void adb_notify_device_scan_complete() {
    if (!InitStateHolder::get().mark_device_scan_complete()) {
        return;
    }

    update_transport_status();
}

void adb_wait_for_device_initialization() {
    InitStateHolder::get().wait_until_ready(3s);
}

#endif  // ADB_HOST
