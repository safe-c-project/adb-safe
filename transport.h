/*
 * Copyright (C) 2011 The Android Open Source Project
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

#ifndef __TRANSPORT_H
#define __TRANSPORT_H

#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <android-base/macros.h>
#include <android-base/thread_annotations.h>
#include <openssl/rsa.h>

#include "adb.h"
#include "adb_unique_fd.h"
#include "safe_cxx.h"
#include "types.h"

// Even though the feature set is used as a set, we only have a dozen or two
// of available features at any moment. Vector works much better in terms of
// both memory usage and performance for these sizes.
using FeatureSet = std::vector<std::string>;

namespace adb {
namespace tls {

class TlsConnection;

}  // namespace tls
}  // namespace adb

const FeatureSet& supported_features();

// Encodes and decodes FeatureSet objects into human-readable strings.
std::string FeatureSetToString(const FeatureSet& features);
FeatureSet StringToFeatureSet(const std::string& features_string);

// Returns true if both local features and |feature_set| support |feature|.
bool CanUseFeature(const FeatureSet& feature_set, const std::string& feature);

// Do not use any of [:;=,] in feature strings, they have special meaning
// in the connection banner.
inline constexpr char kFeatureShell2[] = "shell_v2";
// The 'cmd' command is available
inline constexpr char kFeatureCmd[] = "cmd";
inline constexpr char kFeatureStat2[] = "stat_v2";
inline constexpr char kFeatureLs2[] = "ls_v2";
// The server is running with libusb enabled.
inline constexpr char kFeatureLibusb[] = "libusb";
// adbd supports `push --sync`.
inline constexpr char kFeaturePushSync[] = "push_sync";
// adbd supports installing .apex packages.
inline constexpr char kFeatureApex[] = "apex";
// adbd has b/110953234 fixed.
inline constexpr char kFeatureFixedPushMkdir[] = "fixed_push_mkdir";
// adbd supports android binder bridge (abb) in interactive mode using shell protocol.
inline constexpr char kFeatureAbb[] = "abb";
// adbd supports abb using raw pipe.
inline constexpr char kFeatureAbbExec[] = "abb_exec";
// adbd properly updates symlink timestamps on push.
inline constexpr char kFeatureFixedPushSymlinkTimestamp[] = "fixed_push_symlink_timestamp";
// Implement `adb remount` via shelling out to /system/bin/remount.
inline constexpr char kFeatureRemountShell[] = "remount_shell";
// adbd supports `track-app` service reporting debuggable/profileable apps.
inline constexpr char kFeatureTrackApp[] = "track_app";
// adbd supports version 2 of send/recv.
inline constexpr char kFeatureSendRecv2[] = "sendrecv_v2";
// adbd supports brotli for send/recv v2.
inline constexpr char kFeatureSendRecv2Brotli[] = "sendrecv_v2_brotli";
// adbd supports LZ4 for send/recv v2.
inline constexpr char kFeatureSendRecv2LZ4[] = "sendrecv_v2_lz4";
// adbd supports Zstd for send/recv v2.
inline constexpr char kFeatureSendRecv2Zstd[] = "sendrecv_v2_zstd";
// adbd supports dry-run send for send/recv v2.
inline constexpr char kFeatureSendRecv2DryRunSend[] = "sendrecv_v2_dry_run_send";
// adbd supports delayed acks.
inline constexpr char kFeatureDelayedAck[] = "delayed_ack";
// adbd supports `dev-raw` service
inline constexpr char kFeatureDevRaw[] = "devraw";
// support for `auto-setup-adb-over-wifi`, allowing pairing from USB without user intervention.
inline constexpr char kFeatureAutoSetupAdbOverWifi[] = "auto_setup_adb_over_wifi";

__unsafe TransportId NextTransportId();

// Abstraction for a non-blocking packet transport.
// Marked an owner for -fsafe-cxx: its one borrow, transport_, points back at the atransport
// that owns it, and a parameter of a type holding a borrow is refused even in trusted code.
struct ADB_OWNER Connection {
    Connection() = default;
    virtual ~Connection() = default;

    void SetTransport(atransport* transport) { transport_ = transport; }

    virtual bool Write(std::unique_ptr<apacket> packet) = 0;

    // Return true if the transport successfully started.
    virtual bool Start() = 0;
    virtual void Stop() = 0;

    virtual bool DoTlsHandshake(RSA* key, std::string* auth_key = nullptr) = 0;

    // Stop, and reset the device if it's a USB connection.
    virtual void Reset();

    virtual bool SupportsDetach() const { return false; }

    virtual bool Attach(std::string* error) {
        *error = "transport type doesn't support attach";
        return false;
    }

    virtual bool Detach(std::string* error) {
        *error = "transport type doesn't support detach";
        return false;
    }

    __unsafe std::string Serial() const;

    UncheckedPtr<atransport> transport_;

    static std::unique_ptr<Connection> FromFd(unique_fd fd);

    virtual uint64_t NegotiatedSpeedMbps() { return 0; }
    virtual uint64_t MaxSpeedMbps() { return 0; }
};

// Abstraction for a blocking packet transport.
struct BlockingConnection {
    BlockingConnection() = default;
    BlockingConnection(const BlockingConnection& copy) = delete;
    BlockingConnection(BlockingConnection&& move) = delete;

    // Destroy a BlockingConnection. Formerly known as 'Close' in atransport.
    virtual ~BlockingConnection() = default;

    // Read/Write a packet. These functions are concurrently called from a transport's reader/writer
    // threads.
    virtual bool Read(apacket* packet) = 0;
    virtual bool Write(apacket* packet) = 0;

    virtual bool DoTlsHandshake(RSA* key, std::string* auth_key = nullptr) = 0;

    // Terminate a connection.
    // This method must be thread-safe, and must cause concurrent Reads/Writes to terminate.
    // Formerly known as 'Kick' in atransport.
    virtual void Close() = 0;

    // Terminate a connection, and reset it.
    virtual void Reset() = 0;

    virtual uint64_t NegotiatedSpeedMbps() { return 0; }
    virtual uint64_t MaxSpeedMbps() { return 0; }
};

// Trusted: owns the read and write std::threads (not on the checked list) and joins them in Stop().
// They are in State, with the lock and what it guards. State is defined here and not in transport.cpp
// because of safe-c-asks/01-pimpl-link-error.cpp.
struct ADB_OWNER BlockingConnectionAdapter final : public Connection {
    __unsafe explicit BlockingConnectionAdapter(std::unique_ptr<BlockingConnection> connection);
    BlockingConnectionAdapter(const BlockingConnectionAdapter&) = delete;
    BlockingConnectionAdapter& operator=(const BlockingConnectionAdapter&) = delete;

    __unsafe virtual ~BlockingConnectionAdapter();

    __unsafe virtual bool Write(std::unique_ptr<apacket> packet) override final;

    __unsafe virtual bool Start() override final;
    __unsafe virtual void Stop() override final;
    __unsafe virtual bool DoTlsHandshake(RSA* key, std::string* auth_key) override final;

    __unsafe virtual void Reset() override final;

    __unsafe virtual uint64_t NegotiatedSpeedMbps() override;
    __unsafe virtual uint64_t MaxSpeedMbps() override;

  private:
    struct __unsafe State {
        explicit State(std::unique_ptr<BlockingConnection> connection)
            : underlying_(std::move(connection)) {}

        bool started_ GUARDED_BY(mutex_) = false;
        bool stopped_ GUARDED_BY(mutex_) = false;

        const std::unique_ptr<BlockingConnection> underlying_;
        std::thread read_thread_ GUARDED_BY(mutex_);
        std::thread write_thread_ GUARDED_BY(mutex_);

        std::deque<std::unique_ptr<apacket>> write_queue_ GUARDED_BY(mutex_);
        std::mutex mutex_;
        std::condition_variable cv_;

        std::once_flag error_flag_;
    };

    // Call with state_->mutex_ held.
    __unsafe void StartReadThread();
    __unsafe std::unique_ptr<apacket> NextWrite();

    State* state_ = nullptr;
};

struct FdConnection : public BlockingConnection {
    explicit FdConnection(unique_fd fd);
    ~FdConnection();

    bool Read(apacket* packet) override final;
    bool Write(apacket* packet) override final;
    // OpenSSL and setsockopt glue: raw key and timeval pointers.
    __unsafe bool DoTlsHandshake(RSA* key, std::string* auth_key) override final;

    void Close() override;
    virtual void Reset() override final { Close(); }

  private:
    // ReadFdExactly/WriteFdExactly and TlsConnection take a pointer and a length.
    __unsafe bool DispatchRead(std::span<char> buf);
    __unsafe bool DispatchWrite(std::span<const char> buf);

    unique_fd fd_;
    // Null until a TLS handshake succeeds.
    std::unique_ptr<adb::tls::TlsConnection> ADB_NULLABLE tls_;
};

// Waits for a transport's connection to be not pending. This is a separate
// object so that the transport can be destroyed and another thread can be
// notified of it in a race-free way.
class ConnectionWaitable {
  public:
    ConnectionWaitable() = default;
    ~ConnectionWaitable() = default;

    // Waits until the first CNXN packet has been received by the owning
    // atransport, or the specified timeout has elapsed. Can be called from any
    // thread.
    //
    // Returns the transport's state as it was when the connection was
    // established if the CNXN packet was received in a timely fashion, nullopt
    // otherwise. The transport itself may be gone by the time the wait returns.
    std::optional<ConnectionState> WaitForConnection(std::chrono::milliseconds timeout);

    // Can be called from any thread when the connection stops being pending.
    // Only the first invocation will be acknowledged, the rest will be no-ops.
    void SetConnectionEstablished(bool success, ConnectionState state = kCsAny);

  private:
    bool connection_established_ GUARDED_BY(mutex_) = false;
    ConnectionState state_ GUARDED_BY(mutex_) = kCsAny;
    bool connection_established_ready_ GUARDED_BY(mutex_) = false;
    std::mutex mutex_;
    std::condition_variable cv_;

    DISALLOW_COPY_AND_ASSIGN(ConnectionWaitable);
};

enum class ReconnectResult {
    Retry,
    Success,
    Abort,
};

#if ADB_HOST
struct usb_handle;
#endif

// The one piece of atransport that several threads touch: the reconnect thread swaps the
// connection while the main thread and the transport threads read it. Keeping the lock here, not
// in atransport, leaves the rest of atransport confined to the main thread.
//
// Trusted: the threads share the Connection itself, whose methods are written for that, and the
// checker cannot see it. The lock and the pointer are in State, which no checked code can reach.
class ADB_OWNER ConnectionSlot {
  public:
    __unsafe ConnectionSlot();
    ConnectionSlot(const ConnectionSlot&) = delete;
    ConnectionSlot& operator=(const ConnectionSlot&) = delete;
    __unsafe ~ConnectionSlot();

    // Null until the first set.
    __unsafe std::shared_ptr<Connection> ADB_NULLABLE get() const;
    __unsafe void set(std::shared_ptr<Connection> connection);

  private:
    struct __unsafe State {
        std::mutex mutex_;
        std::shared_ptr<Connection> connection_ GUARDED_BY(mutex_);
    };
    State* state_ = nullptr;
};

class atransport : public enable_weak_from_this<atransport> {
  public:
    // TODO(danalbert): We expose waaaaaaay too much stuff because this was
    // historically just a struct, but making the whole thing a more idiomatic
    // class in one go is a very large change. Given how bad our testing is,
    // it's better to do this piece by piece.

    using ReconnectCallback = std::function<ReconnectResult(atransport*)>;

    atransport(TransportType t, ReconnectCallback reconnect, ConnectionState state)
        : id(NextTransportId()),
          type(t),
          kicked_(false),
          connection_state_(state),
          reconnect_(std::move(reconnect)) {
        // Initialize protocol to min version for compatibility with older versions.
        // Version will be updated post-connect.
        protocol_version = A_VERSION_MIN;
        max_payload = MAX_PAYLOAD;
    }
    __unsafe atransport(TransportType t, ConnectionState state = kCsOffline)
        : atransport(t, [](atransport*) { return ReconnectResult::Abort; }, state) {}
    ~atransport();

    int Write(apacket* p);
    void Reset();
    void Kick();
    bool kicked() const { return kicked_; }

    // ConnectionState can be read by all threads, but can only be written in the main thread.
    ConnectionState GetConnectionState() const;
    void SetConnectionState(ConnectionState state);

    void SetConnection(std::shared_ptr<Connection> connection);
    std::shared_ptr<Connection> ADB_NULLABLE connection() { return connection_.get(); }

    bool HandleRead(std::unique_ptr<apacket> p);
    void HandleError(const std::string& error);

#if ADB_HOST
    void SetUsbHandle(usb_handle* h) { usb_handle_ = h; }
    __unsafe usb_handle* GetUsbHandle() ADB_LIFETIMEBOUND { return usb_handle_.get(); }

    // Interface for management/filter on forward:reverse: configuration.
    void UpdateReverseConfig(std::string_view service_addr);
    bool IsReverseConfigured(const std::string& local_addr);
#endif

    const TransportId id = 0;

    bool online = false;
    TransportType type = kTransportAny;

    // Uniquely identify a transport, the name can be freely picked. Default values:
    // USB: The serial-number of the device (43081FDAS000ST)
    // TCP: IP:PORT (192.168.86.43:5555)
    // TLS: Domain Name (adb-43081FDAS000ST-XKzA7F._adb-tls-connect._tcp)
    std::string name;

    std::string product;
    std::string model;
    std::string device;
    std::string devpath;

    // If this is set, the transport will initiate the connection with a
    // START_TLS command, instead of AUTH.
    bool use_tls = false;
    int tls_version = A_STLS_VERSION;
    int get_tls_version() const;

#if !ADB_HOST
    // Used to provide the key to the framework.
    std::string auth_key;
    std::optional<uint64_t> auth_id;
#endif

    bool IsTcpDevice() const { return type == kTransportLocal; }

#if ADB_HOST
    // The current key being authorized.
    std::shared_ptr<RSA> Key();
    std::shared_ptr<RSA> NextKey();
    void ResetKeys();
#endif

    char token[TOKEN_SIZE] = {};
    size_t failed_auth_attempts = 0;

    std::string serial_name() const { return !name.empty() ? name : "<unknown>"; }

    void update_version(int version, size_t payload);
    int get_protocol_version() const;
    size_t get_max_payload() const;

    const FeatureSet& features() const { return features_; }

    bool has_feature(const std::string& feature) const;

    bool SupportsDelayedAck() const { return delayed_ack_; }
    void SetDelayedAck(bool enable) { delayed_ack_ = enable; }

    // Loads the transport's feature set from the given string.
    void SetFeatures(const std::string& features_string);

    // adisconnect is a C callback record the caller owns; the list holds raw pointers to them.
    __unsafe void AddDisconnect(adisconnect* disconnect);
    __unsafe void RemoveDisconnect(adisconnect* disconnect);
    __unsafe void RunDisconnects();

#if ADB_HOST
    bool Attach(std::string* error);
    bool Detach(std::string* error);
#endif

#if ADB_HOST
    // Returns true if |target| matches this transport. A matching |target| can be any of:
    //   * <serial>
    //   * <devpath>
    //   * product:<product>
    //   * model:<model>
    //   * device:<device>
    //
    // If this is a local transport, serial will also match [tcp:|udp:]<hostname>[:port] targets.
    // For example, serial "100.100.100.100:5555" would match any of:
    //   * 100.100.100.100
    //   * tcp:100.100.100.100
    //   * udp:100.100.100.100:5555
    // This is to make it easier to use the same network target for both fastboot and adb.
    bool MatchesTarget(const std::string& target) const;

    // Notifies that the atransport is no longer waiting for the connection
    // being established.
    void SetConnectionEstablished(bool success);

    // Gets a shared reference to the ConnectionWaitable.
    std::shared_ptr<ConnectionWaitable> connection_waitable() { return connection_waitable_; }

    // Attempts to reconnect with the underlying Connection.
    __unsafe ReconnectResult Reconnect();

    void SetReconnect(ReconnectCallback reconnect) { reconnect_ = std::move(reconnect); }
#endif

  private:
    std::atomic<bool> kicked_;

    // A set of features transmitted in the banner with the initial connection.
    // This is stored in the banner as 'features=feature0,feature1,etc'.
    FeatureSet features_;
    // Atomic: update_version writes them on the main thread (CNXN) while the read thread
    // checks each header against max_payload (check_header).
    std::atomic<int> protocol_version;
    std::atomic<size_t> max_payload;

    // A list of adisconnect callbacks called when the transport is kicked.
    std::list<UncheckedPtr<adisconnect>> disconnects_;

    std::atomic<ConnectionState> connection_state_;
#if ADB_HOST
    std::deque<std::shared_ptr<RSA>> keys_;
#endif

#if ADB_HOST
    // A sharable object that can be used to wait for the atransport's
    // connection to be established.
    std::shared_ptr<ConnectionWaitable> connection_waitable_ =
            std::make_shared<ConnectionWaitable>();
#endif

    // The underlying connection object. Its own lock: the reconnect thread swaps it in
    // (init_socket_transport_tcp) while the main thread and the transport threads read it.
    ConnectionSlot connection_;

#if ADB_HOST
    // USB handle for the connection, if available.
    UncheckedPtr<usb_handle> usb_handle_;
#endif

    // A callback that will be invoked when the atransport needs to reconnect.
    ReconnectCallback reconnect_;

    bool delayed_ack_ = false;

#if ADB_HOST
    // Track remote addresses against local addresses (configured)
    // through `adb reverse` commands.
    // Access constrained to primary thread by virtue of check_main_thread().
    std::map<std::string, std::string> reverse_forwards_;
#endif

    DISALLOW_COPY_AND_ASSIGN(atransport);
};

// --one-device command line parameter is eventually put here.
__unsafe void transport_set_one_device(const char* adb_one_device);

// Returns one device owned by this server of nullptr if all devices belong to server.
__unsafe const char* transport_get_one_device();

// Returns true if the adb server owns all devices, or `serial`.
bool transport_server_owns_device(std::string_view serial);

// Returns true if the adb server owns all devices, `serial`, or `dev_path`.
bool transport_server_owns_device(std::string_view dev_path, std::string_view serial);

/*
 * Obtain a transport from the available transports.
 * If transport_name is non-null then only the device with that name will be chosen.
 * If transport_id is non-zero then only the device with that transport ID will be chosen.
 * If multiple devices/emulators would match, *is_ambiguous (if non-null)
 * is set to true and nullptr returned.
 * If no suitable transport is found, error is set and nullptr returned.
 */
atransport* acquire_one_transport(TransportType type, const char* transport_name,
                                  TransportId transport_id, bool* is_ambiguous,
                                  std::string* error_out, bool accept_any_state = false,
                                  ConnectionState* state_out = nullptr);
void kick_transport(atransport* t, bool reset = false);
void update_transports();

// Iterates across all of the current and pending transports.
// Stops iteration and returns false if fn returns false, otherwise returns true.
bool iterate_transports(std::function<bool(const atransport*)> fn);

void init_reconnect_handler();
void init_mdns_transport_discovery();

#if ADB_HOST
atransport* find_transport(const char* transport_name);

void kick_all_tcp_devices();
#endif

void kick_all_transports();

void kick_all_tcp_tls_transports();

#if !ADB_HOST
void kick_all_transports_by_auth_key(std::string_view auth_key);
#endif

void register_transport(atransport* transport);

#if ADB_HOST
__unsafe void init_usb_transport(atransport* t, usb_handle* usb);

void register_libusb_transport(std::shared_ptr<Connection> connection, const char* transport_name,
                               const char* devpath, unsigned writable);

void register_usb_transport(usb_handle* h, const char* serial, const char* devpath,
                            unsigned writeable);

// This should only be used for transports with connection_state == kCsNoPerm.
void unregister_usb_transport(usb_handle* usb);

__unsafe bool connect_emulator(int port);
int connect_emulator_arbitrary_ports(int console_port, int adb_port, std::string* error);
/* Connect to a network address and register it as a device */
void connect_device(const std::string& address, std::string* response);

#endif

/* initialize a transport object's func pointers and state */
__unsafe int init_socket_transport(atransport* t, unique_fd fd, int port, bool is_emulator);

// Cause new transports to be init'd and added to the list.
// The transport name uniquely identify a transport. An attempt to register a transport with a name
// already present in our pending/established list will be rejected.
bool register_socket_transport(unique_fd s, std::string transport_name, int port, bool is_emulator,
                               atransport::ReconnectCallback reconnect, bool use_tls,
                               int* error = nullptr);

bool check_header(apacket* p, atransport* t);

void close_usb_devices(bool reset = false);
void close_devices(std::function<bool(const atransport*)> predicate, bool reset = false);

void send_packet(apacket* p, atransport* t);

#if ADB_HOST
enum TrackerOutputType { SHORT_TEXT, LONG_TEXT, PROTOBUF, TEXT_PROTOBUF };
asocket* create_device_tracker(TrackerOutputType type);
std::string list_transports(TrackerOutputType type);
bool burst_mode_enabled();
#endif

#endif /* __TRANSPORT_H */
