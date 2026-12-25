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
#include "adb_client.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <array>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <android-base/file.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/thread_annotations.h>
#include <cutils/sockets.h>

#include "adb_io.h"
#include "adb_utils.h"
#include "socket_spec.h"
#include "sysdeps/chrono.h"

static void print_error(const std::string& message) {
    fprintf(stderr, "%s\n", message.c_str());
}

// Which device the command line asked for.
struct ClientTarget {
    TransportType transport = kTransportAny;
    std::optional<std::string> serial;
    TransportId transport_id = 0;
};

// What the command line set, before anything here runs. The strings live as long as the process.
class __unsafe ClientSettings {
  public:
    static inline TransportType transport = kTransportAny;
    static inline const char* serial = nullptr;
    static inline TransportId transport_id = 0;

    static inline const char* server_socket_spec = nullptr;
    static inline const char* one_device = nullptr;

    __unsafe static ClientTarget target() {
        ClientTarget result;
        result.transport = transport;
        if (serial) result.serial = serial;
        result.transport_id = transport_id;
        return result;
    }
    __unsafe static std::string socket_spec() { return server_socket_spec; }
    __unsafe static std::optional<std::string> required_device() {
        if (!one_device) return std::nullopt;
        return one_device;
    }
};

void adb_set_transport(TransportType type, const char* serial, TransportId transport_id) {
    ClientSettings::transport = type;
    ClientSettings::serial = serial;
    ClientSettings::transport_id = transport_id;
}

void adb_get_transport(TransportType* type, const char** serial, TransportId* transport_id) {
    if (type) *type = ClientSettings::transport;
    if (serial) *serial = ClientSettings::serial;
    if (transport_id) *transport_id = ClientSettings::transport_id;
}

void adb_set_socket_spec(const char* socket_spec) {
    if (ClientSettings::server_socket_spec) {
        LOG(FATAL) << "attempted to reinitialize adb_server_socket_spec " << socket_spec << " (was " << ClientSettings::server_socket_spec << ")";
    }
    ClientSettings::server_socket_spec = socket_spec;
}

void adb_set_one_device(const char* one_device) {
    ClientSettings::one_device = one_device;
}

// Trusted: every bit pattern is a TransportId.
__unsafe static bool read_transport_id(int fd, TransportId& id) {
    return ReadFdExactly(fd, &id, sizeof(id));
}

static std::optional<TransportId> switch_socket_transport(int fd, std::string* error) {
    const ClientTarget target = ClientSettings::target();
    TransportId result = 0;
    bool read_transport = true;

    std::string service;
    if (target.transport_id) {
        read_transport = false;
        service += "host:transport-id:";
        service += std::to_string(target.transport_id);
        result = target.transport_id;
    } else if (target.serial) {
        service += "host:tport:serial:";
        service += *target.serial;
    } else {
        std::string transport_type = "???";
        switch (target.transport) {
          case kTransportUsb:
              transport_type = "usb";
              break;
          case kTransportLocal:
              transport_type = "local";
              break;
          case kTransportAny:
              transport_type = "any";
              break;
          case kTransportHost:
            // no switch necessary
            return 0;
        }
        service += "host:tport:";
        service += transport_type;
    }

    if (!SendProtocolString(fd, service)) {
        *error = perror_str("write failure during connection");
        return std::nullopt;
    }

    LOG(DEBUG) << "Switch transport in progress: " << service;

    if (!adb_status(fd, error)) {
        DLOG(ADB) << android::base::StringPrintf("Switch transport failed: %s", error->c_str());
        return std::nullopt;
    }

    if (read_transport) {
        if (!read_transport_id(fd, result)) {
            *error = "failed to read transport id from server";
            return std::nullopt;
        }
    }

    DLOG(ADB) << "Switch transport success";
    return result;
}

bool adb_status(borrowed_fd fd, std::string* error) {
    std::array<char, 4> buf{};
    if (!ReadFdExactly(fd, buf)) {
        *error = perror_str("protocol fault (couldn't read status)");
        return false;
    }

    const std::string status(buf.begin(), buf.end());
    if (status == "OKAY") {
        return true;
    }

    if (status != "FAIL") {
        *error = android::base::StringPrintf("protocol fault (status %02x %02x %02x %02x?!)",
                                             buf[0], buf[1], buf[2], buf[3]);
        return false;
    }

    std::string message;
    if (ReadProtocolString(fd, out_param(message), error)) {
        *error = std::move(message);
    }
    return false;
}

static int _adb_connect(std::string_view service, TransportId* ADB_NULLABLE transport, std::string* error,
                        bool force_switch = false) {
    LOG(DEBUG) << "_adb_connect: " << service;
    if (service.empty() || service.size() > MAX_PAYLOAD) {
        *error = android::base::StringPrintf("bad service name length (%zd)", service.size());
        return -1;
    }

    std::string reason;
    const std::string socket_spec = ClientSettings::socket_spec();
    SocketConnection connection;
    if (!socket_spec_connect(connection, socket_spec, reason)) {
        *error = android::base::StringPrintf("cannot connect to daemon at %s: %s",
                                             socket_spec.c_str(), reason.c_str());
        return -2;
    }
    unique_fd fd = std::move(connection.fd);

    if (!service.starts_with("host") || force_switch) {
        std::optional<TransportId> transport_result = switch_socket_transport(fd.get(), error);
        if (!transport_result) {
            return -1;
        }

        if (transport) {
            *transport = *transport_result;
        }
    }

    if (!SendProtocolString(fd.get(), service)) {
        *error = perror_str("write failure during connection");
        return -1;
    }

    if (!adb_status(fd.get(), error)) {
        return -1;
    }

    DLOG(ADB) << android::base::StringPrintf("_adb_connect: return fd %d", fd.get());
    return fd.release();
}

bool adb_kill_server() {
    DLOG(ADB) << "adb_kill_server";
    std::string reason;
    const std::string socket_spec = ClientSettings::socket_spec();
    SocketConnection connection;
    if (!socket_spec_connect(connection, socket_spec, reason)) {
        print_error("cannot connect to daemon at " + socket_spec + ": " + reason);
        return true;
    }
    unique_fd fd = std::move(connection.fd);

    if (!SendProtocolString(fd.get(), "host:kill")) {
        print_error("error: write failure during connection: " + errno_str());
        return false;
    }

    std::array<char, 4> buf{};
    if (!ReadFdExactly(fd.get(), buf)) {
        print_error("error: failed to read response from server");
        return false;
    }

    const std::string status(buf.begin(), buf.end());
    if (status == "OKAY") {
        // Nothing to do.
    } else if (status == "FAIL") {
        std::string output, error;
        if (!ReadProtocolString(fd.get(), out_param(output), out_param(error))) {
            print_error("error: " + error);
            return false;
        }

        print_error("error: " + output);
        return false;
    }

    // Now that no more data is expected, wait for socket orderly shutdown or error, indicating
    // server death.
    ReadOrderlyShutdown(fd.get());
    return true;
}

int adb_connect(std::string_view service, std::string* error) {
    return adb_connect(nullptr, service, error);
}

#if defined(__linux__)
std::optional<std::string> adb_get_server_executable_path() {
    int port;
    std::string error;
    if (!parse_tcp_socket_spec(ClientSettings::socket_spec(), nullptr, &port, nullptr, &error)) {
        return {};
    }

    return adb_get_android_dir_path() + OS_PATH_SEPARATOR + "adb." + std::to_string(port);
}
#endif

static bool start_server(const std::string& socket_spec, std::string* error) {
    // On a "one_device_required" system, the server will not start without the "one_device"
    // parameter. If "--one_device" was not provided (ClientSettings::one_device), we attempt
    // to find the value from the "-s" parameter (ClientSettings::serial).
    std::optional<std::string> one_device = ClientSettings::required_device();
    if (!one_device && is_one_device_mandatory()) {
        one_device = ClientSettings::target().serial;
    }
    if (launch_server(socket_spec.c_str(), one_device ? one_device->c_str() : nullptr)) {
        print_error("* failed to start daemon");
        // launch_server() has already printed detailed error info, so just
        // return a generic error string about the overall adb_connect()
        // that the caller requested.
        *error = "cannot connect to daemon";
        return false;
    }
    print_error("* daemon started successfully");
    // The server will wait until it detects all of its connected devices before acking.
    // Return to _adb_connect.
    return true;
}

// Trusted: sscanf writes one int.
__unsafe static std::optional<int> parse_version(const std::string& version_string) {
    int version;
    if (sscanf(version_string.c_str(), "%04x", &version) != 1) return std::nullopt;
    return version;
}

static bool __adb_check_server_version(std::string* error) {
    unique_fd fd(_adb_connect("host:version", nullptr, error));

    const std::string socket_spec = ClientSettings::socket_spec();
    bool local = is_local_socket_spec(socket_spec);
    if (fd == -2 && !local) {
        print_error("* cannot start server on remote host");
        // error is the original network connection error
        return false;
    } else if (fd == -2) {
        print_error("* daemon not running; starting now at " + socket_spec);
        return start_server(socket_spec, error);
    } else {
        // If a server is already running, check its version matches.
        int version = 0;

        // If we have a file descriptor, then parse version result.
        if (fd >= 0) {
            std::string version_string;
            if (!ReadProtocolString(fd, out_param(version_string), error)) {
                return false;
            }

            ReadOrderlyShutdown(fd);

            if (std::optional<int> parsed = parse_version(version_string)) {
                version = *parsed;
            } else {
                *error = android::base::StringPrintf("cannot parse version string: %s",
                                                     version_string.c_str());
                return false;
            }
        } else {
            // If fd is -1 check for "unknown host service" which would
            // indicate a version of adb that does not support the
            // version command, in which case we should fall-through to kill it.
            if (*error != "unknown host service") {
                return false;
            }
        }

        if (version != ADB_SERVER_VERSION) {
#if defined(__linux__)
            if (version > ADB_SERVER_VERSION && local) {
                // Try to re-exec the existing adb server's binary.
                constexpr const char* adb_reexeced = "adb (re-execed)";
                if (strcmp(adb_reexeced, *__adb_argv) != 0) {
                    __adb_argv[0] = adb_reexeced;
                    std::optional<std::string> server_path_path = adb_get_server_executable_path();
                    std::string server_path;
                    if (server_path_path &&
                        android::base::ReadFileToString(*server_path_path, &server_path)) {
                        if (execve(server_path.c_str(), const_cast<char**>(__adb_argv),
                                   const_cast<char**>(__adb_envp)) == -1) {
                            LOG(ERROR) << "failed to exec newer version at " << server_path;
                        }

                        // Fall-through to restarting the server.
                    }
                }
            }
#endif

            print_error(android::base::StringPrintf(
                    "adb server version (%d) doesn't match this client (%d); killing...", version,
                    ADB_SERVER_VERSION));
            adb_kill_server();
            return start_server(socket_spec, error);
        }
    }

    return true;
}

struct ServerVersionCheck {
    bool ok = false;
    std::string error;
};

static ServerVersionCheck check_server_version() {
    ServerVersionCheck result;
    result.ok = __adb_check_server_version(out_param(result.error));
    return result;
}

bool adb_check_server_version(std::string* error) {
    // Only check the version once per process, since this isn't atomic anyway.
    static const ServerVersionCheck result [[clang::no_destroy]] = check_server_version();
    *error = result.error;
    return result.ok;
}

int adb_connect(TransportId* ADB_NULLABLE transport, std::string_view service, std::string* error,
                bool force_switch_device) {
    LOG(DEBUG) << "adb_connect: service: " << service;

    // Query the adb server's version.
    if (!adb_check_server_version(error)) {
        return -1;
    }

    // if the command is start-server, we are done.
    if (service == "host:start-server") {
        return 0;
    }

    unique_fd fd(_adb_connect(service, transport, error, force_switch_device));
    if (fd == -1) {
        DLOG(ADB) << android::base::StringPrintf("_adb_connect error: %s", error->c_str());
    } else if(fd == -2) {
        print_error("* daemon still not running");
    }
    DLOG(ADB) << android::base::StringPrintf("adb_connect: return fd %d", fd.get());

    return fd.release();
}

bool adb_command(const std::string& service) {
    std::string error;
    unique_fd fd(adb_connect(service, out_param(error)));
    if (fd < 0) {
        print_error("error: " + error);
        return false;
    }

    if (!adb_status(fd.get(), out_param(error))) {
        print_error("error: " + error);
        return false;
    }

    ReadOrderlyShutdown(fd.get());
    return true;
}

bool adb_query(const std::string& service, std::string* result, std::string* error,
               bool force_switch_device) {
    DLOG(ADB) << android::base::StringPrintf("adb_query: %s", service.c_str());
    unique_fd fd(adb_connect(nullptr, service, error, force_switch_device));
    if (fd < 0) {
        return false;
    }

    result->clear();
    if (!ReadProtocolString(fd.get(), result, error)) {
        return false;
    }

    ReadOrderlyShutdown(fd.get());
    return true;
}

std::string format_host_command(const char* command) {
    const ClientTarget target = ClientSettings::target();
    if (target.transport_id) {
        return android::base::StringPrintf("host-transport-id:%" PRIu64 ":%s", target.transport_id,
                                           command);
    } else if (target.serial) {
        return android::base::StringPrintf("host-serial:%s:%s", target.serial->c_str(), command);
    }

    const char* prefix = "host";
    if (target.transport == kTransportUsb) {
        prefix = "host-usb";
    } else if (target.transport == kTransportLocal) {
        prefix = "host-local";
    }
    return android::base::StringPrintf("%s:%s", prefix, command);
}

// The features of the current preferred transport, once they have been asked for.
class __unsafe FeatureCache {
  public:
    __unsafe static std::mutex& mutex() {
        static auto& mutex = *new std::mutex();
        return mutex;
    }
    __unsafe static std::optional<FeatureSet>& features() REQUIRES(mutex()) {
        static auto& features = *new std::optional<FeatureSet>();
        return features;
    }
};

std::optional<FeatureSet> adb_get_feature_set(std::string* ADB_NULLABLE error) {
    std::lock_guard<std::mutex> lock(FeatureCache::mutex());
    std::optional<FeatureSet>& features = FeatureCache::features();
    if (!features) {
        std::string result;
        std::string err;
        if (adb_query(format_host_command("features"), out_param(result), out_param(err))) {
            features = StringToFeatureSet(result);
        } else {
            if (error) {
                *error = err;
            }
        }
    }
    return features;
}

