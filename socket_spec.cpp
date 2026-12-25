/*
 * Copyright (C) 2016 The Android Open Source Project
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

#include "socket_spec.h"

#include <array>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <android-base/parseint.h>
#include <android-base/parsenetaddress.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <fmt/format.h>
#include <cutils/sockets.h>

#include "adb.h"
#include "adb_auth.h"
#include "adb_mdns.h"
#include "adb_utils.h"
#include "sysdeps.h"

using namespace std::string_literals;

using android::base::StringPrintf;

#if defined(__linux__)
#define ADB_LINUX 1
#else
#define ADB_LINUX 0
#endif

#if defined(_WIN32)
#define ADB_WINDOWS 1
#else
#define ADB_WINDOWS 0
#endif

#if ADB_LINUX
#include <linux/vm_sockets.h>
#include <sys/socket.h>
#endif

#if ADB_HOST
#include "client/transport_mdns.h"
#endif

class __unsafe ListenAll {
  public:
    __unsafe static bool& get() {
        static bool listen_all = false;
        return listen_all;
    }
};

bool listen_all() {
    return ListenAll::get();
}

void set_listen_all(bool value) {
    ListenAll::get() = value;
}

struct LocalSocketType {
    std::string_view prefix;
    int socket_namespace = 0;
    bool available = false;

    bool matches(std::string_view spec) const { return spec.starts_with(prefix); }
    // The socket's name: what follows the prefix in |spec|.
    std::string rest(std::string_view spec) const {
        return std::string(spec.substr(prefix.size()));
    }
    std::string name() const { return std::string(prefix.substr(0, prefix.size() - 1)); }
};

static constexpr std::array<LocalSocketType, 4> kLocalSocketTypes = {{
#if ADB_HOST
        {"local:", ANDROID_SOCKET_NAMESPACE_FILESYSTEM, !ADB_WINDOWS},
#else
        {"local:", ANDROID_SOCKET_NAMESPACE_RESERVED, !ADB_WINDOWS},
#endif

        {"localreserved:", ANDROID_SOCKET_NAMESPACE_RESERVED, !ADB_HOST},
        {"localabstract:", ANDROID_SOCKET_NAMESPACE_ABSTRACT, ADB_LINUX},
        {"localfilesystem:", ANDROID_SOCKET_NAMESPACE_FILESYSTEM, !ADB_WINDOWS},
}};

// Trusted: libbase returns its results through pointers.
__unsafe static bool parse_net_address(const std::string& address, TcpSocketSpec& result,
                                       std::string& error) {
    return android::base::ParseNetAddress(address, &result.hostname, &result.port,
                                          &result.canonical_address, &error);
}

std::optional<TcpSocketSpec> parse_tcp_socket_spec(std::string_view spec, std::string& error) {
    if (!spec.starts_with("tcp:")) {
        error = "specification is not tcp: ";
        error += spec;
        return std::nullopt;
    }

    const std::string after_tcp(spec.substr(4));
    if (after_tcp.empty()) {
        error = "string after tcp specification is empty";
        return std::nullopt;
    }

    std::optional<TcpSocketSpec> result(std::in_place);

    // If the spec is tcp:<port>, parse it ourselves.
    // Otherwise, delegate to android::base::ParseNetAddress.
    if (std::optional<int> port = parse_int(after_tcp)) {
        // Do the range checking ourselves, because ParseInt rejects 'tcp:65536' and 'tcp:foo:1234'
        // identically.
        if (*port < 0 || *port > 65535) {
            error = StringPrintf("bad port number '%d'", *port);
            return std::nullopt;
        }
        result->port = *port;
    } else {
        result->port = DEFAULT_ADB_LOCAL_TRANSPORT_PORT;

        // FIXME: ParseNetAddress rejects port 0. This currently doesn't hurt, because listening
        //        on an address that isn't 'localhost' is unsupported.
        if (!parse_net_address(after_tcp, *result, error)) {
            return std::nullopt;
        }
    }
    return result;
}

bool parse_tcp_socket_spec(std::string_view spec, std::string* ADB_NULLABLE hostname,
                           int* ADB_NULLABLE port, std::string* ADB_NULLABLE canonical_address,
                           std::string* error) {
    std::optional<TcpSocketSpec> result = parse_tcp_socket_spec(spec, *error);
    if (!result) return false;
    if (hostname) *hostname = std::move(result->hostname);
    if (port) *port = result->port;
    // Left alone for a bare port, as ParseNetAddress was never asked.
    if (canonical_address && !result->canonical_address.empty()) {
        *canonical_address = std::move(result->canonical_address);
    }
    return true;
}

int get_host_socket_spec_port(std::string_view spec, std::string* error) {
    int port = -1;
    if (spec.starts_with("tcp:")) {
        std::optional<TcpSocketSpec> tcp = parse_tcp_socket_spec(spec, *error);
        if (!tcp) {
            return -1;
        }
        port = tcp->port;
    } else if (spec.starts_with("vsock:")) {
#if ADB_LINUX
        std::string spec_str(spec);
        std::vector<std::string> fragments = android::base::Split(spec_str, ":");
        if (fragments.size() != 2) {
            *error = "given vsock server socket string was invalid";
            return -1;
        }
        if (!android::base::ParseInt(fragments[1], &port)) {
            *error = "could not parse vsock port";
            errno = EINVAL;
            return -1;
        }
        if (port < 0) {
            *error = "vsock port was negative.";
            errno = EINVAL;
            return -1;
        }
#else   // ADB_LINUX
        *error = "vsock is only supported on linux";
        return -1;
#endif  // ADB_LINUX
    } else {
        *error = "given socket spec string was invalid";
        return -1;
    }
    return port;
}

static bool tcp_host_is_local(std::string_view hostname) {
    // FIXME
    return hostname.empty() || hostname == "localhost";
}

bool is_socket_spec(std::string_view spec) {
    for (const auto& it : kLocalSocketTypes) {
        if (it.matches(spec)) {
            return true;
        }
    }
    return spec.starts_with("tcp:") || spec.starts_with("acceptfd:") || spec.starts_with("vsock:");
}

bool is_local_socket_spec(std::string_view spec) {
    for (const auto& it : kLocalSocketTypes) {
        if (it.matches(spec)) {
            return true;
        }
    }

    std::string error;
    std::optional<TcpSocketSpec> tcp = parse_tcp_socket_spec(spec, error);
    return tcp && tcp_host_is_local(tcp->hostname);
}

bool check_adb_vsock_cid_port(int cid, int port, std::string* error) {
#if !ADB_HOST
    if (cid != VMADDR_CID_HOST && port != DEFAULT_ADB_LOCAL_TRANSPORT_PORT) {
        *error = android::base::StringPrintf(
                "Only port %d is supported for vsock connections to any CID other than %d. Got %d:%d.",
                DEFAULT_ADB_LOCAL_TRANSPORT_PORT, VMADDR_CID_HOST, cid, port);
        return false;
    }
    return true;
#else
    return true;
#endif
}

bool socket_spec_connect(SocketConnection& result, std::string_view address, std::string& error) {
#if !ADB_HOST
    if (!socket_access_allowed) {  // Check whether this security suppression is
        // active (initiated from minadbd), and if so disable socket communications
        // for the (min)deamon.
        error = "Suppressing minadbd socket communications";
        return false;
    }
#endif

    if (address.starts_with("tcp:")) {
        std::optional<TcpSocketSpec> tcp = parse_tcp_socket_spec(address, error);
        if (!tcp) {
            return false;
        }
        const std::string& hostname = tcp->hostname;
        int port_value = tcp->port;
        if (!tcp->canonical_address.empty()) {
            result.transport_name = tcp->canonical_address;
        }

        if (tcp_host_is_local(hostname)) {
            result.fd.reset(network_loopback_client(port_value, SOCK_STREAM, out_param(error)));
        } else {
#if !ADB_MDNS
            result.fd.reset(network_connect(hostname, port_value, SOCK_STREAM, 0, out_param(error)));
#elif ADB_HOST
            // Check if the address is an mdns service we can connect to.
            if (auto mdns_info = mdns_get_connect_service_info(std::string(address.substr(4)));
                mdns_info != std::nullopt) {
                result.fd.reset(network_connect(mdns_info->v4_address_string(), mdns_info->port,
                                          SOCK_STREAM, 0, out_param(error)));
                if (result.fd.get() != -1) {
                    // TODO(joshuaduong): We still show the ip address for the serial. Change it to
                    // use the mdns instance name, so we can adjust to address changes on
                    // reconnects.
                    port_value = mdns_info->port;
                    result.transport_name =
                            fmt::format("{}.{}", mdns_info->instance, mdns_info->service);
                }
            } else {
                result.fd.reset(network_connect(hostname, port_value, SOCK_STREAM, 0, out_param(error)));
            }
#else
            // Disallow arbitrary connections in adbd.
            error = "adbd does not support arbitrary tcp connections";
            return false;
#endif
        }

        if (result.fd.get() > 0) {
            int keepalive_interval = 1;
            if (std::optional<std::string> env = get_env("ADB_TCP_KEEPALIVE_INTERVAL")) {
                const int interval = parse_int(*env).value_or(-1);
                if (interval >= 0) keepalive_interval = interval;
            }

            set_tcp_keepalive(result.fd.get(), keepalive_interval);
            disable_tcp_nagle(result.fd.get());
            result.port = port_value;
            return true;
        }
        return false;
    } else if (address.starts_with("vsock:")) {
#if ADB_LINUX
        std::string spec_str(address);
        std::vector<std::string> fragments = android::base::Split(spec_str, ":");
        unsigned int port_value = result.port;
        if (fragments.size() != 2 && fragments.size() != 3) {
            error = android::base::StringPrintf("expected vsock:cid or vsock:cid:port in '%s'",
                                                 spec_str.c_str());
            errno = EINVAL;
            return false;
        }
        unsigned int cid = 0;
        if (!android::base::ParseUint(fragments[1], &cid)) {
            error = android::base::StringPrintf("could not parse vsock cid in '%s'",
                                                 spec_str.c_str());
            errno = EINVAL;
            return false;
        }
        if (fragments.size() == 3 && !android::base::ParseUint(fragments[2], &port_value)) {
            error = android::base::StringPrintf("could not parse vsock port in '%s'",
                                                 spec_str.c_str());
            errno = EINVAL;
            return false;
        }
        if (port_value == 0) {
            error = android::base::StringPrintf("vsock port was not provided.");
            errno = EINVAL;
            return false;
        }
        if (!check_adb_vsock_cid_port(cid, port_value, &error)) {
            errno = EINVAL;
            return false;
        }
        result.fd.reset(socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (result.fd.get() == -1) {
            error = "could not open vsock socket";
            return false;
        }
        sockaddr_vm addr{};
        addr.svm_family = AF_VSOCK;
        addr.svm_port = port_value;
        addr.svm_cid = cid;
        result.transport_name = android::base::StringPrintf("vsock:%u:%d", cid, port_value);
        if (connect(result.fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr))) {
            int error_num = errno;
            error = android::base::StringPrintf("could not connect to vsock address '%s'",
                                                 spec_str.c_str());
            errno = error_num;
            return false;
        }
        result.port = port_value;
        return true;
#else   // ADB_LINUX
        error = "vsock is only supported on Linux";
        return false;
#endif  // ADB_LINUX
    } else if (address.starts_with("acceptfd:")) {
        error = "cannot connect to acceptfd";
        return false;
    }

    for (const auto& it : kLocalSocketTypes) {
        if (it.matches(address)) {
            if (!it.available) {
                error = StringPrintf("socket type %s is unavailable on this platform",
                                      it.name().c_str());
                return false;
            }

            result.fd.reset(network_local_client(it.rest(address).c_str(), it.socket_namespace,
                                           SOCK_STREAM, out_param(error)));

            if (result.fd.get() < 0) {
                error = android::base::StringPrintf("could not connect to %s address '%s' (%s)",
                                                     it.name().c_str(), std::string(address).c_str(),
                                                     error.c_str());
                return false;
            }

            result.transport_name = address;
            return true;
        }
    }

    error = "unknown socket specification: ";
    error += address;
    return false;
}

bool socket_spec_connect(unique_fd* fd, std::string_view address, int* ADB_NULLABLE port,
                         std::string* ADB_NULLABLE transport_name, std::string* error) {
    SocketConnection result;
    if (port) result.port = *port;
    const bool connected = socket_spec_connect(result, address, *error);
    *fd = std::move(result.fd);
    if (port) *port = result.port;
    if (transport_name && !result.transport_name.empty()) {
        *transport_name = std::move(result.transport_name);
    }
    return connected;
}

#if !ADB_WINDOWS
// Trusted: ParseUint returns its result through a pointer.
__unsafe static std::optional<int> parse_inherited_fd(std::string_view text) {
    unsigned int fd;
    if (!ParseUint(&fd, text) || fd > std::numeric_limits<int>::max()) return std::nullopt;
    return static_cast<int>(fd);
}

__unsafe static bool is_socket(int fd) {
    int type;
    socklen_t type_size = sizeof(type);
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) == 0;
}

__unsafe static int dup_cloexec(int fd) {
    return fcntl(fd, F_DUPFD_CLOEXEC, 0);
}
#endif

int socket_spec_listen(std::string_view spec, std::string* error, int* resolved_port) {
    if (spec.starts_with("tcp:")) {
        std::optional<TcpSocketSpec> tcp = parse_tcp_socket_spec(spec, *error);
        if (!tcp) {
            return -1;
        }
        const std::string& hostname = tcp->hostname;
        const int port = tcp->port;

        int result;
#if ADB_HOST
        if (hostname.empty() && listen_all()) {
#else
        if (hostname.empty()) {
#endif
            result = network_inaddr_any_server(port, SOCK_STREAM, error);
        } else if (tcp_host_is_local(hostname)) {
            result = network_loopback_server(port, SOCK_STREAM, error, true);
        } else if (hostname == "::1") {
            result = network_loopback_server(port, SOCK_STREAM, error, false);
        } else {
            // TODO: Implement me.
            *error = "listening on specified hostname currently unsupported";
            return -1;
        }

        if (result >= 0 && resolved_port) {
            *resolved_port = adb_socket_get_local_port(result);
        }
        return result;
    } else if (spec.starts_with("vsock:")) {
#if ADB_LINUX
        std::string spec_str(spec);
        std::vector<std::string> fragments = android::base::Split(spec_str, ":");
        if (fragments.size() != 2) {
            *error = "given vsock server socket string was invalid";
            return -1;
        }
        int port;
        if (!android::base::ParseInt(fragments[1], &port)) {
            *error = "could not parse vsock port";
            errno = EINVAL;
            return -1;
        } else if (port < 0) {
            *error = "vsock port was negative.";
            errno = EINVAL;
            return -1;
        }
        unique_fd serverfd(socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (serverfd == -1) {
            int error_num = errno;
            *error = android::base::StringPrintf("could not create vsock server: '%s'",
                                                 errno_str(error_num).c_str());
            errno = error_num;
            return -1;
        }
        sockaddr_vm addr{};
        addr.svm_family = AF_VSOCK;
        addr.svm_port = port == 0 ? VMADDR_PORT_ANY : port;
        addr.svm_cid = VMADDR_CID_ANY;
        socklen_t addr_len = sizeof(addr);
        if (bind(serverfd.get(), reinterpret_cast<struct sockaddr*>(&addr), addr_len)) {
            return -1;
        }
        if (listen(serverfd.get(), 4)) {
            return -1;
        }
        if (serverfd >= 0 && resolved_port) {
            if (getsockname(serverfd.get(), reinterpret_cast<sockaddr*>(&addr), &addr_len) == 0) {
                *resolved_port = addr.svm_port;
            } else {
                return -1;
            }
        }
        return serverfd.release();
#else   // ADB_LINUX
        *error = "vsock is only supported on linux";
        return -1;
#endif  // ADB_LINUX
    } else if (spec.starts_with("acceptfd:")) {
        spec.remove_prefix(9);
#if ADB_WINDOWS
        *error = "socket activation not supported under Windows";
        return -1;
#else
        // We inherited the socket from some kind of launcher. It's already bound and
        // listening. Return a copy of the FD instead of the FD itself so we implement the
        // normal "listen" contract and can succeed more than once.
        const std::optional<int> parsed_fd = parse_inherited_fd(spec);
        if (!parsed_fd) {
            *error = "invalid fd";
            return -1;
        }
        const int fd = *parsed_fd;
        int flags = get_fd_flags(fd);
        if (flags < 0) {
            *error = android::base::StringPrintf("could not get flags of inherited fd %d: '%s'", fd,
                                                 errno_str().c_str());
            return -1;
        }
        if (flags & FD_CLOEXEC) {
            *error = android::base::StringPrintf("fd %d was not inherited from parent", fd);
            return -1;
        }

        if (!is_socket(fd)) {
            *error = android::base::StringPrintf("fd %d does not refer to a socket", fd);
            return -1;
        }

        int new_fd = dup_cloexec(fd);
        if (new_fd < 0) {
            *error = android::base::StringPrintf("could not dup inherited fd %d: '%s'", fd,
                                                 errno_str().c_str());
            return -1;
        }
        return new_fd;
#endif
    }

    for (const auto& it : kLocalSocketTypes) {
        if (it.matches(spec)) {
            if (!it.available) {
                *error = "attempted to listen on unavailable socket type: ";
                *error += spec;
                return -1;
            }

            return network_local_server(it.rest(spec).c_str(), it.socket_namespace,
                                        SOCK_STREAM, error);
        }
    }

    *error = "unknown socket specification:";
    *error += spec;
    return -1;
}
