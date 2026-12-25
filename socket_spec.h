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

#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <tuple>

#include "adb_unique_fd.h"
#include "safe_cxx.h"

__unsafe void set_listen_all(bool value);
// Whether to listen on all interfaces (adb -a). Set once, while parsing arguments.
__unsafe bool listen_all();

// Returns true if the argument starts with a plausible socket prefix.
bool is_socket_spec(std::string_view spec);
bool is_local_socket_spec(std::string_view spec);

struct SocketConnection {
    unique_fd fd;
    // The port the connection was established on. Before the call: the default for a "vsock:cid".
    int port = 0;
    // See Transport::name.
    std::string transport_name;
};

// Connects to 'address', which can be IP:PORT, or a HOSTNAME (even .local) to resolve. Returns false
// and sets |error| on failure; |result.transport_name| may be set even so.
bool socket_spec_connect(SocketConnection& result, std::string_view address, std::string& error);

// The same with separate results, of which |port| and |transport_name| may be null. Trusted for its
// raw pointers.
__unsafe bool socket_spec_connect(unique_fd* fd, std::string_view address, int* ADB_NULLABLE port,
                                  std::string* ADB_NULLABLE transport_name, std::string* error);

int socket_spec_listen(std::string_view spec, std::string* error,
                       int* ADB_NULLABLE resolved_tcp_port = nullptr);

// The parts of a "tcp:" specification.
struct TcpSocketSpec {
    std::string hostname;
    int port = 0;
    // host:port, for the "tcp:host" and "tcp:host:port" forms.
    std::string canonical_address;
};
std::optional<TcpSocketSpec> parse_tcp_socket_spec(std::string_view spec, std::string& error);

// The same with separate results, each of which may be null. |hostname| and |port| are only written
// on success. Trusted for its raw pointers.
__unsafe bool parse_tcp_socket_spec(std::string_view spec, std::string* ADB_NULLABLE hostname,
                                    int* ADB_NULLABLE port,
                                    std::string* ADB_NULLABLE canonical_address,
                                    std::string* error);

int get_host_socket_spec_port(std::string_view spec, std::string* error);
