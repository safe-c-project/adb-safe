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
#include "adb_listeners.h"

#include <stdio.h>
#include <stdlib.h>

#include <algorithm>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/thread_annotations.h>
#include <cutils/sockets.h>

#include "socket.h"
#include "socket_spec.h"
#include "transport.h"

// A listener is an entity which binds to a local port and, upon receiving a connection on that
// port, creates an asocket to connect the new local connection to a specific remote service. They
// are mostly used to implement forward and reverse-forward.
//
// Some listeners, called "smartsockets" read from the new connection to determine what exact
// service to connect to on the far side. This is implemented with a different fdevent handler.
class alistener {
  public:
    alistener(const std::string& _local_name, const std::string& _connect_to);
    ~alistener();

    bool isSmartSocket() const { return connect_to == kSmartSocketConnectTo; }

    // Has |transport| remove this listener when it goes away. Trusted: the transport keeps a pointer
    // to this object, which the destructor takes back.
    __unsafe void remove_with_transport();

    UncheckedPtr<fdevent> fde;

    std::string local_name;
    std::string connect_to;
    // Cleared by listener_disconnect before the transport is freed.
    UncheckedPtr<atransport> transport;
    adisconnect disconnect;

  private:
    alistener(const alistener&) = delete;
    alistener& operator=(const alistener&) = delete;
};

alistener::alistener(const std::string& _local_name, const std::string& _connect_to)
    : local_name(_local_name), connect_to(_connect_to) {
}

alistener::~alistener() {
    // Closes the corresponding fd.
    fdevent_destroy(fde.get());

    if (transport.get()) {
        transport->RemoveDisconnect(out_param(disconnect));
    }
}

// The list owns all created alistener objects. Removing an alistener from it deletes it. Each is on
// the heap, because its fdevent and its transport hold pointers to it.
typedef std::vector<std::unique_ptr<alistener>> ListenerList;
class __unsafe Listeners {
  public:
    __unsafe static std::mutex& mutex() {
        static auto& mutex = *new std::mutex();
        return mutex;
    }
    __unsafe static ListenerList& list() REQUIRES(mutex()) {
        static auto& list = *new ListenerList();
        return list;
    }
};

__unsafe static int accept_connection(int fd) {
    return adb_socket_accept(fd, nullptr, nullptr);
}

__unsafe static void set_receive_buffer(int fd, int size) {
    adb_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
}

#if ADB_HOST
static void ss_listener_event_func(int _fd, unsigned ev, void*) {
    if (ev & FDE_READ) {
        unique_fd fd(accept_connection(_fd));
        if (fd < 0) return;

        set_receive_buffer(fd.get(), CHUNK_SIZE);

        asocket* s = create_local_socket(std::move(fd));
        if (s) {
            connect_to_smartsocket(s);
            return;
        }
    }
}
#endif

// Trusted: |_l| is the alistener that owns the fdevent.
__unsafe static void listener_event_func(int _fd, unsigned ev, void* _l) {
    alistener* listener = reinterpret_cast<alistener*>(_l);

    if (ev & FDE_READ) {
        unique_fd fd(accept_connection(_fd));
        if (fd < 0) {
            return;
        }

        asocket* s = create_local_socket(std::move(fd));
        if (s) {
            s->transport = listener->transport;
            connect_to_remote(s, listener->connect_to);
            return;
        }
    }
}

// Trusted: called as a transport disconnect function. |arg| is the raw alistener*.
__unsafe static void listener_disconnect(void* arg, atransport*) {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    for (const auto& l : listeners) {
        if (l.get() == arg) l->transport = nullptr;
    }
    std::erase_if(listeners, [arg](const auto& l) { return l.get() == arg; });
}

void alistener::remove_with_transport() {
    disconnect.opaque = this;
    disconnect.func = listener_disconnect;
    transport->AddDisconnect(&disconnect);
}

// Write the list of current listeners (network redirections) into a string.
std::string format_listeners() {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    std::string result;
    for (const auto& l : listeners) {
        if (l->isSmartSocket()) {
            continue;
        }
        //  <device-serial> " " <local-name> " " <remote-name> "\n"
        // Entries from "adb reverse" have no serial.
        const std::string serial = l->transport->name;
        result += serial.empty() ? "(reverse)" : serial;
        result += " " + l->local_name + " " + l->connect_to + "\n";
    }
    return result;
}

InstallStatus remove_listener(const std::string& local_name, atransport* transport) {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    // install_listener keeps the names unique.
    const auto is_named = [&local_name](const auto& l) { return l->local_name == local_name; };
    if (std::erase_if(listeners, is_named) == 0) {
        return INSTALL_STATUS_LISTENER_NOT_FOUND;
    }
    return INSTALL_STATUS_OK;
}

void remove_all_listeners() {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    // Never remove smart sockets.
    std::erase_if(listeners, [](const auto& l) { return !l->connect_to.starts_with('*'); });
}

#if ADB_HOST
void enable_server_sockets() {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    for (const auto& l : listeners) {
        if (l->isSmartSocket()) {
            fdevent_set(l->fde.get(), FDE_READ);
        }
    }
}

void close_smartsockets() {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    std::erase_if(listeners, [](const auto& l) { return l->isSmartSocket(); });
}
#endif

InstallStatus install_listener(const std::string& local_name, const std::string& connect_to,
                               atransport* ADB_NULLABLE transport, int flags,
                               int* ADB_NULLABLE resolved_tcp_port, std::string* error) {
    std::lock_guard<std::mutex> lock(Listeners::mutex());
    ListenerList& listeners = Listeners::list();
    for (auto& l : listeners) {
        if (l && local_name == l->local_name) {
            // Can't repurpose a smartsocket.
            if (l->isSmartSocket()) {
                *error = "cannot repurpose smartsocket";
                return INSTALL_STATUS_INTERNAL_ERROR;
            }

            // Can't repurpose a listener if INSTALL_LISTENER_NO_REBIND is set
            if (flags & INSTALL_LISTENER_NO_REBIND) {
                *error = "cannot rebind";
                return INSTALL_STATUS_CANNOT_REBIND;
            }

            l->connect_to = connect_to;
            if (l->transport.get() != transport) {
                l->transport->RemoveDisconnect(out_param(l->disconnect));
                l->transport = transport;
                l->transport->AddDisconnect(out_param(l->disconnect));
            }
            return INSTALL_STATUS_OK;
        }
    }

    auto listener = std::make_unique<alistener>(local_name, connect_to);

    int resolved = 0;
    const int fd = socket_spec_listen(listener->local_name, error, out_param(resolved));
    if (fd < 0) {
        return INSTALL_STATUS_CANNOT_BIND;
    }

    // If the caller requested port 0, update the listener name with the resolved port.
    if (resolved != 0) {
        listener->local_name = android::base::StringPrintf("tcp:%d", resolved);
        if (resolved_tcp_port) {
            *resolved_tcp_port = resolved;
        }
    }

    close_on_exec(fd);
    if (listener->isSmartSocket()) {
#if ADB_HOST
        listener->fde = fdevent_create(fd, ss_listener_event_func, listener.get());
#else
        LOG(FATAL) << "attempted to connect to *smartsocket* in daemon";
#endif
    } else {
        listener->fde = fdevent_create(fd, listener_event_func, listener.get());
    }
    if ((flags & INSTALL_LISTENER_DISABLED) == 0) {
        fdevent_set(listener->fde.get(), FDE_READ);
    }

    listener->transport = transport;

    if (transport) {
        listener->remove_with_transport();
    }

    listeners.push_back(std::move(listener));
    return INSTALL_STATUS_OK;
}
