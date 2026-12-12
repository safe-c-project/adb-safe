# sockets.cpp under -fsafe-cxx

Port of `sockets.cpp` (HEAD 451297c) so it passes the Safe C++ checker, done to find bugs.
Original line numbers below are from 451297c; "port:" lines are from this branch.

## Counts

| | |
|---|---|
| checker errors located in sockets.cpp, before | 152 |
| checker errors located in sockets.cpp, after | 0 |
| `__unsafe` functions | 20 (8 of them static members of one `class __unsafe SocketRegistry`) |
| `__unsafe { }` blocks | 1 |
| plain clang build of `sockets.cpp.o` | builds |
| full `ninja adb` | fails, before and after, in unrelated crypto files (`android_pubkey.cpp`, `x509_generator.cpp`, `key.cpp`: brew openssl headers shadow boringssl) |
| socket_test.cpp | not run: not in this CMake build (needs gtest and the fdevent test harness) |
| parse_host_service differential test (old vs port, 2M random inputs + test tokens) | 0 diffs; a planted mutation gives 1086 diffs |

Measured with `-fsyntax-only -fsafe-cxx` plus `-isystem safe-cxx-std`, errors whose location is in sockets.cpp.

## __unsafe sites (port lines)

| Line | What | Why |
|---|---|---|
| 57 | `sockets_trace_on` | `DLOG` indexes the C array `adb_trace_severity`; DLOG is redefined to call this |
| 77-135 | `SocketRegistry::find, first_on_transport, install, remove, add_closing, make, free, lists` | the live and closing lists hold raw `asocket*`; asockets free themselves in `close()`, so there is no owner type; `new`/`delete` live here too |
| 144-153 | `socket_enqueue, socket_ready, socket_shutdown, socket_close` | calls through asocket's C function pointers |
| 158 | `write_packet_queue` | `adb_writev` takes a raw iovec array |
| 164, 167 | `read_into`, `read_into_block` | `adb_read` takes a pointer and length; these take a span / block + offset |
| 173 | `exit_for_restart` | `exit(0)` for adbd root/usb/tcpip restarts (`std::_Exit` would skip atexit) |
| 401, 409 | `closing_socket_event`, `watch_closing_fd` | fdevent `void*` callback arg and `new`/`delete ClosingSocket`; the drain logic itself is checked |
| 526 | `local_socket_event_func` | fdevent `void*` -> `asocket*` trampoline |
| 946 | block in `parse_host_service` | the pointer-out form kept for socket_test.cpp; adb now calls `host_service_command_start` |

Other rewrites: `goto` removed (`close_all_sockets` loop, `smart_socket_fail`), lambdas in the host
service parser became static helpers, `unhex` takes a `string_view`, `ConsumePrefix(&sv)` and
`ParseUint(&id, sv, &sv)` became value-returning helpers, `memcpy` became an index loop, `std::vector`
of raw pointers moved into the trusted class, the `std::recursive_mutex` was dropped (finding 4).

## Findings

### 1. REAL BUG: `vsock:` alone reads past the end of the service string (sockets.cpp:753, fixed in f295a06)
In `parse_host_service`, the `vsock:` branch consumes up to and including the colon but, unlike the
`tcp:` branch above it, does not check for an empty rest before `command[0] == '['`. Trigger: a local
client sends `0012host-serial:vsock:` to the adb server; `smart_socket_enqueue` strips `host-serial:`
and passes `"vsock:"`, `command` becomes empty, and `command[0]` reads one past the view. In a plain
build it reads the `std::string` terminator and returns false (the differential test shows identical
results); with hardened libc++ it traps (verified with a standalone copy: SIGTRAP) and kills the server.
The checker does not refuse this: `string_view::operator[]` is left to hardened libc++ by design.

### 2. REAL BUG: `remote_socket_close` logs through a freed peer (sockets.cpp:558-560, fixed in f295a06)
After `s->peer->close(s->peer)` frees the peer, `s->peer` is not cleared, and the next `DLOG` reads
`s->peer->fd`. Most callers clear `rs->peer` before calling close, but `jdwp_socket_enqueue`
(daemon/jdwp_service.cpp:404) does not: on a device with SOCKETS tracing on, the host opens the
`jdwp` service and writes one byte; A_WRTE -> `jdwp_socket_enqueue` -> `remote_socket_close(rs)` ->
`jdwp_socket_close` deletes the jdwp socket -> the DLOG reads its `fd`. Use after free, gated on trace.

### 3. REAL BUG (logic, not memory): bytes after a smart-socket request corrupt the service name (sockets.cpp:844-849)
The request is `len` bytes after the 4-byte length, but `service` is `substr(4)`, not `substr(4, len)`.
If the client's request and further bytes arrive in one read (`000chost:versionX`), byte `len + 4` is
overwritten with NUL and `service` becomes `"version\0"`, which matches nothing: the client gets
"unknown host service", and any bytes meant for the connected stream are dropped with
`smart_socket_data`. Real clients wait for OKAY, so it is not hit in practice. Not fixed (port keeps
behavior). The checker's refusal at 844 (`s[size()] = 0`) is itself a false positive: writing `CharT()`
to the terminator is defined.

### 4. FALSE POSITIVE: `std::recursive_mutex` around the socket lists (sockets.cpp:48, 65, 80, 93, 104, 361)
No race: every caller runs on the fdevent looper. `handle_packet` and `handle_offline` (which calls
`close_all_sockets`) are posted with `fdevent_run_on_looper` (transport.cpp:1221, 1228) or reached
from host requests on the looper, listeners are fdevent callbacks, and `fdevent_create/add/del`
already `CheckLooperThread()` on these paths. The lock only served re-entry
(`close_all_sockets` -> `close` -> `remove_socket`). The port drops it.

### 5. RULE GAP: an error inside a header template hides the whole calling function (sockets.cpp:700)
`CHECK_EQ(serial.data() + serial.size(), command.data())` instantiates libbase's
`MakeEagerEvaluator<const char*, const char*>`, which the checker refuses inside the header. After that,
nothing in `parse_host_service` is reported: not this pointer arithmetic, not the lambdas capturing
views by reference, not the view writes through `out_serial`. A 10-line probe reproduces it (pointer
arithmetic after such a `CHECK_EQ` is silent; the same line in another function is refused). A
per-file gate that ignores header errors undercounts; the port surfaced 6 such errors (4 lambda, 2 view-through-pointer) once the
`CHECK_EQ` was gone.

### 6. RULE GAP: the monitor-field rule ignores `__unsafe` (CHECK_LOOPER_THREAD in the port)
`CHECK_LOOPER_THREAD()` reads `fdevent_get_ambient()->looper_thread_id_`; the checker refuses it as
"a monitor field of another instance" even inside an `__unsafe` member of a `class __unsafe` and
inside an `__unsafe { }` block (SemaSafeCXX.cpp VisitMemberExpr near line 7434 does not consult the
unsafe context). The port could not assert looper confinement and documents it instead.

### 7. FALSE POSITIVE: `service` "points into s, which a later call may free" (sockets.cpp:810, 884-913)
`service` views `s->smart_socket_data`, and `handle_host_request(..., s)` gets `s` mutable. It only
sets `s->transport` (adb.cpp:1350, 1609) and never frees `s` or touches `smart_socket_data`; `s` is
freed only by the later `s->close(s)`, after which `service` is not read. Needs interprocedural
knowledge; the port copies `service` and `serial` into `std::string` first.

### 8. RULE GAP: unannotated results assumed to borrow every argument (port: `host_service_to_socket`)
`s2 = host_service_to_socket(service, serial, id)` was refused as "s2 points into s" because the
views point into `s`, and `s` is closed before `s2->ready(s2)`. The function returns a new socket, not
a view of its arguments. The port passes owned copies; a `[[clang::lifetimebound]]`-free declaration
could mean "borrows nothing" for a pointer to a class type, or the rule could ask for an annotation.

### 9. FALSE POSITIVE: callbacks that may free `s` (17 calls through function pointers)
The hazard is real in shape (`s->peer->enqueue()` may close and free `s`), but the code handles it by
contract: a negative return means "you were closed", and `local_socket_flush_outgoing` saves `id`
and `fd` before the call and returns at once on `r < 0`. Every enqueue that frees its caller
(`smart_socket_enqueue` fail paths) returns -1; the paths returning 0 or 1 leave the caller alive.
Latent wart: `remote_socket_enqueue` returns -1 for an oversize payload without closing anyone; it is
unreachable since reads are capped at `get_max_payload() <= MAX_PAYLOAD`.

### 10. FALSE POSITIVE: `close_all_sockets` modifies the list while iterating (sockets.cpp:105-110)
The range-for iterator is invalidated by `s->close(s)`, but `goto restart` leaves the loop before it
is advanced. It terminates because every local socket's close takes it off the live list
(`local_socket_close` always calls `remove_socket`, so do ServiceSocket and jdwp). Sockets moved to the
closing list keep a `transport` that may be freed after `handle_offline`, but their `peer` is null, so
`local_socket_flush_incoming` never reads it and FDE_READ (which would call `get_max_payload`) is off.

### 11. FALSE POSITIVE: Block's implicit constructor leaves `data_` null (sockets.cpp:185)
`Block` treats a null `data_` as empty and `resize()` allocates when it is null. The port constructs
`Block(max_payload)` directly, which does the same allocation.

### 12. RULE GAP (minor): an `__unsafe` free function may not return a fresh mutable pointer
`__unsafe static asocket* make()` is refused ("returns a pointer without saying what it borrows")
while the same function as a static member of a `class __unsafe` is accepted. The trusted class was
needed only for that.

Aside, outside sockets.cpp: `Block::operator=(Block&&)` (types.h:62) does
`position_ = std::exchange(move.size_, 0)`, a typo for `move.position_`. The source keeps a stale
position. Latent: the only move into a payload (apacket_reader.cpp:56) requires `position() == 0`.

## transport.cpp

Branch `safe-cxx-transport`: port in ae1c6d3a, fixes in 4c8bc910. Original line numbers are from
451297c; "port:" lines are from this branch.

### Counts

| | |
|---|---|
| checker errors located in transport.cpp, before | 447 |
| checker errors located in transport.cpp, after | 2 (rule gap G1) |
| checker errors located in transport.h, before / after | 68 / 37 (not a goal; feature-name globals, Connection fields) |
| `__unsafe` classes | 5: `TransportRegistry`, `ReconnectHandler`, `DeviceTrackers`, `ConnectionOf`, `OneDevice` (plus `BlockingConnectionAdapter` in transport.h) |
| `__unsafe` functions | 84 (83 in the host build). Most are one-line forwarders: registry 17, ConnectionOf 12, DeviceTrackers 9, ReconnectHandler 8, BlockingConnectionAdapter 8, others 30 |
| `__unsafe { }` blocks | 0 |
| plain clang build of transport.cpp.o, sockets.cpp.o, adb.cpp.o, transport_fd.cpp.o, client/auth.cpp.o, usb_libusb.cpp.o, transport_emulator.cpp.o, services.cpp.o | builds |
| sockets.cpp under the checker | still 0 |
| transport_test.cpp | not run: not in this CMake build |
| differential test, old vs port `qual_match` (2M random inputs without NUL), length prefix vs `snprintf("%04x")`, padding vs `"%-22s %s"` | 0 diffs; a planted mutation in the port gives 251396 diffs |

The biggest single cut (447 to 356) was moving atransport's `std::mutex` into a small
`ConnectionSlot` monitor (transport.h): the mutex guarded only `connection_`, but its presence made
the whole atransport a monitor, so every main-thread field read was refused.

### __unsafe sites (port lines)

| Line | What | Why |
|---|---|---|
| 78, 91 | `transport_trace_on`, `check_looper_thread` | DLOG indexes a C array; CHECK_LOOPER_THREAD's field read is refused even in `__unsafe` (sockets finding 6), so it goes through a pointer to member and the assertions stay |
| 115-150 | `ConnectionOf::*` | calls through `shared_ptr<Connection>` (see F8, G5) |
| 161-320 | `TransportRegistry::*` | the pending/live lists of raw `atransport*`, the recursive lock, `new`/`delete atransport` |
| 358-555 | `ReconnectHandler` | `std::thread` over a queue of raw `atransport*` |
| 559 | `NextTransportId` | mutable static counter |
| 576-735 (transport.h 191-209) | `BlockingConnectionAdapter` | owns the read and write `std::thread`s |
| 737-775 | `DispatchRead/Write`, `message_bytes`, `payload_bytes` | fd and TLS reads take pointer + length; the wire header is the struct's bytes |
| 814, 853 | `FdConnection::DoTlsHandshake` | OpenSSL objects, `setsockopt(&timeval)` |
| 912, 965, 1595 | `command_chars`, `run_on_looper`, `post_packet` | char view of the command word; `fdevent_run_on_looper` takes a `std::function` (G2) |
| 985-1065 | `DeviceTrackers` | asocket-first struct cast, intrusive list, self-freeing close |
| 1288-1306, 1398, 1402, 1968, 1971 | one-device global, C-string and out-param adapters, errno | |
| 1507, 1744-1752, 1761, 1804 | `adopt_packet`, disconnect list, `ParseNetAddress`, `Reconnect` | raw apacket ownership, `adisconnect*` C callbacks, pointer outputs, `std::function` called with a raw pointer |
| 1849, 1860 | protobuf listing | `add_device()` returns a raw pointer, serializers take `std::string*` |

Other rewrites: `qual_match` compares `string_view`s; `sanitize` is an index loop; `MatchesTarget`
uses `substr` instead of pointer arithmetic; `StringPrintf`/`StringAppendF`/`snprintf` became
string building; `ConsumePrefix(&sv)` became `starts_with` + `remove_prefix`; acquire_one_transport's
scan state is a struct holding a TransportId; the reconnect callback is set after construction (G3);
the two condition variable waits moved into methods that start with the lock (G1). Log lines that
printed a pointer (`%p`, `<< this`) print the transport id or nothing.

### Findings

#### R1. REAL BUG: a TLS handshake can start a read thread after Stop(), and the server aborts (transport.cpp:380-388, 409-445; fixed in 4c8bc910)
The device sends A_STLS; the read thread posts it and returns (371-374); the main thread's
handle_packet spawns the handshake thread H (client/auth.cpp:488, daemon/auth.cpp:418). If the main
thread kicks the transport (`adb disconnect`, `kick_all_tcp_tls_transports`) before H takes the
adapter's mutex, Stop() sets `stopped_`, closes the fd and joins both threads. H then locks, finds
no read thread to join, fails the handshake on the closed fd, and `StartReadThread()` assigns a new
`std::thread` to `read_thread_`. Nothing joins it (Stop returns early once `stopped_`), so
`~BlockingConnectionAdapter` destroys a joinable `std::thread`: `std::terminate`. The window is
H's start-up, so it is narrow. Fix: DoTlsHandshake returns false once stopped.

#### R2. REAL BUG (not fixed, outside transport.cpp): the host handshake thread uses a raw atransport* and holds the adapter lock with no timeout (client/auth.cpp:487-505)
H captures `t` raw. When the handshake fails, H calls `t->Kick()` after DoTlsHandshake has released
the lock; a main-thread Kick() blocked on that lock now proceeds, posts HandleError, and the looper
runs handle_offline, transport_destroy (kicked) and fdevent_unregister_transport, which deletes `t`
while H reads `t->kicked_`. The daemon side already moved this onto the looper (daemon/auth.cpp:428).
Separately, the host sets no handshake timeout (the daemon sets 3 s, transport.cpp:587-595), and H
holds the adapter mutex for the whole handshake: a peer reached by `adb connect` that sends STLS and
then stalls makes any Kick()/Stop() on it block the main thread, which holds `transport_lock` in
kick_transport, so the whole server stops.

#### R3. REAL BUG: `adb disconnect` during a TCP reconnect is lost (transport.cpp:252-276, 1126-1131; fixed in 4c8bc910)
The reconnect thread takes an attempt off the queue and runs `Reconnect()` (a blocking connect),
unlocked. A main-thread `kick_transport` meanwhile sets `kicked_` and stops the new, not yet
started, connection, which does nothing; `CheckForKicked` scans only the queue. `Reconnect()` returns
Success, `register_transport` starts the connection, and the device is back. Every later
`adb disconnect` is a no-op because `kicked_.exchange(true)` already returns true, until the
connection fails by itself. Fix: fdevent_register_transport (host) removes a kicked transport
instead of starting it; Kick and register both run on the looper, so no kick slips between.

#### R4. REAL BUG: use after free in acquire_one_transport and wait-for (transport.cpp:1042-1047; services.cpp:212-237; acquire part fixed in 4c8bc910)
acquire_one_transport releases `transport_lock` and then reads `result->GetConnectionState()`.
The `wait-for-*` service runs it on its own thread every 100 ms and then reads `t` again. If the
main thread unregisters and deletes that transport in between (USB unplug, kick, failed reconnect),
both reads are of freed memory. The port reads the state under the lock; services.cpp still
dereferences the returned pointer off the looper (it should get a TransportId or the state).

#### R5. REAL BUG (not fixed): register_socket_transport reads the transport after the waitable says it may be gone (transport.cpp:1626-1634)
The ConnectionWaitable is a `shared_ptr` so the transport may be destroyed while `adb connect`'s
thread waits (transport.h:230-232). Yet after a successful wait the thread reads
`t->GetConnectionState()`. Trigger: CNXN arrives (handle_online sets the waitable), and before the
connect thread runs, the looper handles another client's `adb disconnect <serial>`: Kick, Stop,
HandleError, transport_destroy (kicked), unregister, delete. The connect thread then reads freed
memory. Fix needs the waitable to carry the unauthorized state.

#### R6. REAL BUG (data race): max_payload and protocol_version (transport.cpp:1234-1249, 1787; fixed in 4c8bc910)
check_header runs on the read thread for every packet and reads `max_payload`; update_version
writes it on the looper when CNXN is handled, while the read thread is already reading the next
header. Plain `size_t`/`int`: undefined behavior, harmless on current hardware. Now `std::atomic`.
The baseline did flag these getters, but only through the monitor rule; after the port nothing
would, see G4.

#### R7. REAL BUG: `-s product:` / `device:` matching reads past the target string (transport.cpp:923-944; fixed by the port)
qual_match walks `to_test.c_str()` in step with the device's string. parse_banner keeps NUL bytes
(adb.cpp:357-374, `Split`), so a device whose banner has `ro.product.name=x\0AAAA...` matches the
terminator of `"product:x"` and keeps reading past it; `model:` is safe because NUL is sanitized to
`_`. By code reading; two ASan attempts stayed inside the string's capacity slack and did not
fire. The port compares string views of known length; without NULs it agrees with the original on
2M random inputs.

#### R8. REAL BUG (minor, leaks): transports dropped without delete (transport.cpp:1714-1719, 830-831)
unregister_usb_transport (Linux USB thread) takes a no-permission transport off the list but never
deletes it or updates `track-devices`; if it runs before the posted registration moves the
transport from pending to live, it finds nothing and a ghost "no permissions" device stays. And
fdevent_register_transport returns on `Start()` failure with the transport left in `pending_list`
for good, which also blocks re-registering a socket transport of that name (EALREADY).

#### F1. FALSE POSITIVE: monitor-rule errors on atransport fields (about 100 at baseline)
name, product, model, device, devpath, features, keys, disconnects and the reverse map are written
and read on the looper. `name` is set before register_transport publishes the transport and never
again (grep: transport.cpp:1589, 1674, 1698, daemon/usb.cpp:756), so the read and reconnect threads'
log reads are safe. Only `connection_` is shared, and it now has its own lock (ConnectionSlot).

#### F2. FALSE POSITIVE: HandleRead/HandleError post lambdas holding a raw `this` (transport.cpp:1221, 1228)
The looper runs posted work in order, and the only delete (fdevent_unregister_transport) is posted
by transport_destroy after Stop() has joined the read and write threads, so every packet and error
they posted runs first. A TCP transport that reconnects is not deleted at all.

#### F3. FALSE POSITIVE (memory) with a logic wart: kick_transport from other threads (transport.cpp:645-662)
The lock is held across the find and the Kick, and unregister takes the transport off the list
under that lock before deleting it, so `t` is live when kicked. The pointer comparison can still
match a new transport allocated at a freed address (daemon/services.cpp:69 runs it on a service
thread with a `t` captured earlier), so a late `reconnect` could kick the wrong transport.

#### F4. FALSE POSITIVE: device tracker list (transport.cpp:679-784)
Looper only. update_transports saves `next` first, and a failed send frees only that tracker (its
local socket's close closes just its peer). The `transport_lock` in device_tracker_remove protected
nothing (create_device_tracker never took it); the port drops it.

#### F5. FALSE POSITIVE: the reconnect wait's deadline is a reference into the set (transport.cpp:216)
libc++'s `wait_until` reads the time point once, before it unlocks. The port passes a copy.

#### F6. FALSE POSITIVE: FdConnection::Write sends `data_length` payload bytes, not `payload.size()` (transport.cpp:514)
Every sender sets the two equal (adb.cpp:277, 347; client/auth.cpp:457, 484; daemon/auth.cpp:320;
sockets.cpp:616, 708). The port CHECKs it in `payload_bytes`.

#### F7. FALSE POSITIVE: `~atransport` dereferences `connection_waitable_` "a move may have left empty" (transport.cpp:1111)
atransport is neither copyable nor movable. The port adds a null test.

#### F8. FALSE POSITIVE: "changing an object shared through std::shared_ptr" on Connection (12 errors)
Each Connection synchronizes itself (the adapter under its mutex, `Close()` documented thread-safe).

#### G1. RULE GAP: the condition variable rule is applied inside a `class __unsafe` (2 errors left)
`std::unique_lock l(m_); while (!stopped_) cv_.wait(l);` as the first statements of a method is
accepted in a plain class and in an `__unsafe` method of a plain class, but refused in a method of a
`class __unsafe` (10-line probe). Both remaining errors are this.

#### G2. RULE GAP: more rules not waived in `__unsafe` code
Besides G1 and sockets finding 6: a lambda holding a raw pointer handed to `std::function`
(`run_on_looper`, `post_packet` carry `uintptr_t` instead), a nullable smart pointer dereference
after `CHECK(tls_)` (FdConnection::DoTlsHandshake), and a non-const reference parameter to a class
holding pointers (protobuf `Devices&`). Each forced a contortion inside code already marked trusted.

#### G3. RULE GAP: results assumed to borrow every argument (sockets finding 8 again)
`TransportRegistry::make_local(std::move(reconnect))` made `t` "point into reconnect", and the next
`t->name = ...` was refused as possibly freeing it; `find_name(const std::string&)` returning a
transport was refused as returning stack memory. Workarounds: a setter for the callback,
by-value parameters.

#### G4. RULE GAP (the important one): the checker cannot see the threads that matter here
Once `std::thread` creation sits in trusted code with a raw `this`, nothing ties the read thread to
atransport, so R6 is invisible after the port, and so were R3-R5 before it: all of them are a raw
`atransport*` used on another thread, which the checker accepts in checked code (HandleRead,
check_header, the reconnect thread's `Reconnect()`). A way to declare "this function runs on
another thread with these arguments" at a trusted spawn site would let the checker apply its
Send/Sync rules to what crosses it. Also, a class with a base cannot be a monitor (G5), so a
thread-safe interface like Connection cannot say it is Sync.

Asides: HandleRead's false return is ignored (366), so a bad-header STLS still stops the read thread
with no handshake started; the transport hangs until kicked. device_tracker_send's `%04x` into a
5-byte buffer truncates the length of a device list over 64 KiB (kept as is). send_packet checks
`t == nullptr` after dereferencing `t` (634).
