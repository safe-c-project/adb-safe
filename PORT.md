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
