# Safe C++ port of adb

adb's host client and server (upstream 451297c), with 28 source files that compile with no errors
under the Safe C++ checker (`-fsafe-cxx`, compiler 0.5.29). The checked `adb` builds, links and runs.
The plain build still works: `safe_cxx.h` defines the annotations away.

- `safe-cxx-tools/CMakeLists.txt`: host build of adb and its unit tests. `-DADB_SAFE_CXX=ON` compiles
  the files in `safe-cxx-tools/ported.txt` with `-fsafe-cxx`. The top of the file has the options.
- `safe-cxx-tools/check.sh BUILDDIR [file...]`: checks files without building.
- `safe-cxx-tools/test.sh BUILDDIR`: unit tests and regression tests.
- `safe-cxx-tools/e2e.sh BUILDDIR`: the built `adb` against a fake device on loopback, port 5099.
- `safe-cxx-tools/platform-headers.patch`: annotations for the libbase and cutils headers.

## Results

| Check | Upstream | Port, plain build | Port, checked build |
|---|---|---|---|
| adb_test | 166 pass, 11 fail, 1 crashes | 174 pass, 4 fail | 174 pass, 4 fail |
| key_test | 1 pass | 1 pass | 1 pass |
| incremental_test (new) | 2 pass, 2 fail (bugs I1, I2) | 4 pass | 4 pass |
| e2e.sh (connect, shell, exit codes, push, pull, ls, forward) | baseline | same output | same output |

- 4 failures are upstream's own on macOS, and are the same everywhere: `LocalSocketTest` `legacy_no_duplicate_okay_on_partial_writes`,
  `deferred_ack_correctly_acks_flushed_bytes`, `empty_queue_flush_sends_no_acks` and
  `deferred_ack_extreme_partial_read_credits`. `FdeventTest.timeout` also fails at times under load, on
  upstream too.
- The other 7 failures and the crash on upstream are regression tests for the bugs below. The crashing
  one was run on its own.
- `FdeventTest.smoke` (a million small messages) takes about 40 s of CPU on every build. The part of it
  spent in adb rather than in the kernel is 6.6 s on upstream, 10.5 s in the plain build and 12.1 s in the
  checked build. That is one run on a busy machine.
- 5 of the tests skip themselves on macOS (3 vsock, `WriteFdExactly_ENOSPC`, `duplicate_fd`).
- A dangling string_view and a use after `push_back` added to each of the 28 files: the checker
  refuses all of them.
- AddressSanitizer (Apple clang, plain build): 163 unit tests, key_test, incremental_test and e2e.sh
  give no report. The tests that use protobuf were left out: Homebrew's library is not built with
  AddressSanitizer and the two do not mix.
- ThreadSanitizer: Apple clang, plain build. 162 unit tests pass and the same 4 fail, plus key_test,
  incremental_test and e2e.sh. It found one race in adb (T1 below),
  which is fixed. The 10 reports that are left are in socket_test.cpp, whose main thread reads counters
  while the event loop runs. Left out: the protobuf tests, and `FdeventTest.smoke`, which did not finish in 100 s.
- Not built or run: a USB device, mDNS (off in this build), Linux (`fdevent_epoll.cpp`), Windows, adbd.

## Files

Errors are those in the file itself. "Before" is upstream 451297c with 0.5.29, except the first five
rows, which were counted with the compiler of the first port. `__unsafe` counts are declaration lines
in the .cpp file.

| File | Before | After | `__unsafe` functions | `__unsafe` classes |
|---|---|---|---|---|
| sockets.cpp | 157 | 0 | 19 | 1 |
| transport.cpp | 469 | 0 | 89 | 5 |
| adb.cpp | 188 | 0 | 28 | 3 |
| client/file_sync_client.cpp | 295 | 0 | 27 | 2 |
| pairing_connection/pairing_connection.cpp | 219 | 0 | 24 | 3 |
| types.cpp | 37 | 0 | 0 | 0 |
| adb_io.cpp | 29 | 0 | 0 | 0 |
| adb_utils.cpp | 60 | 0 | 2 | 0 |
| client/detach.cpp | 13 | 0 | 1 | 1 |
| client/discovered_services.cpp | 31 | 0 | 1 | 1 |
| fdevent/fdevent.cpp | 54 | 0 | 1 | 1 |
| fdevent/fdevent_poll.cpp | 24 | 0 | 2 | 0 |
| apacket_reader.cpp | 16 | 0 | 0 | 0 |
| shell_service_protocol.cpp | 11 | 0 | 0 | 0 |
| sysdeps/errno.cpp | 12 | 0 | 0 | 0 |
| client/adbusb/adb_usb_descriptors.cpp | 12 | 0 | 1 | 0 |
| adb_unique_fd.cpp | 0 | 0 | 0 | 0 |
| client/blame_kill.cpp | 0 | 0 | 0 | 0 |
| crypto/key.cpp | 4 | 0 | 0 | 0 |
| socket_spec.cpp | 40 | 0 | 5 | 1 |
| services.cpp | 57 | 0 | 0 | 0 |
| adb_listeners.cpp | 45 | 0 | 7 | 1 |
| client/transport_emulator.cpp | 56 | 0 | 3 | 1 |
| client/adb_client.cpp | 85 | 0 | 7 | 2 |
| client/auth.cpp | 92 | 0 | 10 | 1 |
| client/incremental_server.cpp | 125 | 0 | 5 | 0 |
| client/adbusb/adb_usb_connection.cpp | 13 | 0 | 0 | 0 |
| client/transport_usb.cpp | 17 | 0 | 3 | 0 |
| Total, 28 files | 2161 | 0 | 235 | 23 |

One `__unsafe { }` block, in sockets.cpp. The headers hold another 278 `__unsafe` lines: 48 in
sysdeps.h (POSIX wrappers), 36 in types.h, 31 in transport.h, 24 in compression_utils.h, 24 in
fdevent.h and the rest in small numbers. The platform headers patch adds 87 lines.

Most of these mark a function outside the port that takes a pointer and a length. A checked file may
call one only if it is declared `__unsafe`, so these are promises about code nobody checked.

## Files not ported

| File | Errors | Why |
|---|---|---|
| tls_connection, pairing_auth, aes_128_gcm, adb_ca_list, rsa_2048_key, x509_generator | 13 to 121 | Each function is a few boringssl calls with pointers and lengths. All of it would be `__unsafe`. Read for bugs, none found. |
| client/usb_libusb_device, usb_libusb, usb_libusb_hotplug, usb_osx, adbusb/macos, sysdeps_unix, sysdeps/network, env | 9 to 183 | Calls into libusb, IOKit and POSIX. No device to test with. The one place that takes a size from the device was read and fixed (U1). |
| client/adb_wifi, pairing_client, transport_mdns, mdns_tracker, mdns_utils | 7 to 109 | Callbacks from openscreen, protobuf and boringssl. mDNS is off in this build, so a port could not be run. |
| client/commandline, adb_install, bugreport, console, line_printer, main, incremental | 7 to 280 | The command line tool: it takes its arguments from the user and exits after one command. The parts that parse device data are in checked files or have a regression test (C1). adb_install and commandline are the largest files left. |
| client/incremental_utils | 73 | Reads only the user's own apk. Its callers trust it. |
| transport_fd | 81 | Only transport_benchmark uses it. |
| adb_trace | 19 | Global log setup that runs once at the start. |
| fdevent_epoll | - | Linux only. Changed to match fdevent.h, not compiled. |

## Bugs

Every fix is a commit of its own. "Test" is a test that fails or crashes
on upstream and passes here.

| Id | File | Bug | Test |
|---|---|---|---|
| I1 | client/incremental_server.cpp | a prefetch request from the device names a file by index with no upper bound: out of bounds read | incremental_server_regression |
| I2 | client/incremental_utils.cpp | the search for the zip end record counts in an int16_t, which wraps: endless loop for an .apk of more than 32 KB without that record | incremental_utils_regression |
| U1 | client/usb_libusb_device.cpp | the payload size from the device is not checked: up to 4 GB allocated, negative transfer length | by reading |
| C1 | client/commandline.h | the message size from the device takes a sign ("-001"): uncaught exception, adb aborts | commandline_regression |
| D1 | adb_io.cpp | same in the status length ("-001") | adb_io_regression |
| E1 | sysdeps/errno.cpp | errno_from_wire looks the wire value up in the host map | errno_regression |
| K1 | apacket_reader.cpp | one recursion per packet in a buffer: stack overflow | apacket_reader_regression |
| V1 | client/transport_emulator.cpp | `adb connect vsock:cid` reads a port that was never set | by reading |
| M1 | client/transport_emulator.cpp | the scan thread reads the port limit while the main thread sets it | by reading |
| T1 | transport.cpp | FdConnection::Close closed the fd while the read and write threads still used its number | ThreadSanitizer on e2e.sh |

Found and left alone, because a fix would change behaviour or needs a decision:

- fdevent (upstream 9b245322): a `break` makes each poll dispatch one event, so a busy low fd can
  starve the others.
- incremental_server.cpp: on a poll timeout the pending bytes are written to the output but stay in the
  buffer, so they are written again.
- transport_emulator.cpp: closing a duplicate emulator connection removes the port entry of the first.
- adb_wifi.cpp: a paired device with an empty guid matches every known host.
- transport_fd.cpp: the payload size has no upper bound (used by the benchmark only).

Bugs in the first five files. S1-S3 are sockets.cpp findings 1-3 and S4 its Block aside; FS1-FS4 are
file_sync_client.cpp findings R1-R4. Each fix depends on nothing in the port.

| Id | File | Bug | Fix |
|---|---|---|---|
| S1 | sockets.cpp | `vsock:` alone reads past the service string | 1a66a575 |
| S2 | sockets.cpp | remote_socket_close logs through a freed peer | 6f0371c0 |
| S3 | sockets.cpp | bytes after a smart socket request corrupt the service name | d2e99ab4 |
| S4 | types.h | Block move assignment copies size into position | 043f6467 |
| R1 | transport.cpp | TLS handshake starts a read thread after Stop(): std::terminate | 920bd077 |
| R2 | client/auth.cpp, transport.cpp | host handshake thread uses a raw atransport*; no host handshake timeout | 40baa313, 542eac0f |
| R3 | transport.cpp | adb disconnect during a TCP reconnect is lost | a1121af5 |
| R4 | transport.cpp, services.cpp | acquire_one_transport and wait-for read a transport after unlock | d7d5d79b |
| R5 | transport.cpp | register_socket_transport reads the transport after the wait | 39335cb7 |
| R6 | transport.h | max_payload / protocol_version data race | efe5a874 |
| R7 | transport.cpp | `-s product:` matching reads past the target | e6df750f |
| R8 | transport.cpp | transport whose Start() fails stays in pending_list | 7ac3cdbf (Linux USB part not fixed) |
| A1 | adb.cpp | A_OPEN reverse check: strlen past a payload with no NUL, null deref on empty | 454c5513 |
| A2 | adb.cpp | A_OKAY with a bad payload size leaks the packet | 9d564e6f |
| A3 | adb.cpp | forward/killforward with no device fails with an empty message | 7341d5bc |
| FS1 | file_sync_client.cpp | unbounded failure-reason length from the device | 6a852c40 |
| FS2 | file_sync_client.cpp | empty push/pull destination becomes `/` | 0e192233 |
| FS3 | file_sync_client.cpp | empty directory entry name makes pull recurse forever | d9e4768d |
| FS4 | compression_utils.h | truncated brotli / LZ4 stream hangs a pull | 70e569c4, 6ed365a8 |
| P1 | pairing_connection.cpp | destructor closes the fd the worker still uses | 2fe59ad8 |
| P2 | pairing_connection.cpp | SSL_shutdown writes to a closed fd number | 70c35a96 |
| P3 | pairing_connection.cpp | refused second Start() closes the running fd | 605aaa88 |
| P4 | pairing_connection.cpp | PeerInfo without a NUL read past its end | a8b5443e |
| P5 | pairing_connection.cpp | absl LOG replaces libbase LOG (this build only) | 4015406f (build fix, not for upstream) |
| P6 | pairing_connection.cpp | misaligned 32-bit load of the payload size | ffbda882 |
| P7 | pairing_connection.cpp | header type compared by its first byte (big-endian) | ce686b37 |
| P8 | client/adb_wifi.cpp | result waiter notified after it may be destroyed | 6b4631e2 |

FS4 has a test, compression_regression, which fails on upstream. The repros below are in `adb-wt/`, not in
this repo, and were not run again on 0.5.29:
`sockets_parse_repro.sh` (S1: hardened libc++ trap before, pass after), `qual_match_repro.sh` (R7: ASan heap-buffer-overflow before, clean after),
`adb_core_open_repro.cpp` (A1), `pairing_lifecycle_repro.cpp` via `run_pairing_repro.sh` (P1, P2,
P4: 3 of 7 checks fail before, 0 after, clean under TSan at the tip). The rest are by reading or by
standalone models, as each finding says.

## Compiler gaps found with 0.5.29

No code that is memory-unsafe was accepted, and nothing crashed the compiler. Each of these is a false
error or a surprise:

| Id | Gap | Repro or place |
|---|---|---|
| 01 | A class that is complete in one file and only declared in another gives two contract hashes, so the link fails. Hit with a pimpl, and with `asocket`: adb_listeners.cpp had to include transport.h before adb_listeners.h. | safe-c-asks/01-pimpl-link-error.cpp |
| 02 | With boringssl's `begin()` and `end()` templates (openssl/stack.h) included before types.h, Block's own begin and end are "different containers" (SCX0037). | client/auth.cpp: remove its first `#include "types.h"`. No small repro found. |
| 03 | A C variadic function cannot be defined in a checked file, even as `__unsafe` (SCX0173). | error_exit moved to client/line_printer.cpp |
| 04 | `unordered_map::erase`, `shared_ptr::swap` and `atomic::compare_exchange_strong` have no annotations. | worked around |
| 05 | `__unsafe` on a field is accepted and does nothing. | - |

## Rule gaps in the first five files

This section and the ones after it are from the first port of those five files, on an older compiler.
Their counts, line numbers and "not run" notes are from then.

Ranked by the errors each caused in these five files at 451297c (or in the port, where noted).

| Gap | Errors | Where |
|---|---|---|
| Monitor rule on atransport fields that only the main thread touches (transport F1) | 98 field reads + 35 methods | transport.cpp, adb.cpp |
| Calls through C function pointers that may free the caller, handled by contract (sockets 9) | 24 | sockets.cpp, transport.cpp, adb.cpp |
| A POSIX struct's implicit members checked against the library list (`struct stat st;`, file_sync G1) | 20 | file_sync_client.cpp |
| Fields without defaults that every path sets (file_sync F5, pairing F1) | 24 + 15 constructor | file_sync_client.cpp, pairing_connection.cpp, transport.cpp |
| Results assumed to borrow every argument; non-const members of trusted objects assumed to keep every argument (sockets 8, transport G3, file_sync F2, pairing G1) | about 13 overlap + several drop-check errors | all five |
| Changing an object shared through std::shared_ptr when the object synchronizes itself (transport F8) | 12 | transport.cpp |
| Declaration-level rules not waived in `__unsafe` code: a parameter whose type holds a borrow, a comparison operator over a struct holding a pointer, a C variadic, a monitor field or pointer parameter, `Block()` (sockets 6, transport G2, file_sync G2, and new with this compiler) | 6 in the port after the compiler update | transport.cpp, file_sync_client.cpp |
| An `__unsafe` free function may not return a fresh pointer; a static member of a `class __unsafe` may (sockets 12) | forces trusted classes | sockets.cpp, pairing_connection.cpp |
| A checked class cannot hold a trusted object, even `[[gsl::Owner]]` (pairing G2) | forces uintptr_t round trips | pairing_connection.cpp |
| No way to say a trusted spawn site sends these arguments to another thread (transport G4, pairing G3) | 0 errors: the bugs it would catch (R2-R6, P8) are invisible | transport.cpp, pairing_connection.cpp |
| Writing CharT() to a string's terminator (sockets 3) | 1 | sockets.cpp |

No longer standing with the current compiler: transport G1 (condition variable waits in a
`class __unsafe`; the port's two remaining errors went away). Sockets 5 (an error inside a header
template hides the rest of the calling function) was not re-probed.

## sockets.cpp

Port 64dd24aa. Original line numbers below are from 451297c; "port:" lines are from the port.

### Counts

| | |
|---|---|
| checker errors located in sockets.cpp, before | 157 (current compiler) |
| checker errors located in sockets.cpp, after | 0 |
| `__unsafe` functions | 21 declaration lines (8 of them static members of one `class __unsafe SocketRegistry`) |
| `__unsafe { }` blocks | 1 |
| plain clang build of `sockets.cpp.o` | builds |
| full `ninja adb` | fails, before and after, in unrelated crypto files (`android_pubkey.cpp`, `x509_generator.cpp`, `key.cpp`: brew openssl headers shadow boringssl) |
| socket_test.cpp | not run: not in this CMake build (needs gtest and the fdevent test harness) |
| parse_host_service differential test (old vs port, 2M random inputs + test tokens) | 0 diffs; a planted mutation gives 1086 diffs |

Measured with `-fsyntax-only -fsafe-cxx` plus `-isystem safe-cxx-std`, errors whose location is in sockets.cpp.

### __unsafe sites (port lines)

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

### Findings

#### 1. REAL BUG: `vsock:` alone reads past the end of the service string (sockets.cpp:753; fix 1a66a575)
In `parse_host_service`, the `vsock:` branch consumes up to and including the colon but, unlike the
`tcp:` branch above it, does not check for an empty rest before `command[0] == '['`. Trigger: a local
client sends `0012host-serial:vsock:` to the adb server; `smart_socket_enqueue` strips `host-serial:`
and passes `"vsock:"`, `command` becomes empty, and `command[0]` reads one past the view. In a plain
build it reads the `std::string` terminator and returns false (the differential test shows identical
results); with hardened libc++ it traps (verified with a standalone copy: SIGTRAP) and kills the server.
The checker does not refuse this: `string_view::operator[]` is left to hardened libc++ by design.

#### 2. REAL BUG: `remote_socket_close` logs through a freed peer (sockets.cpp:558-560; fix 6f0371c0)
After `s->peer->close(s->peer)` frees the peer, `s->peer` is not cleared, and the next `DLOG` reads
`s->peer->fd`. Most callers clear `rs->peer` before calling close, but `jdwp_socket_enqueue`
(daemon/jdwp_service.cpp:404) does not: on a device with SOCKETS tracing on, the host opens the
`jdwp` service and writes one byte; A_WRTE -> `jdwp_socket_enqueue` -> `remote_socket_close(rs)` ->
`jdwp_socket_close` deletes the jdwp socket -> the DLOG reads its `fd`. Use after free, gated on trace.

#### 3. REAL BUG (logic, not memory): bytes after a smart-socket request corrupt the service name (sockets.cpp:844-849; fix d2e99ab4)
The request is `len` bytes after the 4-byte length, but `service` is `substr(4)`, not `substr(4, len)`.
If the client's request and further bytes arrive in one read (`000chost:versionX`), byte `len + 4` is
overwritten with NUL and `service` becomes `"version\0"`, which matches nothing: the client gets
"unknown host service", and any bytes meant for the connected stream are dropped with
`smart_socket_data`. Real clients wait for OKAY, so it is not hit in practice. Fixed in d2e99ab4 and the
port: the service is `substr(4, len)`. The checker's refusal at 844 (`s[size()] = 0`) is itself a false positive: writing `CharT()`
to the terminator is defined.

#### 4. FALSE POSITIVE: `std::recursive_mutex` around the socket lists (sockets.cpp:48, 65, 80, 93, 104, 361)
No race: every caller runs on the fdevent looper. `handle_packet` and `handle_offline` (which calls
`close_all_sockets`) are posted with `fdevent_run_on_looper` (transport.cpp:1221, 1228) or reached
from host requests on the looper, listeners are fdevent callbacks, and `fdevent_create/add/del`
already `CheckLooperThread()` on these paths. The lock only served re-entry
(`close_all_sockets` -> `close` -> `remove_socket`). The port drops it.

#### 5. RULE GAP: an error inside a header template hides the whole calling function (sockets.cpp:700)
`CHECK_EQ(serial.data() + serial.size(), command.data())` instantiates libbase's
`MakeEagerEvaluator<const char*, const char*>`, which the checker refuses inside the header. After that,
nothing in `parse_host_service` is reported: not this pointer arithmetic, not the lambdas capturing
views by reference, not the view writes through `out_serial`. A 10-line probe reproduces it (pointer
arithmetic after such a `CHECK_EQ` is silent; the same line in another function is refused). A
per-file gate that ignores header errors undercounts; the port surfaced 6 such errors (4 lambda, 2 view-through-pointer) once the
`CHECK_EQ` was gone.

#### 6. RULE GAP: the monitor-field rule ignores `__unsafe` (CHECK_LOOPER_THREAD in the port)
`CHECK_LOOPER_THREAD()` reads `fdevent_get_ambient()->looper_thread_id_`; the checker refuses it as
"a monitor field of another instance" even inside an `__unsafe` member of a `class __unsafe` and
inside an `__unsafe { }` block (SemaSafeCXX.cpp VisitMemberExpr near line 7434 does not consult the
unsafe context). The port could not assert looper confinement and documents it instead.

#### 7. FALSE POSITIVE: `service` "points into s, which a later call may free" (sockets.cpp:810, 884-913)
`service` views `s->smart_socket_data`, and `handle_host_request(..., s)` gets `s` mutable. It only
sets `s->transport` (adb.cpp:1350, 1609) and never frees `s` or touches `smart_socket_data`; `s` is
freed only by the later `s->close(s)`, after which `service` is not read. Needs interprocedural
knowledge; the port copies `service` and `serial` into `std::string` first.

#### 8. RULE GAP: unannotated results assumed to borrow every argument (port: `host_service_to_socket`)
`s2 = host_service_to_socket(service, serial, id)` was refused as "s2 points into s" because the
views point into `s`, and `s` is closed before `s2->ready(s2)`. The function returns a new socket, not
a view of its arguments. The port passes owned copies; a `[[clang::lifetimebound]]`-free declaration
could mean "borrows nothing" for a pointer to a class type, or the rule could ask for an annotation.

#### 9. FALSE POSITIVE: callbacks that may free `s` (17 calls through function pointers)
The hazard is real in shape (`s->peer->enqueue()` may close and free `s`), but the code handles it by
contract: a negative return means "you were closed", and `local_socket_flush_outgoing` saves `id`
and `fd` before the call and returns at once on `r < 0`. Every enqueue that frees its caller
(`smart_socket_enqueue` fail paths) returns -1; the paths returning 0 or 1 leave the caller alive.
Latent wart: `remote_socket_enqueue` returns -1 for an oversize payload without closing anyone; it is
unreachable since reads are capped at `get_max_payload() <= MAX_PAYLOAD`.

#### 10. FALSE POSITIVE: `close_all_sockets` modifies the list while iterating (sockets.cpp:105-110)
The range-for iterator is invalidated by `s->close(s)`, but `goto restart` leaves the loop before it
is advanced. It terminates because every local socket's close takes it off the live list
(`local_socket_close` always calls `remove_socket`, so do ServiceSocket and jdwp). Sockets moved to the
closing list keep a `transport` that may be freed after `handle_offline`, but their `peer` is null, so
`local_socket_flush_incoming` never reads it and FDE_READ (which would call `get_max_payload`) is off.

#### 11. FALSE POSITIVE: Block's implicit constructor leaves `data_` null (sockets.cpp:185)
`Block` treats a null `data_` as empty and `resize()` allocates when it is null. The port constructs
`Block(max_payload)` directly, which does the same allocation.

#### 12. RULE GAP (minor): an `__unsafe` free function may not return a fresh mutable pointer
`__unsafe static asocket* make()` is refused ("returns a pointer without saying what it borrows")
while the same function as a static member of a `class __unsafe` is accepted. The trusted class was
needed only for that.

Aside, outside sockets.cpp: `Block::operator=(Block&&)` (types.h:62) does
`position_ = std::exchange(move.size_, 0)`, a typo for `move.position_`. The source keeps a stale
position. Latent: the only move into a payload (apacket_reader.cpp:56) requires `position() == 0`. Fix 043f6467.

## transport.cpp

Port e888abb0. Original line numbers are from 451297c; "port:" lines are from the port.

### Counts

| | |
|---|---|
| checker errors located in transport.cpp, before | 469 (current compiler) |
| checker errors located in transport.cpp, after | 0 (the two G1 errors went away with the compiler; it added 5 new refusals, rewritten as G6 says) |
| checker errors located in transport.h, before / after | 68 / 38 (not a goal; feature-name globals, Connection fields) |
| `__unsafe` classes | 5: `TransportRegistry`, `ReconnectHandler`, `DeviceTrackers`, `ConnectionOf`, `OneDevice` (plus `BlockingConnectionAdapter` in transport.h) |
| `__unsafe` functions | 90 declaration lines in transport.cpp, 20 in transport.h. Most are one-line forwarders (registry, ConnectionOf, DeviceTrackers, ReconnectHandler, BlockingConnectionAdapter) |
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

#### R1. REAL BUG: a TLS handshake can start a read thread after Stop(), and the server aborts (transport.cpp:380-388, 409-445; fix 920bd077)
The device sends A_STLS; the read thread posts it and returns (371-374); the main thread's
handle_packet spawns the handshake thread H (client/auth.cpp:488, daemon/auth.cpp:418). If the main
thread kicks the transport (`adb disconnect`, `kick_all_tcp_tls_transports`) before H takes the
adapter's mutex, Stop() sets `stopped_`, closes the fd and joins both threads. H then locks, finds
no read thread to join, fails the handshake on the closed fd, and `StartReadThread()` assigns a new
`std::thread` to `read_thread_`. Nothing joins it (Stop returns early once `stopped_`), so
`~BlockingConnectionAdapter` destroys a joinable `std::thread`: `std::terminate`. The window is
H's start-up, so it is narrow. Fix: DoTlsHandshake returns false once stopped.

#### R2. REAL BUG (outside transport.cpp; fixes 40baa313, 542eac0f): the host handshake thread uses a raw atransport* and holds the adapter lock with no timeout (client/auth.cpp:487-505)
H captures `t` raw. When the handshake fails, H calls `t->Kick()` after DoTlsHandshake has released
the lock; a main-thread Kick() blocked on that lock now proceeds, posts HandleError, and the looper
runs handle_offline, transport_destroy (kicked) and fdevent_unregister_transport, which deletes `t`
while H reads `t->kicked_`. The daemon side already moved this onto the looper (daemon/auth.cpp:428).
Separately, the host sets no handshake timeout (the daemon sets 3 s, transport.cpp:587-595), and H
holds the adapter mutex for the whole handshake: a peer reached by `adb connect` that sends STLS and
then stalls makes any Kick()/Stop() on it block the main thread, which holds `transport_lock` in
kick_transport, so the whole server stops. Fixes: the handshake thread gets the key, the
connection and the transport id, and posts the kick back to the looper, which looks the transport
up by id (40baa313); the host sets adbd's 3 s handshake timeouts (542eac0f).

#### R3. REAL BUG: `adb disconnect` during a TCP reconnect is lost (transport.cpp:252-276, 1126-1131; fix a1121af5)
The reconnect thread takes an attempt off the queue and runs `Reconnect()` (a blocking connect),
unlocked. A main-thread `kick_transport` meanwhile sets `kicked_` and stops the new, not yet
started, connection, which does nothing; `CheckForKicked` scans only the queue. `Reconnect()` returns
Success, `register_transport` starts the connection, and the device is back. Every later
`adb disconnect` is a no-op because `kicked_.exchange(true)` already returns true, until the
connection fails by itself. Fix: fdevent_register_transport (host) removes a kicked transport
instead of starting it; Kick and register both run on the looper, so no kick slips between.

#### R4. REAL BUG: use after free in acquire_one_transport and wait-for (transport.cpp:1042-1047; services.cpp:212-237; fix d7d5d79b)
acquire_one_transport releases `transport_lock` and then reads `result->GetConnectionState()`.
The `wait-for-*` service runs it on its own thread every 100 ms and then reads `t` again. If the
main thread unregisters and deletes that transport in between (USB unplug, kick, failed reconnect),
both reads are of freed memory. Fix: the state is read under the lock and handed to wait-for
through a new optional `state_out` parameter.

#### R5. REAL BUG (fix 39335cb7): register_socket_transport reads the transport after the waitable says it may be gone (transport.cpp:1626-1634)
The ConnectionWaitable is a `shared_ptr` so the transport may be destroyed while `adb connect`'s
thread waits (transport.h:230-232). Yet after a successful wait the thread reads
`t->GetConnectionState()`. Trigger: CNXN arrives (handle_online sets the waitable), and before the
connect thread runs, the looper handles another client's `adb disconnect <serial>`: Kick, Stop,
HandleError, transport_destroy (kicked), unregister, delete. The connect thread then reads freed
memory. Fix: the waitable records the state when the connection is established (both callers
set the state first) and WaitForConnection returns it.

#### R6. REAL BUG (data race): max_payload and protocol_version (transport.cpp:1234-1249, 1787; fix efe5a874)
check_header runs on the read thread for every packet and reads `max_payload`; update_version
writes it on the looper when CNXN is handled, while the read thread is already reading the next
header. Plain `size_t`/`int`: undefined behavior, harmless on current hardware. Now `std::atomic`.
The baseline did flag these getters, but only through the monitor rule; after the port nothing
would, see G4.

#### R7. REAL BUG: `-s product:` / `device:` matching reads past the target string (transport.cpp:923-944; fix e6df750f)
qual_match walks `to_test.c_str()` in step with the device's string. parse_banner keeps NUL bytes
(adb.cpp:357-374, `Split`), so a device whose banner has `ro.product.name=x\0AAAA...` matches the
terminator of `"product:x"` and keeps reading past it; `model:` is safe because NUL is sanitized to
`_`. Reproduced (`adb-wt/qual_match_repro.sh`): with a heap target of exactly 48 bytes ASan reports a
heap-buffer-overflow before e6df750f and nothing after. The fix stops at the target's end; the port compares string views of known length; without NULs it agrees with the original on
2M random inputs.

#### R8. REAL BUG (minor, leaks; Start() part fix 7ac3cdbf, Linux USB part not fixed): transports dropped without delete (transport.cpp:1714-1719, 830-831)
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

#### G1. RULE GAP (no longer standing): the condition variable rule was applied inside a `class __unsafe`
`std::unique_lock l(m_); while (!stopped_) cv_.wait(l);` as the first statements of a method is
accepted in a plain class and in an `__unsafe` method of a plain class, but refused in a method of a
`class __unsafe` (10-line probe). Both errors left at the first port were this; the current compiler accepts them.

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

#### G6. RULE GAP (new with this compiler): declaration rules not waived in `__unsafe` code
Five new refusals in the finished port, all on declarations of trusted functions:
`ReconnectAttempt::operator<` (a const comparison is "a comparison operator that can write"
because the struct holds a non-const pointer), a template taking the reconnect set, and three
parameters whose type holds a borrow: `std::shared_ptr<Connection>` (Connection's back pointer to
its atransport) in `SetConnection` and `register_libusb_transport`, and the protobuf `Devices&`.
Rewrites: the queue is a map keyed by `{due time, address}` with a defaulted `<=>`; the
serializer is inlined into its only caller; Connection is marked `[[gsl::Owner]]`, which hides
its back pointer from the borrow rules (a trust claim like `__unsafe`: atransport owns the
connection and outlives it) and makes `Connection::Serial` an `__unsafe` method.

Asides: HandleRead's false return is ignored (366), so a bad-header STLS still stops the read thread
with no handshake started; the transport hangs until kicked. device_tracker_send's `%04x` into a
5-byte buffer truncates the length of a device list over 64 KiB (kept as is). send_packet checks
`t == nullptr` after dereferencing `t` (634).

## adb.cpp

Port c9129a4a. Packet headers are read by value, payloads are string_views, the forward and
transport-selection requests have their own parsers, the init state is a small monitor, and POSIX
calls go through trusted adapters (`adb.h` loses three declarations the port no longer needs).

### Counts

| | |
|---|---|
| checker errors located in adb.cpp, before | 188 |
| checker errors located in adb.cpp, after | 0 |
| `__unsafe` | 30 function declaration lines, 3 classes, 0 blocks |
| differential test (`adb-wt/adb_core_difftest.cpp`: forward requests, transport selection, A_OKAY payload, old vs port, 1M random inputs) | 0 diffs; `-DMUTATE`: 44 forward diffs |

### Findings

#### A1. REAL BUG: the A_OPEN reverse check reads a payload as a C string (adb.cpp:514-525; fix 454c5513)
`t->IsReverseConfigured(address.data())` builds a std::string with strlen over the payload, which
need not hold a NUL (strlen runs off the end of the buffer), and an empty payload has no buffer at
all (null dereference). A device can send either. Fix: pass the whole address. Reproduced with an
ASan model (`adb-wt/adb_core_open_repro.cpp`): heap-buffer-overflow and SEGV before, clean after.

#### A2. REAL BUG: A_OKAY with a bad payload size leaks the packet (adb.cpp:566; fix 9d564e6f)
The error path `return`s out of handle_packet before `put_apacket(p)` at the end of the switch.
`break` frees it. By reading.

#### A3. REAL BUG: forward/killforward with no device fails with an empty message (adb.cpp:1624; fix 7341d5bc)
The acquire lambda declared its own `std::string error`, shadowing the one the caller reports, so
the client got `FAIL` with an empty reason. By reading.

## client/file_sync_client.cpp

Port 25aa8211. Original line numbers are from 451297c; "port:" lines are from the port. New header
`client/file_sync_wire.h` holds the checked encode/decode of the sync protocol structs.

### Counts

| | |
|---|---|
| checker errors located in file_sync_client.cpp, before | 295 (current compiler) |
| checker errors located in file_sync_client.cpp, after | 0 |
| checker errors located in client/file_sync_wire.h (new) | 0 |
| checker errors in other headers, before / after | 429 / 394; none is an instantiation from this file |
| `__unsafe` functions | 30 declaration lines: free functions plus 9 members of 2 `class __unsafe` (`SyncEncoder`, `SyncDecoder`) |
| `__unsafe { }` blocks | 0 |
| plain clang `-fsyntax-only` of file_sync_client.cpp, same flags | builds, no warnings from the file |
| gate check | raw pointer arithmetic planted in `sync_recv_v2` and in the `FinishLsImpl` template is reported (both instantiations) |
| differential test, old struct casts vs file_sync_wire.h (2M rounds each of data/status header, stat v1/v2, dent v1/v2, entry name, request encoding) | 0 diffs; planted mutations give 818267 diffs (entry name not ending at NUL) and 2000000 (dent_v2 mtime offset) |

The test is `adb-wt/file_sync_wire_difftest.cpp` (outside the repo):
`clang++ -std=c++20 -O2 -I file_sync file_sync_wire_difftest.cpp -o difftest && ./difftest`.

### __unsafe sites (port lines)

| Line | What | Why |
|---|---|---|
| 78 | `errno_str` | `strerror` returns a static buffer |
| 83, 87 | `from_c` | the public API takes argv C strings |
| 91, 95, 100 | `local_stat`, `local_lstat`, `clear_stat` | out pointer to `struct stat`; `clear_stat` is FinishStat's memset (G1) |
| 104, 109, 119, 123 | `read_link`, `list_local_dir`, `read_file`, `set_time_and_mode` | readlink buffer, `DIR*`/`dirent*`, `ReadFileToString` out pointer, `utime`/`umask`/`chmod` |
| 135, 139, 143, 148 | `read_some`, `read_exact`, `write_exact`, `poll_readable_now` | adb_read, ReadFdExactly, WriteFdExactly take pointer + length (here a span); `adb_poll` takes a pollfd pointer |
| 154 | `block_bytes` | Block has no span accessor |
| 158, 164 | `mkdir_via_shell`, `exit_now` | callback passed by pointer; `_exit` |
| 182, 198 | `query_features`, `connect_sync` | the feature names are `const char*` globals; error out pointers |
| 204-251 | `SyncEncoder` (ctor, `ReadInput`, `Encode`, `output`) | codec reached through a base pointer into a variant; owns the output Block (F2) |
| 259-299 | `SyncDecoder` (ctor, `ReadInput`, `Finish`, `Decode`, `output`) | same, and the decoder keeps a span of its own output buffer |
| 311 | `format` | printf-style messages; C varargs are refused even in `__unsafe` (G2) |

Other rewrites: every struct cast or memcpy of a wire struct became a `std::array<char, N>` read plus a
`sync_wire::parse_*` (little-endian decode, the same bytes on every host adb builds for), requests are
built with `put_u32`/`put_bytes` into a `std::vector<char>`, the dent name check works on the bytes up
to the first NUL as `strchr` did, `struct stat*` parameters became references, C string paths became
`std::string`, the acknowledgement reader's lambda became a member, the feature bools are read once.
Two behavior changes, output identical: `adb ls` prints the listing once it is complete instead of while
it streams, and remote_build_list sorts entries after the listing (F3).

### Findings

#### R1. REAL BUG: the device's failure-reason length is unbounded (file_sync_client.cpp:786-796; fix 6a852c40)
ReportCopyFailure does `std::vector<char> buf(msg.status.msglen + 1)` and reads `msglen` bytes. It is
called for any header that is not DATA or DONE during a pull (1125, 1213, where the `size` field is
taken as the length) and for ID_FAIL after a failed write (992). The only other reader of a failure
(ReadAcknowledgements, 871) caps it at SYNC_DATA_MAX. Trigger: a compromised device answers a RECV
with any id and a size near 4 GiB. Effect: the host allocates it (bad_alloc ends adb); with
`0xffffffff`, `msglen + 1` wraps to 0 in uint32_t, the vector is empty and `&buf[0]` is undefined
(hardened libc++ traps; a plain build passes null to read, which fails with EFAULT). By code reading.
The checker pointed at the line (`&buf[0]`, a raw buffer); the missing bound was found while rewriting it.

#### R2. REAL BUG: an empty push/pull destination becomes `/` (file_sync_client.cpp:68-75, 1355, 1629; fix 0e192233)
`adb push dir ""` or `adb pull /sdcard/dir ""` (an unset shell variable is enough) reaches
ensure_trailing_separators with an empty string, and `back()` on it is undefined. In a plain build it
reads the short-string size byte (0), so the path gets a `/` and becomes `/`: push copies into the
device's root directory, pull writes into the host's `/` (the drive root on Windows). Reproduced in a
standalone copy of ensure_trailing_separators: plain -O0 and -O2 give `'/'`, hardened libc++ traps
(SIGTRAP). Not run against a device. Also `dst[dst_len - 1]` (1481, 1709) reads one byte before an
empty `dst`. The checker refused `dst[dst_len - 1]` (raw pointer indexing), which is what made me ask
about an empty `dst`; it does not refuse `std::string::back()`, which is left to hardened libc++.

#### R3. REAL BUG: an empty directory entry name makes pull recurse forever (file_sync_client.cpp:544-562, 1558-1577; fix d9e4768d)
The traversal check rejects names with `/` but accepts `namelen == 0` and names that start with NUL.
remote_build_list then builds a copyinfo whose paths are the parent's own; as a directory it goes on
`dirlist` and the recursion lists the same directory again, without end, until the stack runs out. The
code says it defends against a compromised device here (551-554); this is a way around that, for a
denial of service. By code reading. The checker refused `buf[len] = 0` and `strchr` (C array, unlisted
function); the case showed up while writing `sync_wire::dent_name`.

#### R4. REAL BUG: a compressed pull cut short before ID_DONE hangs (file_sync_client.cpp:1199-1263; fixes 70e569c4, 6ed365a8)
After ID_DONE, sync_recv_v2 calls `Decode` until Done. With a truncated stream the brotli decoder
returns NeedInput: the loop reads another header and the host waits forever, since the device is waiting
for the next request (a second ID_DONE would abort in `Decoder::Finish`). The LZ4 decoder returns
MoreOutput with no output forever, a busy loop. Zstd stops itself after 15 calls ("no progress") and
errors. Reproduced with the real decoders (scratch `truncated.cpp`: encode 200 KB, feed half, Finish,
then Decode): brotli NeedInput, lz4 1000000 empty MoreOutput results, zstd Error. Fixed in compression_utils.h for both: once finished with no input left, the
brotli decoder returns Error (70e569c4) and so does an LZ4 frame that is not done and gives no
output (6ed365a8). Same test: Error after both. That also covers adbd's push loop. The port
also fails the pull in `sync_recv_v2`. Not pointed at by the checker: found reviewing the
decode loop the port moved behind `SyncDecoder`.

#### F1. FALSE POSITIVE: `ReportDeferredCopyFailure` "may change memory a borrow points into" (801-803)
`from`/`to` are references into the deque and `Error()` is a non-const member, but Error only prints.
The port moves the entry out and pops it first.

#### F2. FALSE POSITIVE: codecs "point into" the Block they are given (663-725, 1172-1228)
`encoder->Encode(&output)` and `decoder->Append(std::move(block))` were refused under the worst-case
rule for non-const reference arguments (T11): the encoder may keep a borrow of `output`, the decoder of
`block`, so destroying them first fails the drop check. Neither keeps one. The trusted wrappers read
into and own the Blocks.

#### F3. FALSE POSITIVE: the ls callback (532-573, 1558-1579)
A `std::function` holding a borrowing lambda was refused, then a `[[clang::noescape]]` template
callback was refused for capturing a mutable reference, and capturing `sc` overlapped the `sc` passed
to `sync_ls`. The callback runs during the call only. The port collects entries into a vector.

#### F4. FALSE POSITIVE: `features_` borrows (233-250, 961)
It points into adb_get_feature_set's function-local static, which is `[[clang::no_destroy]]`. The port
reads the bools once in `query_features`.

#### F5. FALSE POSITIVE (latent): fields with no default (17 + 13 errors)
`TransferLedger::expect_multiple_files` is not set by `Reset()`, but every path sets it
(SetExpectedTotalBytes or ComputeExpectedTotalBytes) before ReportProgress reads it, and the
`have_*` bools are read only once the connection is valid. Defaults added.

#### G1. RULE GAP: a C struct's implicit members are checked against the library list under its name
`struct stat st;` and `st = {};` are refused as "'stat' is not on the Safe C++ library list" (19 + 1
errors); `struct stat st{};` is accepted. A 4-line probe reproduces it. Default-initializing a POSIX
struct should be accepted as value-initializing is, or refused with a message about initialization.

#### G2. RULE GAP: rules not waived in `__unsafe` code (transport G2 again)
A C variadic function is refused even when `__unsafe`, so `Error(fmt, ...)` and friends became a
variadic template over StringPrintf, which loses `-Wformat` checking of 68 call sites (a static_assert
keeps the argument types to numbers and C strings). `Block()` inside an `__unsafe` member is refused
("leaves non-null member data_ empty"; Block treats null as empty, sockets F11); the port writes `Block(0)`.

#### G4. RULE GAP (new with this compiler): a parameter whose type holds a borrow, refused in `__unsafe`
`do_sync_push`/`do_sync_pull` take `const std::vector<const char*>&` (argv), and the trusted
`from_c` adapter took the same: 3 errors after the compiler update. The public API now takes
`std::span<const char* const>`, which callers pass their vectors to unchanged.

#### G3. COVERAGE NOTE: what the checker did not see
R2's `back()` on an empty string and R4's loop are outside its model (bounds are hardened libc++'s job;
termination is not checked). R1 and R3 it pointed near: it refused the raw buffer, not the missing bound.

## pairing_connection/pairing_connection.cpp

Fixes 4015406f, 2fe59ad8, 605aaa88, a8b5443e, 70c35a96, ffbda882, ce686b37, 6b4631e2; port
f7a2e15d. Original line numbers are from 451297c; "port:" lines are from the port. New header: `pairing_connection/pairing_header.h` (the wire
header parse and build, split out so the difftest can include it). No other file changed.

The file has one thread of its own: `Start()` (451297c:291) spawns the worker `StartWorker()` (407),
which does the TLS handshake, SPAKE2 and PeerInfo exchange with blocking reads and then calls the
result callback. The other side of every race below is whoever destroys the ctx:
`pairing_connection_destroy` from PairingServerCtx::ConnectionEventsWorker (pairing_server.cpp:389
`connections_.clear()`, 403 `erase`), from `~PairingClientImpl` (client/pairing/pairing_client.cpp:99),
or at the end of `adb_wifi_pair_device`.

### Counts

| | |
|---|---|
| checker errors located in pairing_connection.cpp, 451297c | 219 (114 of them from absl's LOG macro, finding P5) |
| after the LOG fix (4015406f) | 105 (earlier compiler, not remeasured) |
| after the port | 0 |
| checker errors in pairing_header.h | 0 |
| `__unsafe` classes | 3: `TlsChannel`, `PairingAuth`, `PairingCApi` |
| `__unsafe` functions | 25 declaration lines: free, `Sock`, `Sink`, `TlsChannel`, `PairingAuth`, `PairingCApi` |
| `__unsafe { }` blocks | 0 |
| plain build (checker clang without -fsafe-cxx; Homebrew clang with the compile_commands line, -Wall) | 0 errors, 0 warnings |
| planted errors in checked bodies (pointer arithmetic in Run, `[&worker]` thread capture, dangling view) | all 3 reported, so the bodies are checked |
| lifecycle repro (`adb-wt/pairing_lifecycle_repro.cpp`: real ctx, fake plaintext TLS, identity pairing_auth, socketpair) | 4015406f (only the LOG fix): 3 of 7 checks fail; after 70c35a96 and at the port: 0 fail |
| same under TSan | 4015406f: data races on `fd_` (dtor 161 vs NotifyResult 273); at the tip: clean |
| header difftest (`adb-wt/pairing_header_difftest.cpp`, 2M random 6-byte inputs, old struct cast vs pairing_header.h, parse and build) | 0 diffs; planted `>=` payload bound: 8102 diffs; planted encode byte swap: 490592 diffs |
| pairing_connection_test.cpp | not run: not in this CMake build (needs gtest and a built boringssl) |

### Port shape

The worker no longer runs on `this`. `PairingWorker` owns the password, PeerInfo bytes, cert, key,
the callback (`Sink`) and a `std::shared_ptr<const Sock>`, and is moved into a `std::jthread`. The
ctx keeps only a copy of the socket pointer so its destructor can `Shutdown()` it before the join;
the fd closes when the last owner lets go, which is after the join. TLS and SPAKE2 live in locals of
`Run()`. The state enum is gone (nothing read it after the CAS); `Start` claims the one start with an
`atomic<bool>`. Header bytes are built and parsed byte by byte (`pairing_header.h`) instead of by
casting a packed struct.

Behavior differences, all deliberate: the TLS connection is destroyed by the worker right after the
callback, so its close_notify goes out on a live socket (at 451297c it was written after the fd was
closed, P2); the callback gets a pointer to a copy of the PeerInfo instead of a ctx member (both
callers copy it before returning); `Start` takes the fd only after the CAS (P3); a PeerInfo without
a NUL is refused (P4).

### __unsafe sites (port lines)

| Line | What | Why |
|---|---|---|
| 66, 70 | `copy_bytes`, `peer_info_bytes` | the C API hands in pointer + length and a `PeerInfo*` |
| 75 | `packet_type_valid` | protobuf's generated `Type_IsValid` is not listed |
| 83, 84, 91 | `Sock` ctor, dtor, `Shutdown` | adopts and closes the fd number; `shutdown(2)` |
| 106, 110 | `Sink` ctor, `Notify` | the C callback and `void*` are kept as `uintptr_t` (G2) and called with a `PeerInfo*` |
| 128-158 | `TlsChannel` | `tls::TlsConnection` is unlisted and takes `string_view`s over byte vectors |
| 166-205 | `PairingAuth` | pairing_auth's C API takes raw buffers; `Decrypt` relies on `SafeDecryptedSize` for the output size |
| 541-564 | `PairingCApi` | `new`/`delete` of the ctx for the C API (sockets finding 12) |

### Findings

#### P1. REAL BUG: the destructor closes the fd the worker is still using (451297c:159-165; fix 2fe59ad8)
Threads: the worker (`StartWorker`, 407) and the destroying thread (ConnectionEventsWorker or the
pairing client's owner). Shared state: `fd_`, and the fd number that `tls_` holds as a
`borrowed_fd`. `~PairingConnectionCtx` does `fd_.reset()` then `thread_.join()`. Three effects:
(a) data race: NotifyResult (273) reads `fd_.get()` while the dtor writes it, so the callback gets
-1 instead of the connection's number. Reproduced: TSan reports it, and the repro's callback gets -1.
(b) the number is free while the worker and SSL still use it: an `accept4` on the pairing server's
other thread can reuse it, and the worker's next SSL read or write goes to another client's
connection. By reading. (c) on Linux, `close()` does not wake a thread blocked in `read()` on that
socket (close(2), "it is probably unwise to close file descriptors while they may be in use by
system calls in other threads"), so the join waits until the peer sends or hangs up. On a
successful pairing the server runs `connections_.clear()` before it calls the result callback
(pairing_server.cpp:389-396), so a second LAN client that connects to the pairing port and sends
nothing holds the device's pairing result back for as long as it stays connected. By reading
only: on macOS, where I could run it, `close()` does wake the reader (standalone test), so (c)
needs a Linux run. Fix: `shutdown(SHUT_RDWR)` to wake the worker, join, then close.
The checker pointed at the thread lambda (`[this]` "borrows and may outlive the call", 291); the
close/join order I found while moving the state into the thread. In the port it cannot be written:
checked code cannot close a number, and the socket is shared, so it closes only after both sides
are done.

#### P2. REAL BUG: SSL_shutdown writes to the fd after it is closed, every time (451297c:159-165, 146-148; fix 70c35a96)
After the dtor body, members are destroyed in reverse order: `fd_` is already closed, then
`~TlsConnectionImpl` calls `SSL_shutdown` (tls_connection.cpp:99-103), which writes a close_notify
alert to the fd number. If another thread opened a descriptor in between, the alert lands in it: on
the host that is the adb server, with transports and client sockets opening all the time.
Deterministic order, not a race: it happens on every destroy after a handshake. Reproduced: the
fake TLS checks `fcntl(F_GETFD)` in its destructor; before 70c35a96 the fd is
already closed, after it and in the port it is open. Found while reviewing the rewrite, not
pointed at by the checker.

#### P3. REAL BUG (latent): a refused second `Start()` closes the running connection's fd (451297c:281-286; fix 605aaa88)
`fd_.reset(fd)` runs before the CAS, so a second `Start` closes the fd the worker uses (P1 again)
and keeps the new one although it returns false; pairing_server.cpp:379 then closes that fd too
(`ufd.reset(fd)` on false), a double close. No caller starts a ctx twice. Found while porting Start.

#### P4. REAL BUG: a peer's PeerInfo without a NUL is read past its end by both callers (451297c:395-401; fix a8b5443e)
The decrypted PeerInfo is checked only for size. pairing_server.cpp:319 builds
`std::string(reinterpret_cast<const char*>(peer_info->data))` and adb_wifi.cpp:253 does the same for
the device GUID, so 8191 non-NUL bytes make `strlen` run off the struct (into the ctx's later
fields on the server side, the stack on the host). The peer must know the pairing code (it is after
SPAKE2). Reproduced in the repro (an unterminated PeerInfo was delivered before a8b5443e, refused
after); the over-read itself is by reading. The checker refused the `memcpy` at 401; the missing
check I found reviewing what the copy feeds.

#### P5. BUILD BUG: this file's LOG is absl's, not libbase's (fix 4015406f; this build only, not for upstream)
Homebrew's protobuf is built with abseil, and `pairing.pb.h` pulls in `absl/log/log.h`, whose `LOG`
replaces libbase's (included earlier). In this android-tools build every LOG here goes to absl's
stderr sink, not the adb log, and `LOG(FATAL)` goes through absl. The checker pointed at it: 114
"not on the Safe C++ library list" errors naming `LogMessage`, `Voidify`, `InternalStream`, which
are absl's. Other adb files that include a `.pb.h` after `logging.h` likely have the same issue (not
checked). AOSP's protobuf-lite has no absl, so it is specific to this build.

#### P6. REAL BUG (latent UB): misaligned 32-bit load of the payload size (451297c:242; fix ffbda882)
`ntohl(*(reinterpret_cast<uint32_t*>(p)))` with `p` two bytes into a vector. Reproduced with
UBSan (`-fsanitize=alignment`, "load of misaligned address"); harmless on x86 and arm64. The port
assembles the bytes. Checker pointed at it (reinterpret_cast).

#### P7. REAL BUG (latent, big-endian only): CheckHeaderType compares the enum's first byte (451297c:263; fix ce686b37)
`*reinterpret_cast<uint8_t*>(&expected_type)` reads the low byte only on little-endian; on a
big-endian host it reads 0 and PEER_INFO never matches. No big-endian Android target. Checker
pointed at it; the port uses `static_cast`.

#### P8. REAL BUG (outside the file; fix 6b4631e2): the host's result waiter is used after it is gone (client/adb_wifi.cpp:53-65, 226-241)
`PairingResultWaiter::OnResult` (worker thread) sets `is_valid_`, unlocks, then calls
`p->cv_.notify_one()`. The waiting thread (`adb_wifi_pair_device`) can wake in between (spurious
wakeup, or the lock release with the predicate already true), return, and destroy `waiter` (it is
declared after `client`, so it dies first), and the worker's `notify_one` then runs on a destroyed
condition variable. A standalone model with forced spurious wakeups shows the waiter destroyed before notify_one
runs; sanitizers cannot see the use itself (notify_one is in uninstrumented libc++). Fix: notify
under the lock.

#### Callback lifetime, destructor order, stop vs start
The callback cannot run after `pairing_connection_destroy` returns: it runs on the worker, which the
destructor joins. It does run during the destructor, which the header promises ("cb is guaranteed
to be invoked, even if you destroy the ctx"); the server's callback touches only `conn_mutex_` and
the write queue, which outlive `connections_` (pairing_server.cpp:89, 105 are declared before 108,
and `~PairingServerCtx` joins its own threads first). A callback that destroyed its own ctx would
join the worker from itself and `std::terminate`; no caller does. There is no `stop()`: destroying
is stopping, and both callers start and destroy a ctx on the same thread, so stop cannot race start.

#### F1. FALSE POSITIVE: "non-null member `tls_` possibly null" and fields without defaults (451297c:153)
`tls_` is set in SetupTlsConnection before any use and checked for null there. Style only; in the
port the TLS object is a local.

### Checker gaps

#### G1. A trusted object's non-const member is assumed to keep every argument (T11)
`tls.WriteFully(header::Encode(h))` was refused (a temporary "does not live long enough"), and
passing `tls` and `auth` to one function was refused as overlapping, because each non-const member
of a `class __unsafe` may store a borrow of its arguments. There is no way to say a parameter is not
retained. The port makes the TLS and SPAKE2 methods `const` (their session state is invisible to
checked code, T6 b) and passes owned copies (`Bytes` by value) to the constructors. That is a
promise stretched, not a proof.

#### G2. A checked class cannot hold a trusted object, even one marked `[[gsl::Owner]]`
`std::shared_ptr<const Sock>` was refused as "a field holding a raw pointer" while `Sock` was a
`class __unsafe [[gsl::Owner]]` holding only an `android::base::unique_fd`, and so was a trusted
`Sink`. The port makes `Sock` a plain class with an `int` and `__unsafe` members, and `Sink` keeps
the callback and `void*` as `uintptr_t`. The integer round trip hides the pointer from every rule:
nothing would stop a `Sink` outliving its `opaque`.

#### G3. Nothing ties a C callback's `opaque` to the thread that calls it
P8 and the self-destroy hazard are both about what `opaque` points to on the worker thread. The
checker sees an integer. A way to declare "this callback and its argument go to another thread"
at the trusted `Sink` (like transport.cpp's G4) would let it ask for Send on what `opaque` names.

#### G4. OS semantics are out of reach (P1 c)
That `close()` does not wake a blocked reader on Linux is not something a type rule sees. The port
is right because checked code cannot close a number at all and the socket is shared until both
sides finish; the `Shutdown()` call that makes the destructor prompt is still a trusted promise.
