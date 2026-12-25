# Host build of adb, its unit tests, and the Safe C++ (-fsafe-cxx) variant of the ported files.
#
#   cmake -S safe-cxx-tools -B build -G Ninja -DANDROID_TOOLS_DIR=<nmeum/android-tools checkout, patched>
#
# ANDROID_TOOLS_DIR is only read: it supplies boringssl, libbase, libcutils, liblog and libutils.
# The android-tools CMake build cannot be used as is on macOS: it puts /opt/homebrew/include ahead of
# boringssl's headers, so OpenSSL's shadow them. Here each Homebrew package is named by its own
# prefix, which has no openssl/ directory, and boringssl is built from source.
cmake_minimum_required(VERSION 3.20)
project(adb_host C CXX)

set(ANDROID_TOOLS_DIR "" CACHE PATH "nmeum/android-tools checkout with its patches applied")
set(ADB_SRC "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "adb source tree to build")
set(BREW "/opt/homebrew/opt" CACHE PATH "Homebrew opt directory")
option(ADB_SAFE_CXX "Compile the ported files with -fsafe-cxx" OFF)
option(ADB_ASAN "AddressSanitizer for adb and its tests" OFF)
option(ADB_TSAN "ThreadSanitizer for adb and its tests" OFF)
if(NOT EXISTS "${ANDROID_TOOLS_DIR}/vendor/boringssl")
  message(FATAL_ERROR "set ANDROID_TOOLS_DIR")
endif()
get_filename_component(ADB_SRC "${ADB_SRC}" ABSOLUTE)
set(A ${ADB_SRC})
set(V ${ANDROID_TOOLS_DIR}/vendor)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
# No NDEBUG: adb ships with its asserts.
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O1 -g")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O1 -g")
add_compile_options(-Wno-attributes -ftrivial-auto-var-init=zero)
add_compile_definitions(_FILE_OFFSET_BITS=64 _DARWIN_C_SOURCE __DARWIN_C_LEVEL=__DARWIN_C_FULL)
if(ADB_ASAN)
  add_compile_options(-fsanitize=address -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address)
elseif(ADB_TSAN)
  add_compile_options(-fsanitize=thread)
  add_link_options(-fsanitize=thread)
endif()

set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPENSSL_NO_ASM ${ADB_TSAN} CACHE BOOL "" FORCE)
add_subdirectory(${V}/boringssl boringssl EXCLUDE_FROM_ALL)

set(ANDROID_VERSION 37.0.1)
set(ANDROID_VENDOR android-tools)
configure_file(${ANDROID_TOOLS_DIR}/version.h.in gen/build/version.h @ONLY)
configure_file(${ANDROID_TOOLS_DIR}/platform_tools_version.h.in gen/platform_tools_version.h @ONLY)

set(BREW_PKGS protobuf abseil fmt brotli lz4 zstd libusb)
foreach(p ${BREW_PKGS} googletest)
  list(APPEND BREW_INCLUDES ${BREW}/${p}/include)
endforeach()

set(PROTO_SRCS)
foreach(p app_processes adb_host key_type adb_known_hosts pairing)
  add_custom_command(
    OUTPUT gen/${p}.pb.cc gen/${p}.pb.h
    COMMAND ${BREW}/protobuf/bin/protoc -I${A}/proto --cpp_out=${CMAKE_CURRENT_BINARY_DIR}/gen ${A}/proto/${p}.proto
    DEPENDS ${A}/proto/${p}.proto)
  list(APPEND PROTO_SRCS ${CMAKE_CURRENT_BINARY_DIR}/gen/${p}.pb.cc)
endforeach()
add_custom_target(protos DEPENDS ${PROTO_SRCS})

# Everything from android-tools that adb needs, in one library.
set(CUTILS android_get_control_file ashmem-host config_utils fs hashmap iosched_policy load_file multiuser
  native_handle properties record_stream socket_inaddr_any_server_unix socket_local_client_unix
  socket_local_server_unix socket_network_client_unix sockets_utils sockets_unix sockets str_parms trace-host)
list(TRANSFORM CUTILS PREPEND ${V}/core/libcutils/)
list(TRANSFORM CUTILS APPEND .cpp)
set(LIBLOG log_event_list log_event_write logger_name logger_read logger_write properties logprint)
list(TRANSFORM LIBLOG PREPEND ${V}/logging/liblog/)
list(TRANSFORM LIBLOG APPEND .cpp)
set(LIBBASE chrono_utils cmsg file hex logging mapped_file parsebool parsenetaddress posix_strerror_r process
  properties result stringprintf strings threads errors_unix test_utils)
list(TRANSFORM LIBBASE PREPEND ${V}/libbase/)
list(TRANSFORM LIBBASE APPEND .cpp)
# Copies of the platform headers, with the changes in platform-headers.patch: __unsafe on inline
# functions that take raw pointers, field defaults, and unique_fd described to the checker (it is a
# system header, where such marks are read). No layout or behavior change; only an ADB_SAFE_CXX build
# uses them.
set(OVERLAY ${CMAKE_CURRENT_BINARY_DIR}/overlay)
if(ADB_SAFE_CXX)
  file(REMOVE_RECURSE ${OVERLAY})
  file(COPY ${V}/libbase/include/android-base DESTINATION ${OVERLAY}/checked)
  file(COPY ${V}/core/include/cutils/sockets.h DESTINATION ${OVERLAY}/checked/cutils)
  file(COPY ${V}/core/libutils/binder/include/utils/Unicode.h DESTINATION ${OVERLAY}/checked/utils)
  file(COPY ${V}/core/diagnose_usb/include/diagnose_usb.h DESTINATION ${OVERLAY}/checked)
  file(MAKE_DIRECTORY ${OVERLAY}/system/android-base)
  file(RENAME ${OVERLAY}/checked/android-base/unique_fd.h ${OVERLAY}/system/android-base/unique_fd.h)
  execute_process(COMMAND patch -p1 -s -i ${CMAKE_CURRENT_SOURCE_DIR}/platform-headers.patch
    WORKING_DIRECTORY ${OVERLAY} COMMAND_ERROR_IS_FATAL ANY)
endif()

add_library(platform STATIC ${CUTILS} ${LIBLOG} ${LIBBASE}
  ${V}/core/libcrypto_utils/android_pubkey.cpp ${V}/core/diagnose_usb/diagnose_usb.cpp ${V}/core/libutils/binder/Unicode.cpp
  ${V}/libziparchive/zip_archive.cc ${V}/libziparchive/zip_archive_stream_entry.cc
  ${V}/libziparchive/zip_cd_entry_map.cc ${V}/libziparchive/zip_error.cpp)
set_source_files_properties(${LIBLOG} PROPERTIES COMPILE_DEFINITIONS "LIBLOG_LOG_TAG=1006;FAKE_LOG_DEVICE=1")
target_compile_definitions(platform PRIVATE ZLIB_CONST)
target_include_directories(platform PRIVATE ${V}/logging/liblog/include ${V}/core/libutils/include
  ${V}/core/diagnose_usb/include ${V}/libziparchive/incfs_support/include)
target_include_directories(platform PUBLIC ${V}/core/include ${V}/core/libcrypto_utils/include
  ${V}/core/libcutils/include ${V}/core/diagnose_usb/include ${V}/libprocinfo/include
  ${V}/libziparchive/include)
target_include_directories(platform SYSTEM PUBLIC ${V}/libbase/include ${V}/boringssl/include ${BREW_INCLUDES})

# The ported files. safe-cxx-tools/check.sh reads this list too.
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/ported.txt PORTED)

set(ADB_SRCS
  adb.cpp adb_io.cpp adb_listeners.cpp adb_trace.cpp adb_unique_fd.cpp adb_utils.cpp fdevent/fdevent.cpp
  fdevent/fdevent_poll.cpp shell_service_protocol.cpp sockets.cpp socket_spec.cpp transport.cpp
  transport_fd.cpp types.cpp services.cpp sysdeps_unix.cpp sysdeps/errno.cpp sysdeps/env.cpp
  sysdeps/posix/network.cpp
  client/adb_client.cpp client/adb_install.cpp client/adb_wifi.cpp client/auth.cpp client/blame_kill.cpp
  client/bugreport.cpp client/commandline.cpp client/console.cpp client/detach.cpp client/discovered_services.cpp
  client/file_sync_client.cpp client/incremental.cpp client/incremental_server.cpp client/incremental_utils.cpp
  client/line_printer.cpp client/pairing/pairing_client.cpp client/usb_libusb.cpp client/usb_libusb_device.cpp
  client/usb_libusb_hotplug.cpp client/usb_libusb_inhouse_hotplug.cpp client/transport_emulator.cpp
  client/mdns_tracker.cpp client/mdns_utils.cpp client/transport_mdns.cpp client/transport_usb.cpp
  client/adbusb/adb_usb_connection.cpp client/adbusb/adb_usb_descriptors.cpp
  pairing_auth/aes_128_gcm.cpp pairing_auth/pairing_auth.cpp pairing_connection/pairing_connection.cpp
  crypto/key.cpp crypto/rsa_2048_key.cpp crypto/x509_generator.cpp tls/adb_ca_list.cpp tls/tls_connection.cpp)
if(APPLE)
  list(APPEND ADB_SRCS client/usb_osx.cpp client/adbusb/macos.cpp)
else()
  list(APPEND ADB_SRCS client/usb_linux.cpp client/usb_linux_netlink.cpp client/adbusb/linux.cpp fdevent/fdevent_epoll.cpp)
endif()
list(TRANSFORM ADB_SRCS PREPEND ${A}/ OUTPUT_VARIABLE ADB_ABS)

add_library(adbhost STATIC ${ADB_ABS} ${PROTO_SRCS})
add_dependencies(adbhost protos)
target_compile_definitions(adbhost PRIVATE _GNU_SOURCE PUBLIC ADB_HOST=1 FMT_SHARED)
if(ADB_SAFE_CXX)
  target_include_directories(adbhost BEFORE PUBLIC ${OVERLAY}/checked)
  target_include_directories(adbhost SYSTEM BEFORE PUBLIC ${OVERLAY}/system)
endif()
target_include_directories(adbhost SYSTEM PUBLIC ${CMAKE_CURRENT_BINARY_DIR}/gen)
target_include_directories(adbhost PUBLIC ${A} ${A}/crypto/include
  ${A}/pairing_auth/include ${A}/pairing_connection/include ${A}/tls/include)
foreach(l protobuf/lib/libprotobuf.dylib fmt/lib/libfmt.dylib brotli/lib/libbrotlicommon.dylib
    brotli/lib/libbrotlidec.dylib brotli/lib/libbrotlienc.dylib lz4/lib/liblz4.dylib zstd/lib/libzstd.dylib
    libusb/lib/libusb-1.0.dylib)
  list(APPEND BREW_LIBS ${BREW}/${l})
endforeach()
foreach(l message check_op conditions nullguard)
  list(APPEND BREW_LIBS ${BREW}/abseil/lib/libabsl_log_internal_${l}.dylib)
endforeach()
target_link_libraries(adbhost PUBLIC platform ssl crypto ${BREW_LIBS} z)
if(APPLE)
  target_link_libraries(adbhost PUBLIC "-framework CoreFoundation" "-framework IOKit" resolv)
endif()

if(ADB_SAFE_CXX)
  get_filename_component(CXX_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
  foreach(f ${PORTED})
    set_property(SOURCE ${A}/${f} APPEND PROPERTY COMPILE_OPTIONS -fsafe-cxx -ferror-limit=0
      "-isystem${CXX_DIR}/../share/safe-cxx-std")
  endforeach()
endif()

add_executable(adb ${A}/client/main.cpp)
target_link_libraries(adb adbhost)

# Android.bp's adb_test, less mDNS (off here) and the pairing server tests (epoll only).
set(TESTS adb_io_test adb_listeners_test adb_trace_test adb_utils_test fdevent/fdevent_test
  shell_service_protocol_test socket_spec_test socket_test sysdeps_test sysdeps/stat_test transport_test types_test
  client/adb_wifi_test client/commandline_test client/console_test client/discovered_services_test
  client/mdns_utils_test test_utils/test_utils
  pairing_auth/tests/aes_128_gcm_test pairing_auth/tests/pairing_auth_test
  crypto/tests/x509_generator_test crypto/tests/rsa_2048_key_test
  tls/tests/adb_ca_list_test tls/tests/tls_connection_test)
foreach(t ${TESTS})
  if(EXISTS ${A}/${t}.cpp)
    list(APPEND TEST_SRCS ${A}/${t}.cpp)
  endif()
endforeach()
# Regression tests of the port, which build against the original sources too.
file(GLOB PORT_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/tests/*_test.cpp)
list(FILTER PORT_TESTS EXCLUDE REGEX "incremental_")
# commandline_test uses std::string::contains.
set_source_files_properties(${A}/client/commandline_test.cpp PROPERTIES COMPILE_OPTIONS -std=c++2b)
add_executable(adb_test EXCLUDE_FROM_ALL ${A}/apacket_reader.cpp ${TEST_SRCS} ${PORT_TESTS})
target_link_libraries(adb_test adbhost ${BREW}/googletest/lib/libgtest.a ${BREW}/googletest/lib/libgmock.a
  ${BREW}/googletest/lib/libgtest_main.a)
# These need the real adb_query, which console_test replaces in adb_test.
file(GLOB INCREMENTAL_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/tests/incremental_*_test.cpp)
add_executable(incremental_test EXCLUDE_FROM_ALL ${INCREMENTAL_TESTS})
target_link_libraries(incremental_test adbhost ${BREW}/googletest/lib/libgtest.a
  ${BREW}/googletest/lib/libgtest_main.a)
# key_test repeats a test name of rsa_2048_key_test, so it is a program of its own, as upstream.
add_executable(key_test EXCLUDE_FROM_ALL ${A}/crypto/tests/key_test.cpp)
target_link_libraries(key_test adbhost ${BREW}/googletest/lib/libgtest.a ${BREW}/googletest/lib/libgtest_main.a)
