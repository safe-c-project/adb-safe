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

#include "sysdeps/errno.h"

#include <errno.h>

#include <thread>
#include <optional>

#include "adb_utils.h"

// Use the linux asm-generic values for errno (which are used on all android architectures).
#define ERRNO_VALUES()             \
    ERRNO_VALUE(EACCES, 13);       \
    ERRNO_VALUE(EEXIST, 17);       \
    ERRNO_VALUE(EFAULT, 14);       \
    ERRNO_VALUE(EFBIG, 27);        \
    ERRNO_VALUE(EINTR, 4);         \
    ERRNO_VALUE(EINVAL, 22);       \
    ERRNO_VALUE(EIO, 5);           \
    ERRNO_VALUE(EISDIR, 21);       \
    ERRNO_VALUE(ELOOP, 40);        \
    ERRNO_VALUE(EMFILE, 24);       \
    ERRNO_VALUE(ENAMETOOLONG, 36); \
    ERRNO_VALUE(ENFILE, 23);       \
    ERRNO_VALUE(ENOENT, 2);        \
    ERRNO_VALUE(ENOMEM, 12);       \
    ERRNO_VALUE(ENOSPC, 28);       \
    ERRNO_VALUE(ENOTDIR, 20);      \
    ERRNO_VALUE(EOVERFLOW, 75);    \
    ERRNO_VALUE(EPERM, 1);         \
    ERRNO_VALUE(EROFS, 30);        \
    ERRNO_VALUE(ETXTBSY, 26)

// Make sure these values are actually correct.
#if defined(__linux__)
#define ERRNO_VALUE(error_name, wire_value) static_assert((error_name) == (wire_value), "")
ERRNO_VALUES();
#undef ERRNO_VALUE
#endif

static std::optional<int> host_to_wire(int error) {
#define ERRNO_VALUE(error_name, wire_value) \
    if (error == (error_name)) return (wire_value)
    ERRNO_VALUES();
#undef ERRNO_VALUE
    return std::nullopt;
}

static std::optional<int> wire_to_host(int error) {
#define ERRNO_VALUE(error_name, wire_value) \
    if (error == (wire_value)) return (error_name)
    ERRNO_VALUES();
#undef ERRNO_VALUE
    return std::nullopt;
}

int errno_to_wire(int error) {
    std::optional<int> wire = host_to_wire(error);
    if (!wire) {
        LOG(ERROR) << "failed to convert errno " << error << " (" << errno_str(error)
                   << ") to wire";

        // Return EIO;
        return 5;
    }
    return *wire;
}

int errno_from_wire(int error) {
    std::optional<int> host = wire_to_host(error);
    if (!host) {
        LOG(ERROR) << "failed to convert errno " << error << " from wire";
        return EIO;
    }
    return *host;
}
