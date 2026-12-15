/*
 * Copyright (C) 2026 The Android Open Source Project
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

// Encoding and decoding of the sync protocol's packed structs (file_sync_protocol.h) over byte
// spans, so the client can be built under -fsafe-cxx without casting buffers to structs.
// The wire is little-endian; the structs were copied in host order, which is the same on every
// host adb builds for.

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <span>
#include <string>
#include <vector>

#include "file_sync_protocol.h"

namespace sync_wire {

inline uint32_t get_u32(std::span<const char> b, size_t off) {
    uint32_t v = 0;
    for (size_t i = 0; i < 4; ++i) {
        v |= static_cast<uint32_t>(static_cast<uint8_t>(b[off + i])) << (8 * i);
    }
    return v;
}

inline uint64_t get_u64(std::span<const char> b, size_t off) {
    return static_cast<uint64_t>(get_u32(b, off)) |
           (static_cast<uint64_t>(get_u32(b, off + 4)) << 32);
}

inline void put_u32(std::vector<char>& out, uint32_t v) {
    for (size_t i = 0; i < 4; ++i) {
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    }
}

inline void set_u32(std::span<char> b, size_t off, uint32_t v) {
    for (size_t i = 0; i < 4; ++i) {
        b[off + i] = static_cast<char>((v >> (8 * i)) & 0xff);
    }
}

inline void put_bytes(std::vector<char>& out, std::span<const char> bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

// sync_data, sync_status and SyncRequest share this shape: an id and a length.
struct Header {
    uint32_t id = 0;
    uint32_t size = 0;
};

inline Header parse_header(std::span<const char> b) {
    Header h;
    h.id = get_u32(b, 0);
    h.size = get_u32(b, 4);
    return h;
}

struct StatV1 {
    uint32_t id = 0;
    uint32_t mode = 0;
    uint32_t size = 0;
    uint32_t mtime = 0;
};

inline StatV1 parse_stat_v1(std::span<const char> b) {
    StatV1 s;
    s.id = get_u32(b, 0);
    s.mode = get_u32(b, 4);
    s.size = get_u32(b, 8);
    s.mtime = get_u32(b, 12);
    return s;
}

struct StatV2 {
    uint32_t id = 0;
    uint32_t error = 0;
    uint64_t dev = 0;
    uint64_t ino = 0;
    uint32_t mode = 0;
    uint32_t nlink = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t size = 0;
    int64_t atime = 0;
    int64_t mtime = 0;
    int64_t ctime = 0;
};

inline StatV2 parse_stat_v2(std::span<const char> b) {
    StatV2 s;
    s.id = get_u32(b, 0);
    s.error = get_u32(b, 4);
    s.dev = get_u64(b, 8);
    s.ino = get_u64(b, 16);
    s.mode = get_u32(b, 24);
    s.nlink = get_u32(b, 28);
    s.uid = get_u32(b, 32);
    s.gid = get_u32(b, 36);
    s.size = get_u64(b, 40);
    s.atime = static_cast<int64_t>(get_u64(b, 48));
    s.mtime = static_cast<int64_t>(get_u64(b, 56));
    s.ctime = static_cast<int64_t>(get_u64(b, 64));
    return s;
}

// What the ls callback is given from a sync_dent_v1 or sync_dent_v2. The v2 mtime is an int64_t
// on the wire and was passed on as a uint64_t.
struct Dent {
    uint32_t id = 0;
    uint32_t mode = 0;
    uint64_t size = 0;
    uint64_t mtime = 0;
    uint32_t namelen = 0;
};

inline Dent parse_dent_v1(std::span<const char> b) {
    Dent d;
    d.id = get_u32(b, 0);
    d.mode = get_u32(b, 4);
    d.size = get_u32(b, 8);
    d.mtime = get_u32(b, 12);
    d.namelen = get_u32(b, 16);
    return d;
}

inline Dent parse_dent_v2(std::span<const char> b) {
    Dent d;
    d.id = get_u32(b, 0);
    d.mode = get_u32(b, 24);
    d.size = get_u64(b, 40);
    d.mtime = get_u64(b, 56);
    d.namelen = get_u32(b, 72);
    return d;
}

// The name of a directory entry as the callback saw it, a C string: the bytes up to the first
// NUL. No value if that part holds '/' (or '\\' when `backslash_too`): a compromised device
// must not make the host walk out of the destination directory.
inline std::optional<std::string> dent_name(std::span<const char> raw, bool backslash_too) {
    std::string name;
    for (char c : raw) {
        if (c == '\0') break;
        if (c == '/' || (backslash_too && c == '\\')) return std::nullopt;
        name.push_back(c);
    }
    return name;
}

}  // namespace sync_wire
