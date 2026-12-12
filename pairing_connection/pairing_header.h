/*
 * Copyright (C) 2020 The Android Open Source Project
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

// The pairing packet header on the wire, parsed and built from bytes. Split out of
// pairing_connection.cpp so a test can compare it with the struct-cast code it replaced.

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <span>

namespace adb::pairing_header {

inline constexpr uint8_t kCurrentVersion = 1;
inline constexpr uint8_t kMinSupportedVersion = 1;
inline constexpr uint8_t kMaxSupportedVersion = 1;
// version (1 byte), PairingPacket.Type (1 byte), payload size (4 bytes, big-endian).
inline constexpr size_t kSize = 6;

struct Header {
    uint8_t version = 0;
    uint8_t type = 0;
    uint32_t payload = 0;
};

enum class Error { kNone, kShort, kVersion, kType, kPayload };

// |type_valid| says whether a type byte names a PairingPacket.Type. On failure |err| says which
// check failed and |out| holds what was read before it (the version, then the type).
template <class TypeValid>
inline Error Parse(std::span<const uint8_t> data, uint32_t max_payload, TypeValid&& type_valid,
                   Header& out) {
    if (data.size() != kSize) {
        return Error::kShort;
    }
    out.version = data[0];
    if (out.version < kMinSupportedVersion || out.version > kMaxSupportedVersion) {
        return Error::kVersion;
    }
    if (!type_valid(data[1])) {
        return Error::kType;
    }
    out.type = data[1];
    out.payload = (uint32_t{data[2]} << 24) | (uint32_t{data[3]} << 16) | (uint32_t{data[4]} << 8) |
                  uint32_t{data[5]};
    if (out.payload == 0 || out.payload > max_payload) {
        return Error::kPayload;
    }
    return Error::kNone;
}

inline std::array<uint8_t, kSize> Encode(const Header& h) {
    return {h.version,
            h.type,
            static_cast<uint8_t>(h.payload >> 24),
            static_cast<uint8_t>(h.payload >> 16),
            static_cast<uint8_t>(h.payload >> 8),
            static_cast<uint8_t>(h.payload)};
}

}  // namespace adb::pairing_header
