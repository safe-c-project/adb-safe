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

#include "adb_usb_descriptors.h"

#include <utils/Unicode.h>
#include <algorithm>
#include <optional>

namespace libadbusbconnection {

uint64_t CalculateMaxSpeedFromBos(std::span<const uint8_t> bos) {
    if (bos.size() < sizeof(BosDescriptor)) {
        return kSpeedHighMbps;
    }
    std::span<const uint8_t> rest = bos.subspan(sizeof(BosDescriptor));
    uint64_t max_speed = kSpeedHighMbps;
    while (rest.size() >= kDeviceCapabilitySize) {
        const size_t length = rest[kDescriptorLengthOffset];
        if (length == 0 || length > rest.size()) {
            break;
        }
        if (rest[kDescriptorTypeOffset] ==
                    static_cast<uint8_t>(UsbDescriptorType::DeviceCapability) &&
            length >= kDeviceCapabilitySize) {
            const uint8_t type = rest[kDeviceCapabilityTypeOffset];
            if (type == static_cast<uint8_t>(UsbDeviceCapabilityType::SuperSpeedPlusUSB)) {
                max_speed = std::max(max_speed, kSpeedSuperPlusMbps);
            } else if (type == static_cast<uint8_t>(UsbDeviceCapabilityType::SuperSpeedUSB)) {
                max_speed = std::max(max_speed, kSpeedSuperMbps);
            }
        }
        rest = rest.subspan(length);
    }
    return max_speed;
}

// The 16-bit little-endian units of a string descriptor, or nullopt if it is not a valid one.
static std::optional<std::u16string> StringDescriptorUnits(std::span<const uint8_t> descriptor) {
    if (descriptor.size() < kDescriptorHeaderSize) {
        return std::nullopt;
    }
    const size_t length = descriptor[kDescriptorLengthOffset];
    if (length < kDescriptorHeaderSize || length > descriptor.size()) {
        return std::nullopt;
    }
    if (descriptor[kDescriptorTypeOffset] != static_cast<uint8_t>(UsbDescriptorType::String)) {
        return std::nullopt;
    }

    std::u16string units;
    for (size_t i = kDescriptorHeaderSize; i + 1 < length; i += 2) {
        units.push_back(static_cast<char16_t>(descriptor[i] | (descriptor[i + 1] << 8)));
    }
    return units;
}

std::vector<uint16_t> ParseUsbSupportedLanguages(std::span<const uint8_t> descriptor) {
    std::vector<uint16_t> supported_langs;
    if (std::optional<std::u16string> units = StringDescriptorUnits(descriptor)) {
        for (char16_t unit : *units) supported_langs.push_back(unit);
    }
    return supported_langs;
}

// Trusted: libutils takes pointers and lengths. The result has the size utf16_to_utf8_length gave,
// plus the terminator that utf16_to_utf8 writes.
__unsafe static std::string Utf16ToUtf8(const std::u16string& units) {
    ssize_t utf8_length = utf16_to_utf8_length(units.data(), units.size());
    if (utf8_length <= 0) {
        return "";
    }
    std::string result;
    result.resize(utf8_length + 1);
    utf16_to_utf8(units.data(), units.size(), &result[0], result.size());
    result.resize(utf8_length);
    return result;
}

std::string ParseUsbStringDescriptor(std::span<const uint8_t> descriptor) {
    std::optional<std::u16string> units = StringDescriptorUnits(descriptor);
    if (!units) {
        return std::string();
    }
    return Utf16ToUtf8(*units);
}

}  // namespace libadbusbconnection
