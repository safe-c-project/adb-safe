/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include "detach.h"

#include "adb_utils.h"
#include "usb.h"

void SerialSet::insert(std::string serial) {
    std::lock_guard<std::mutex> lock(mutex_);
    serials_.insert(std::move(serial));
}

void SerialSet::erase(std::string serial) {
    std::lock_guard<std::mutex> lock(mutex_);
    serials_.erase(serial);
}

bool SerialSet::contains(std::string serial) {
    std::lock_guard<std::mutex> lock(mutex_);
    return serials_.contains(serial);
}

void AttachedDevices::RegisterAttach(const std::string& serial) {
    attached_devices_.insert(serial);
}

void AttachedDevices::RegisterDetach(const std::string& serial) {
    attached_devices_.erase(serial);
}

bool AttachedDevices::ShouldStartDetached(const Connection& c) {
    if (!c.SupportsDetach()) {
        return false;
    }
    static const bool should_start_detached =
            get_env("ADB_LIBUSB_START_DETACHED") == std::string("1");
    return should_start_detached && !attached_devices_.contains(c.Serial());
}

// The one AttachedDevices. Leaked on purpose, so that exit() does not run its destructor while
// another thread uses it.
class __unsafe TheAttachedDevices {
  public:
    __unsafe static AttachedDevices& get() {
        static AttachedDevices& devices = *new AttachedDevices();
        return devices;
    }
};

void register_attached_device(const std::string& serial) {
    TheAttachedDevices::get().RegisterAttach(serial);
}

void register_detached_device(const std::string& serial) {
    TheAttachedDevices::get().RegisterDetach(serial);
}

bool should_start_detached(const Connection& connection) {
    return TheAttachedDevices::get().ShouldStartDetached(connection);
}
