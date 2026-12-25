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

#pragma once

#include <memory>
#include <mutex>
#include <set>
#include <string>

#include "transport.h"

// Serial numbers of all devices which have been attached. Entries are removed when a device is
// detached.
class SerialSet {
  public:
    void insert(std::string serial);
    void erase(std::string serial);
    bool contains(std::string serial);

  private:
    std::mutex mutex_;
    std::set<std::string> serials_ GUARDED_BY(mutex_);
};

// If an adb server uses ADB_LIBUSB_START_DETACHED, all devices started detached. But we need a way
// to tell if this setting should be overridden when a device is attached and then intentionally
// disconnected and then reconnected (which can happen via `adb reboot` or `adb root/unroot`).
class AttachedDevices {
  public:
    void RegisterAttach(const std::string& serial);

    void RegisterDetach(const std::string& serial);

    bool ShouldStartDetached(const Connection& connection);

  private:
    SerialSet attached_devices_;
};

// The one AttachedDevices, which is a global that checked code may not name. It has its own lock.
__unsafe void register_attached_device(const std::string& serial);
__unsafe void register_detached_device(const std::string& serial);
__unsafe bool should_start_detached(const Connection& connection);
