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

#include <android-base/thread_annotations.h>

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "safe_cxx.h"

struct IPv4Address {
    std::array<uint8_t, 4> bytes{};

    bool operator==(const IPv4Address& other) const = default;
};

struct IPv6Address {
    std::array<uint8_t, 16> bytes{};

    std::string to_string() const;

    // Allow the struct to be used in an unordered_set
    bool operator<(const IPv6Address& other) const { return bytes < other.bytes; }

    bool operator==(const IPv6Address& other) const = default;
};

struct IPv6AddressHash {
    std::size_t operator()(const IPv6Address& addr) const {
        std::string bytes;
        for (uint8_t b : addr.bytes) bytes.push_back(b);
        return std::hash<std::string>{}(bytes);
    }
};

struct ServiceInfo {
    ServiceInfo() = default;

    ServiceInfo(const std::string& in_instance, const std::string& in_service,
                const std::string& hostname, const std::optional<IPv4Address>& in_v4_address,
                const std::unordered_set<IPv6Address, IPv6AddressHash>& in_v6_addresses,
                const uint16_t in_port, const std::vector<std::vector<uint8_t>>& txt)
        : instance(in_instance),
          service(in_service),
          hostname(hostname),
          v4_address(in_v4_address),
          v6_addresses(in_v6_addresses),
          port(in_port),
          attributes(ParseTxt(txt)) {}

    std::string instance;
    std::string service;
    std::string hostname;
    std::optional<IPv4Address> v4_address;
    std::unordered_set<IPv6Address, IPv6AddressHash> v6_addresses;
    uint16_t port = 0;

    // Store keys/values from TXT resource record
    std::unordered_map<std::string, std::string> attributes;

    std::string v4_address_string() const;

    // Parse a key/value from a TXT record. Format expected is "key=value"
    static std::tuple<bool, std::string, std::string> ParseTxtKeyValue(const std::string& kv);
    static std::unordered_map<std::string, std::string> ParseTxt(
            const std::vector<std::vector<uint8_t>>& txt);
};

std::ostream& operator<<(std::ostream& os, const ServiceInfo& info);

enum ServiceInfoState {
    Created,
    Updated,
    Deleted,
};

namespace mdns {
// The services by name, with the lock. Everything goes in and out by value.
class ServiceTable {
  public:
    void Set(ServiceInfo service_info);
    // Returns whether anything changed.
    bool Update(ServiceInfo service_info);
    void Erase(std::string fq_name);
    std::optional<ServiceInfo> Find(std::string fq_name);
    std::vector<ServiceInfo> All();

  private:
    std::mutex mutex_;
    std::map<std::string, ServiceInfo> services_ GUARDED_BY(mutex_);
};

class DiscoveredServices {
  public:
    void ServiceCreated(const ServiceInfo& service_info);

    // Return true if the provided service_info resulted in an update
    // of the internal state of DiscoveredServices
    bool ServiceUpdated(const ServiceInfo& service_info);

    void ServiceDeleted(const ServiceInfo& service_info);
    std::optional<ServiceInfo> FindInstance(const std::string& service,
                                            const std::string& instance);
    // These call back on a copy of the services, with no lock held.
    void ForEachServiceNamed(const std::string& service,
                             const std::function<void(const ServiceInfo&)>& callback);
    void ForAllServices(const std::function<void(const ServiceInfo&)>& callback);

  private:
    ServiceTable services_;
};

// The one DiscoveredServices, a global that checked code may not name.
__unsafe void service_created(const ServiceInfo& info);
__unsafe bool service_updated(const ServiceInfo& info);
__unsafe void service_deleted(const ServiceInfo& info);
__unsafe std::optional<ServiceInfo> find_service(const std::string& service,
                                                 const std::string& instance);
__unsafe void for_all_services(const std::function<void(const ServiceInfo&)>& callback);
}  // namespace mdns