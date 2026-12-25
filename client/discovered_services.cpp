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

#include "sysdeps.h"
#include "discovered_services.h"

#include "adb_trace.h"

#include <android-base/stringprintf.h>

std::string IPv6Address::to_string() const {
    std::string result;
    result.reserve(39);

    for (size_t i = 0; i < 16; i += 2) {
        uint16_t word = (static_cast<uint16_t>(bytes[i]) << 8) | bytes[i + 1];
        result += android::base::StringPrintf("%x", word);

        if (i < 14) {
            result += ":";
        }
    }
    return result;
}

std::string ServiceInfo::v4_address_string() const {
    if (!v4_address.has_value()) {
        return "";
    }
    const std::array<uint8_t, 4> b = v4_address->bytes;
    return android::base::StringPrintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]);
}

std::ostream& operator<<(std::ostream& os, const ServiceInfo& info) {
    os << info.instance << "." << info.service << ":" << info.port << "";
    return os;
}

// Parse a key/value from a TXT record. Format expected is "key=value"
std::tuple<bool, std::string, std::string> ServiceInfo::ParseTxtKeyValue(const std::string& kv) {
    const size_t split = kv.find('=');
    if (split == kv.npos) {
        return {false, std::string(), std::string()};
    }
    std::string key = kv.substr(0, split);
    std::string value = kv.substr(split + 1);

    if (key.empty()) {
        return {false, key, value};
    }
    return {true, key, value};
}

std::unordered_map<std::string, std::string> ServiceInfo::ParseTxt(
        const std::vector<std::vector<uint8_t>>& txt) {
    std::unordered_map<std::string, std::string> kv;
    for (auto& in_kv : txt) {
        std::string skv = std::string(in_kv.begin(), in_kv.end());
        auto [valid, key, value] = ParseTxtKeyValue(skv);
        if (!valid) {
            DLOG(MDNS) << "Bad TXT value '" << skv << "'";
            continue;
        }
        kv[key] = value;
    }
    return kv;
}

namespace mdns {
static std::string fq_name(const ServiceInfo& si) {
    return si.instance + "." + si.service;
}

void ServiceTable::Set(ServiceInfo service_info) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string key = fq_name(service_info);
    services_[key] = std::move(service_info);
}

bool ServiceTable::Update(ServiceInfo service_info) {
    std::lock_guard<std::mutex> lock(mutex_);

    const std::string key = fq_name(service_info);
    if (!services_.contains(key)) {
        services_[key] = std::move(service_info);
        return true;
    }

    ServiceInfo current_service = services_[key];
    bool updated = false;

    if (service_info.v4_address.has_value() &&
        service_info.v4_address != current_service.v4_address) {
        current_service.v4_address = service_info.v4_address;
        updated = true;
    }

    for (const IPv6Address& new_address : service_info.v6_addresses) {
        if (current_service.v6_addresses.insert(new_address).second) {
            updated = true;
        }
    }

    if (service_info.port != current_service.port) {
        current_service.port = service_info.port;
        updated = true;
    }

    if (service_info.attributes != current_service.attributes) {
        current_service.attributes = std::move(service_info.attributes);
        updated = true;
    }

    if (updated) {
        services_[key] = std::move(current_service);
    }
    return updated;
}

void ServiceTable::Erase(std::string fq_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    services_.erase(fq_name);
}

std::optional<ServiceInfo> ServiceTable::Find(std::string fq_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!services_.contains(fq_name)) {
        return std::nullopt;
    }
    return services_[fq_name];
}

std::vector<ServiceInfo> ServiceTable::All() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ServiceInfo> all;
    for (const auto& [_, value] : services_) {
        all.push_back(value);
    }
    return all;
}

void DiscoveredServices::ServiceCreated(const ServiceInfo& service_info) {
    DLOG(MDNS) << "Service created " << service_info;
    services_.Set(service_info);
}

bool DiscoveredServices::ServiceUpdated(const ServiceInfo& service_info) {
    const bool updated = services_.Update(service_info);
    if (updated) {
        DLOG(MDNS) << "Service update " << service_info;
    }
    return updated;
}

void DiscoveredServices::ServiceDeleted(const ServiceInfo& service_info) {
    DLOG(MDNS) << "Service deleted " << service_info;
    services_.Erase(fq_name(service_info));
}

std::optional<ServiceInfo> DiscoveredServices::FindInstance(const std::string& service,
                                                            const std::string& instance) {
    return services_.Find(instance + "." + service);
}

void DiscoveredServices::ForEachServiceNamed(
        const std::string& service_name, const std::function<void(const ServiceInfo&)>& callback) {
    for (const ServiceInfo& service : services_.All()) {
        if (service.service == service_name) {
            callback(service);
        }
    }
}

void DiscoveredServices::ForAllServices(const std::function<void(const ServiceInfo&)>& callback) {
    for (const ServiceInfo& service : services_.All()) {
        callback(service);
    }
}

// The one DiscoveredServices. Leaked on purpose, so that exit() does not run its destructor while
// the mdns thread uses it.
class __unsafe TheDiscoveredServices {
  public:
    __unsafe static DiscoveredServices& get() {
        static DiscoveredServices& services = *new DiscoveredServices();
        return services;
    }
};

void service_created
(const ServiceInfo& info) {
    TheDiscoveredServices::get().ServiceCreated(info);
}
bool service_updated(const ServiceInfo& info) {
    return TheDiscoveredServices::get().ServiceUpdated(info);
}
void service_deleted(const ServiceInfo& info) {
    TheDiscoveredServices::get().ServiceDeleted(info);
}
std::optional<ServiceInfo> find_service(const std::string& service, const std::string& instance) {
    return TheDiscoveredServices::get().FindInstance(service, instance);
}
void for_all_services(const std::function<void(const ServiceInfo&)>& callback) {
    TheDiscoveredServices::get().ForAllServices(callback);
}
}  // namespace mdns
