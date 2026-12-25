/*
 * Copyright (C) 2012 The Android Open Source Project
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

// Before boringssl: with its begin() and end() templates in scope, the checker takes those of Block
// for two unrelated ranges (PORT.md, gap 02).
#include "types.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/inotify.h>
#endif

#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <adb/crypto/rsa_2048_key.h>
#include <adb/crypto/x509_generator.h>
#include <adb/tls/adb_ca_list.h>
#include <adb/tls/tls_connection.h>
#include <android-base/errors.h>
#include <android-base/file.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/thread_annotations.h>
#include <crypto_utils/android_pubkey.h>
#include <openssl/base64.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include "adb.h"
#include "adb_auth.h"
#include "adb_io.h"
#include "adb_utils.h"
#include "transport.h"

typedef std::map<std::string, std::shared_ptr<RSA>> KeyMap;

// The loaded private keys by fingerprint. Leaked on purpose: the handshake threads use it.
class __unsafe Keys {
  public:
    __unsafe static std::mutex& mutex() {
        static auto& mutex = *new std::mutex();
        return mutex;
    }
    __unsafe static KeyMap& map() REQUIRES(mutex()) {
        static auto& map = *new KeyMap();
        return map;
    }
};

#if defined(__linux__)
static std::map<int, std::string>& g_monitored_paths = *new std::map<int, std::string>;
#endif

using namespace adb::crypto;
using namespace adb::tls;

// The functions that call boringssl or stdio are trusted: they take and own raw C pointers.
__unsafe static bool generate_key(const std::string& file) {
    DLOG(AUTH) << "generate_key(" << file << ")...";

    auto rsa_2048 = CreateRSA2048Key();
    if (!rsa_2048) {
        LOG(ERROR) << "Unable to create key";
        return false;
    }
    std::string pubkey;

    RSA* rsa = EVP_PKEY_get0_RSA(rsa_2048->GetEvpPkey());
    CHECK(rsa);

    if (!CalculatePublicKey(&pubkey, rsa)) {
        LOG(ERROR) << "failed to calculate public key";
        return false;
    }

    mode_t old_mask = umask(077);

    std::unique_ptr<FILE, decltype(&fclose)> f(nullptr, &fclose);
    f.reset(fopen(file.c_str(), "w"));
    if (!f) {
        PLOG(ERROR) << "Failed to open " << file;
        umask(old_mask);
        return false;
    }

    umask(old_mask);

    if (!PEM_write_PrivateKey(f.get(), rsa_2048->GetEvpPkey(), nullptr, nullptr, 0, nullptr,
                              nullptr)) {
        LOG(ERROR) << "Failed to write key";
        return false;
    }

    if (!android::base::WriteStringToFile(pubkey, file + ".pub")) {
        PLOG(ERROR) << "failed to write public key";
        return false;
    }

    return true;
}

__unsafe static std::string hash_key(const std::shared_ptr<RSA>& key) {
    unsigned char* pubkey = nullptr;
    int len = i2d_RSA_PUBKEY(key.get(), &pubkey);
    if (len < 0) {
        LOG(ERROR) << "failed to encode RSA public key";
        return std::string();
    }

    std::string result;
    result.resize(SHA256_DIGEST_LENGTH);
    SHA256(pubkey, len, reinterpret_cast<unsigned char*>(&result[0]));
    OPENSSL_free(pubkey);
    return result;
}

__unsafe static std::shared_ptr<RSA> ADB_NULLABLE read_key_file(const std::string& file) {
    std::unique_ptr<FILE, decltype(&fclose)> fp(fopen(file.c_str(), "r"), fclose);
    if (!fp) {
        PLOG(ERROR) << "Failed to open '" << file << "'";
        return nullptr;
    }

    RSA* key = RSA_new();
    if (!PEM_read_RSAPrivateKey(fp.get(), &key, nullptr, nullptr)) {
        LOG(ERROR) << "Failed to read key from '" << file << "'";
        ERR_print_errors_fp(stderr);
        RSA_free(key);
        return nullptr;
    }

    return std::shared_ptr<RSA>(key, RSA_free);
}

static bool load_key(const std::string& file) {
    std::shared_ptr<RSA> ADB_NULLABLE key = read_key_file(file);
    if (!key) {
        return false;
    }

    std::lock_guard<std::mutex> lock(Keys::mutex());
    KeyMap& keys = Keys::map();
    std::string fingerprint = hash_key(key);
    bool already_loaded = keys.contains(fingerprint);
    if (!already_loaded) {
        keys[fingerprint] = std::move(key);
    }
    DLOG(AUTH) << (already_loaded ? "ignored already-loaded" : "loaded new") << " key from '"
               << file << "' with fingerprint " << SHA256BitsToHexString(fingerprint);
    return true;
}

__unsafe static std::optional<std::vector<std::string>> list_directory(const std::string& path) {
    std::unique_ptr<DIR, decltype(&closedir)> dir(opendir(path.c_str()), closedir);
    if (!dir) return std::nullopt;
    std::vector<std::string> names;
    while (struct dirent* dent = readdir(dir.get())) {
        names.push_back(dent->d_name);
    }
    return names;
}

static bool load_keys(const std::string& path, bool allow_dir = true) {
    DLOG(AUTH) << "load_keys '" << path << "'...";

    std::optional<struct stat> st = stat_path(path);
    if (!st) {
        PLOG(ERROR) << "load_keys: failed to stat '" << path << "'";
        return false;
    }

    if (S_ISREG(st->st_mode)) {
        return load_key(path);
    }

    if (S_ISDIR(st->st_mode)) {
        if (!allow_dir) {
            // inotify isn't recursive. It would break expectations to load keys in nested
            // directories but not monitor them for new keys.
            LOG(WARNING) << "load_keys: refusing to recurse into directory '" << path << "'";
            return false;
        }

        std::optional<std::vector<std::string>> names = list_directory(path);
        if (!names) {
            PLOG(ERROR) << "load_keys: failed to open directory '" << path << "'";
            return false;
        }

        bool result = false;
        for (const std::string& name : *names) {

            // We can't use dent->d_type here because it's not available on Windows.
            if (name == "." || name == "..") {
                continue;
            }

            if (!android::base::EndsWith(name, ".adb_key")) {
                DLOG(AUTH) << "skipped non-adb_key '" << path << "/" << name << "'";
                continue;
            }

            result |= load_key((path + OS_PATH_SEPARATOR + name));
        }
        return result;
    }

    LOG(ERROR) << "load_keys: unexpected type for '" << path << "': 0x" << std::hex << st->st_mode;
    return false;
}

std::string adb_auth_get_userkey_path() {
    return adb_get_android_dir_path() + OS_PATH_SEPARATOR + "adbkey";
}

static bool load_userkey() {
    std::string path = adb_auth_get_userkey_path();
    if (path.empty()) {
        PLOG(ERROR) << "Error getting user key filename";
        return false;
    }

    if (!stat_path(path)) {
        DLOG(AUTH) << "User key '" << path << "' does not exist...";
        if (!generate_key(path)) {
            LOG(ERROR) << "Failed to generate new key";
            return false;
        }
    }

    return load_key(path);
}

static std::set<std::string> get_vendor_keys() {
    std::optional<std::string> adb_keys_path = get_env("ADB_VENDOR_KEYS");
    if (!adb_keys_path) {
        return std::set<std::string>();
    }

    std::set<std::string> result;
    for (const auto& path : android::base::Split(*adb_keys_path, ENV_PATH_SEPARATOR_STR)) {
        // Malformed env variable (e.g.: ':<PATH>') can result in split returning empty string.
        if (path.empty()) {
            continue;
        }
        result.emplace(path);
    }
    return result;
}

std::deque<std::shared_ptr<RSA>> adb_auth_get_private_keys() {
    std::deque<std::shared_ptr<RSA>> result;

    // Copy all the currently known keys.
    std::lock_guard<std::mutex> lock(Keys::mutex());
    for (const auto& it : Keys::map()) {
        result.push_back(it.second);
    }

    // Add a sentinel to the list. Our caller uses this to mean "out of private keys,
    // but try using the public key" (the empty deque could otherwise mean this _or_
    // that this function hasn't been called yet to request the keys).
    result.push_back(nullptr);

    return result;
}

__unsafe static std::string adb_auth_sign(const std::shared_ptr<RSA>& key,
                                          std::span<const char> token) {
    if (token.size() != TOKEN_SIZE) {
        LOG(WARNING) << "Unexpected token size=" << token.size();
        return std::string();
    }

    std::string result;
    result.resize(MAX_PAYLOAD);

    unsigned int len;
    if (!RSA_sign(NID_sha1, reinterpret_cast<const uint8_t*>(token.data()), token.size(),
                  reinterpret_cast<uint8_t*>(&result[0]), &len, key.get())) {
        return std::string();
    }

    result.resize(len);

    DLOG(AUTH) << "adb_auth_sign len=" << len;
    return result;
}

__unsafe static bool pubkey_from_privkey(std::string* out, const std::string& path) {
    std::shared_ptr<RSA> privkey = read_key_file(path);
    if (!privkey) {
        return false;
    }
    return CalculatePublicKey(out, privkey.get());
}

bssl::UniquePtr<EVP_PKEY> adb_auth_get_user_privkey() {
    std::string path = adb_auth_get_userkey_path();
    if (path.empty()) {
        PLOG(ERROR) << "Error getting user key filename";
        return nullptr;
    }

    std::shared_ptr<RSA> rsa_privkey = read_key_file(path);
    if (!rsa_privkey) {
        return nullptr;
    }

    bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new());
    if (!pkey) {
        LOG(ERROR) << "Failed to allocate key";
        return nullptr;
    }

    EVP_PKEY_set1_RSA(pkey.get(), rsa_privkey.get());
    return pkey;
}

std::string adb_auth_get_userkey() {
    std::string path = adb_auth_get_userkey_path();
    if (path.empty()) {
        PLOG(ERROR) << "Error getting user key filename";
        return "";
    }

    std::string result;
    if (!pubkey_from_privkey(out_param(result), path)) {
        return "";
    }
    return result;
}

int adb_auth_keygen(const std::string& filename) {
    return !generate_key(filename);
}

int adb_auth_pubkey(const std::string& filename) {
    std::string pubkey;
    if (!pubkey_from_privkey(out_param(pubkey), filename)) {
        return 1;
    }
    fprintf(stdout, "%s\n", pubkey.c_str());
    return 0;
}

#if defined(__linux__)
static void adb_auth_inotify_update(int fd, unsigned fd_event, void*) {
    DLOG(AUTH) << "adb_auth_inotify_update called";
    if (!(fd_event & FDE_READ)) {
        return;
    }

    char buf[sizeof(struct inotify_event) + NAME_MAX + 1];
    while (true) {
        ssize_t rc = TEMP_FAILURE_RETRY(unix_read(fd, buf, sizeof(buf)));
        if (rc == -1) {
            if (errno == EAGAIN) {
                DLOG(AUTH) << "done reading inotify fd";
                break;
            }
            PLOG(FATAL) << "read of inotify event failed";
        }

        // The read potentially returned multiple events.
        char* start = buf;
        char* end = buf + rc;

        while (start < end) {
            inotify_event* event = reinterpret_cast<inotify_event*>(start);
            auto root_it = g_monitored_paths.find(event->wd);
            if (root_it == g_monitored_paths.end()) {
                LOG(FATAL) << "observed inotify event for unmonitored path, wd = " << event->wd;
            }

            std::string path = root_it->second;
            if (event->len > 0) {
                path += '/';
                path += event->name;
            }

            if (event->mask & (IN_CREATE | IN_MOVED_TO)) {
                if (event->mask & IN_ISDIR) {
                    DLOG(AUTH) << "ignoring new directory at '" << path << "'";
                } else {
                    DLOG(AUTH) << "observed new file at '" << path << "'";
                    load_keys(path, false);
                }
            } else {
                LOG(WARNING) << "unmonitored event for " << path << ": 0x" << std::hex
                             << event->mask;
            }

            start += sizeof(struct inotify_event) + event->len;
        }
    }
}

static void adb_auth_inotify_init(const std::set<std::string>& paths) {
    DLOG(AUTH) << "adb_auth_inotify_init...";

    int infd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (infd < 0) {
        PLOG(ERROR) << "failed to create inotify fd";
        return;
    }

    for (const std::string& path : paths) {
        int wd = inotify_add_watch(infd, path.c_str(), IN_CREATE | IN_MOVED_TO);
        if (wd < 0) {
            PLOG(ERROR) << "failed to inotify_add_watch on path '" << path << "'";
            continue;
        }

        g_monitored_paths[wd] = path;
        DLOG(AUTH) << "watch descriptor " << wd << " registered for '" << path << "'";
    }

    fdevent* event = fdevent_create(infd, adb_auth_inotify_update, nullptr);
    fdevent_add(event, FDE_READ);
}
#endif

void adb_auth_init() {
    DLOG(AUTH) << "adb_auth_init...";

    if (!load_userkey()) {
        LOG(ERROR) << "Failed to load (or generate) user key";
        return;
    }

    const auto& key_paths = get_vendor_keys();

#if defined(__linux__)
    adb_auth_inotify_init(key_paths);
#endif

    for (const std::string& path : key_paths) {
        load_keys(path);
    }
}

static void send_auth_publickey(atransport* t) {
    DLOG(AUTH) << "Calling send_auth_publickey";

    std::string key = adb_auth_get_userkey();
    if (key.empty()) {
        LOG(WARNING) << "Failed to get user public key";
        return;
    }

    if (key.size() >= MAX_PAYLOAD_V1) {
        LOG(WARNING) << "User public key too large " << key.size() << " bytes";
        return;
    }

    apacket* p = get_apacket();
    p->msg.command = A_AUTH;
    p->msg.arg0 = ADB_AUTH_RSAPUBLICKEY;

    // adbd expects a null-terminated string.
    key.push_back('\0');
    p->payload.assign(key);
    p->msg.data_length = p->payload.size();
    send_packet(p, t);
}

void send_auth_response(std::span<const char> token, atransport* t) {
    std::shared_ptr<RSA> key = t->NextKey();
    if (key == nullptr) {
        // No more private keys to try, send the public key.
        t->SetConnectionState(kCsUnauthorized);
        t->SetConnectionEstablished(true);
        send_auth_publickey(t);
        return;
    }

    DLOG(AUTH) << "Calling send_auth_response";
    apacket* p = get_apacket();

    std::string result = adb_auth_sign(key, token);
    if (result.empty()) {
        LOG(WARNING) << "Error signing the token";
        put_apacket(p);
        return;
    }

    p->msg.command = A_AUTH;
    p->msg.arg0 = ADB_AUTH_SIGNATURE;
    p->payload.assign(result);
    p->msg.data_length = p->payload.size();
    send_packet(p, t);
}

// Trusted: boringssl takes a non-const key, and only reads it.
__unsafe static bool do_tls_handshake(const std::shared_ptr<Connection>& connection,
                                       const std::shared_ptr<RSA>& key) {
    return connection->DoTlsHandshake(key.get());
}

static void run_tls_handshake(const std::shared_ptr<RSA>& key,
                              const std::shared_ptr<Connection>& connection, TransportId id) {
    DLOG(AUTH) << "Attempting to TLS handshake";
    if (do_tls_handshake(connection, key)) {
        DLOG(AUTH) << "Handshake succeeded. Waiting for CNXN packet...";
        return;
    }
    DLOG(AUTH) << "Handshake failed. Kicking transport";
    // Look the transport up on the fdevent thread, where it cannot be deleted under us.
    fdevent_run_on_looper([id]() {
        std::string error;
        atransport* t = acquire_one_transport(kTransportAny, nullptr, id, nullptr, out_param(error),
                                              true);
        if (t) t->Kick();
    });
}

// Trusted: a detached thread. It owns its arguments and uses no other state of the caller.
__unsafe static void start_tls_handshake(std::shared_ptr<RSA> key,
                                         std::shared_ptr<Connection> connection, TransportId id) {
    std::thread(run_tls_handshake, std::move(key), std::move(connection), id).detach();
}

void adb_auth_tls_handshake(atransport* t) {
    // Runs on the fdevent thread. The handshake thread must not touch |t|: the fdevent thread
    // may delete it meanwhile (a kick, then transport_destroy). It gets the key, the connection
    // (kept alive by the shared_ptr) and the transport's id instead.
    std::shared_ptr<RSA> key = t->Key();
    if (key == nullptr) {
        // Can happen if !auth_required
        DLOG(AUTH) << "t->auth_key not set before handshake";
        key = t->NextKey();
        CHECK(key);
    }
    std::shared_ptr<Connection> connection = t->connection();
    TransportId id = t->id;

    start_tls_handshake(std::move(key), std::move(connection), id);
}

// Callback given to SSL_set_cert_cb to select a certificate when server requests
// for a certificate. This is where the server will give us a CA-issuer list, and
// figure out if the server knows any of our public keys. We currently always return
// 1 here to indicate success, since we always try a key here (in the case of no auth).
// See https://commondatastorage.googleapis.com/chromium-boringssl-docs/ssl.h.html#SSL_set_cert_cb
// for more details.
int adb_tls_set_certificate(SSL* ssl) {
    DLOG(AUTH) << __func__;

    const STACK_OF(X509_NAME)* ca_list = SSL_get_client_CA_list(ssl);
    if (ca_list == nullptr) {
        // Either the device doesn't know any keys, or !auth_required.
        // So let's just try with the default certificate and see what happens.
        DLOG(AUTH) << "No client CA list. Trying with default certificate.";
        return 1;
    }

    const size_t num_cas = sk_X509_NAME_num(ca_list);
    for (size_t i = 0; i < num_cas; ++i) {
        auto* x509_name = sk_X509_NAME_value(ca_list, i);
        auto adbFingerprint = ParseEncodedKeyFromCAIssuer(x509_name);
        if (!adbFingerprint.has_value()) {
            // This could be a real CA issuer. Unfortunately, we don't support
            // it ATM.
            continue;
        }

        DLOG(AUTH) << "Checking for fingerprint match [" << *adbFingerprint << "]";
        auto encoded_key = SHA256HexStringToBits(*adbFingerprint);
        if (!encoded_key.has_value()) {
            continue;
        }
        // Check against our list of encoded keys for a match
        std::lock_guard<std::mutex> lock(Keys::mutex());
        const KeyMap& keys = Keys::map();
        auto rsa_priv_key = keys.find(*encoded_key);
        if (rsa_priv_key != keys.end()) {
            DLOG(AUTH) << "Got SHA256 match on a key";
            bssl::UniquePtr<EVP_PKEY> evp_pkey(EVP_PKEY_new());
            CHECK(EVP_PKEY_set1_RSA(evp_pkey.get(), rsa_priv_key->second.get()));
            auto x509 = GenerateX509Certificate(evp_pkey.get());
            auto x509_str = X509ToPEMString(x509.get());
            auto evp_str = Key::ToPEMString(evp_pkey.get());
            TlsConnection::SetCertAndKey(ssl, x509_str, evp_str);
            return 1;
        } else {
            DLOG(AUTH) << "No match for [" << *adbFingerprint << "]";
        }
    }

    // Let's just try with the default certificate anyways, because daemon might
    // not require auth, even though it has a list of keys.
    return 1;
}
