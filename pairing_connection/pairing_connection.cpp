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

#include "adb/pairing/pairing_connection.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

#include <atomic>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <vector>

#include <adb/pairing/pairing_auth.h>
#include <adb/tls/tls_connection.h>
#include <android-base/logging.h>
#include <android-base/unique_fd.h>

#include "pairing.pb.h"
#include "pairing_header.h"

// A protobuf built with abseil (Homebrew's) includes absl/log/log.h from pairing.pb.h, and its
// LOG replaces libbase's: this file's errors then go to absl's stderr sink instead of the adb log.
#undef LOG
#define LOG(severity) LOGGING_PREAMBLE(severity) && LOG_STREAM(severity)

#ifndef __SAFE_CXX__
#define __unsafe
#endif

using namespace adb;
using TlsError = tls::TlsConnection::TlsError;
namespace header = adb::pairing_header;

namespace {

using Bytes = std::vector<uint8_t>;

const uint32_t kMaxPayloadSize = kMaxPeerInfoSize * 2;
constexpr size_t kExportedKeySize = 64;

/************ Trusted wrappers over C APIs, fds and raw buffers ****************/

__unsafe Bytes copy_bytes(const uint8_t* p, size_t n) {
    return Bytes(p, p + n);
}

__unsafe Bytes peer_info_bytes(const PeerInfo& info) {
    const auto* p = reinterpret_cast<const uint8_t*>(&info);
    return Bytes(p, p + sizeof(info));
}

__unsafe bool packet_type_valid(uint8_t type) {
    return adb::proto::PairingPacket::Type_IsValid(type);
}

// The pairing socket. The ctx and its worker share it, so the number stays allocated until both
// are done with it: the worker and its TLS connection use it, the ctx shuts it down to wake them.
class Sock {
  public:
    __unsafe explicit Sock(int fd) : fd_(fd) {}
    __unsafe ~Sock() { android::base::unique_fd close_it(fd_); }
    Sock(const Sock&) = delete;
    Sock& operator=(const Sock&) = delete;

    int number() const { return fd_; }

    // Wakes a thread blocked in read() or write() on it; close() does not on Linux.
    __unsafe void Shutdown() const {
#if defined(_WIN32)
        ::shutdown(fd_, SD_BOTH);
#else
        ::shutdown(fd_, SHUT_RDWR);
#endif
    }

  private:
    int fd_ = -1;
};

// The result callback and its argument, kept as integers so the worker owns them outright.
class Sink {
  public:
    __unsafe Sink(pairing_result_cb cb, void* opaque)
        : cb_(reinterpret_cast<uintptr_t>(cb)), opaque_(reinterpret_cast<uintptr_t>(opaque)) {}

    // |info| is a PeerInfo's bytes, or nothing on failure.
    __unsafe void Notify(const std::optional<Bytes>& info, int fd) const {
        auto cb = reinterpret_cast<pairing_result_cb>(cb_);
        void* opaque = reinterpret_cast<void*>(opaque_);
        if (!info) {
            cb(nullptr, fd, opaque);
            return;
        }
        CHECK_EQ(info->size(), sizeof(PeerInfo));
        PeerInfo p;
        ::memcpy(&p, info->data(), sizeof(p));
        cb(&p, fd, opaque);
    }

  private:
    uintptr_t cb_ = 0;
    uintptr_t opaque_ = 0;
};

class __unsafe TlsChannel {
  public:
    __unsafe TlsChannel(bool server, Bytes cert, Bytes key, std::shared_ptr<const Sock> sock)
        : sock_(std::move(sock)),
          tls_(tls::TlsConnection::Create(
                  server ? tls::TlsConnection::Role::Server : tls::TlsConnection::Role::Client,
                  std::string_view(reinterpret_cast<const char*>(cert.data()), cert.size()),
                  std::string_view(reinterpret_cast<const char*>(key.data()), key.size()),
                  android::base::borrowed_fd(sock_->number()))) {}

    __unsafe bool ok() const { return tls_ != nullptr; }

    __unsafe bool Handshake() const {
        // Allow any peer certificate
        tls_->SetCertVerifyCallback([](X509_STORE_CTX*) { return 1; });
        // SSL doesn't seem to behave correctly with fdevents so just do a blocking
        // read for the pairing data.
        return tls_->DoHandshake() == TlsError::Success;
    }

    __unsafe Bytes ExportKeyingMaterial(size_t size) const {
        return tls_->ExportKeyingMaterial(size);
    }

    __unsafe bool WriteFully(std::span<const uint8_t> data) const {
        return tls_->WriteFully(
                std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
    }

    // Empty on failure.
    __unsafe Bytes ReadFully(size_t size) const { return tls_->ReadFully(size); }

  private:
    // Declared first: the TLS connection uses its number until it is destroyed.
    std::shared_ptr<const Sock> sock_;
    std::unique_ptr<tls::TlsConnection> tls_;
};

class __unsafe PairingAuth {
  public:
    __unsafe PairingAuth(bool server, Bytes pswd)
        : auth_(server ? pairing_auth_server_new(pswd.data(), pswd.size())
                       : pairing_auth_client_new(pswd.data(), pswd.size())) {}
    __unsafe ~PairingAuth() { pairing_auth_destroy(auth_); }
    PairingAuth(const PairingAuth&) = delete;
    PairingAuth& operator=(const PairingAuth&) = delete;
    PairingAuth(PairingAuth&&) = delete;
    PairingAuth& operator=(PairingAuth&&) = delete;

    __unsafe Bytes Spake2Msg() const {
        Bytes msg(pairing_auth_msg_size(auth_));
        pairing_auth_get_spake2_msg(auth_, msg.data());
        return msg;
    }

    // |their_msg| must not be empty.
    __unsafe bool InitCipher(const Bytes& their_msg) const {
        return pairing_auth_init_cipher(auth_, their_msg.data(), their_msg.size());
    }

    __unsafe std::optional<Bytes> Encrypt(const Bytes& in) const {
        Bytes out(pairing_auth_safe_encrypted_size(auth_, in.size()));
        CHECK(!out.empty());
        size_t outsize;
        if (!pairing_auth_encrypt(auth_, in.data(), in.size(), out.data(), &outsize)) {
            return std::nullopt;
        }
        out.resize(outsize);
        return out;
    }

    // |in| must not be empty. 0 means the payload cannot be decrypted.
    __unsafe size_t SafeDecryptedSize(const Bytes& in) const {
        return pairing_auth_safe_decrypted_size(auth_, in.data(), in.size());
    }

    // |out_size| is SafeDecryptedSize(in), not 0: pairing_auth_decrypt writes that much.
    __unsafe std::optional<Bytes> Decrypt(const Bytes& in, size_t out_size) const {
        Bytes out(out_size);
        size_t outsize;
        if (!pairing_auth_decrypt(auth_, in.data(), in.size(), out.data(), &outsize)) {
            return std::nullopt;
        }
        out.resize(outsize);
        return out;
    }

  private:
    PairingAuthCtx* auth_;
};

/************ The pairing protocol, run on the worker thread ****************/

// Owns everything the worker uses; it is moved into the thread.
class PairingWorker {
  public:
    PairingWorker(bool server, Bytes pswd, Bytes peer_info, Bytes cert, Bytes priv_key, Sink sink,
                  int fd)
        : server_(server),
          pswd_(std::move(pswd)),
          peer_info_(std::move(peer_info)),
          cert_(std::move(cert)),
          priv_key_(std::move(priv_key)),
          sink_(sink),
          sock_(std::make_shared<const Sock>(fd)) {}

    const std::shared_ptr<const Sock>& socket() const { return sock_; }

    void Run();

  private:
    bool server_ = false;
    Bytes pswd_;
    Bytes peer_info_;
    Bytes cert_;
    Bytes priv_key_;
    Sink sink_;
    std::shared_ptr<const Sock> sock_;
};

bool CheckHeaderType(adb::proto::PairingPacket::Type expected_type, uint8_t actual) {
    uint8_t expected = static_cast<uint8_t>(expected_type);
    if (actual != expected) {
        LOG(ERROR) << "Unexpected header type (expected=" << static_cast<uint32_t>(expected)
                   << " actual=" << static_cast<uint32_t>(actual) << ")";
        return false;
    }
    return true;
}

header::Header CreateHeader(adb::proto::PairingPacket::Type type, uint32_t payload_size) {
    header::Header h;
    h.version = header::kCurrentVersion;
    h.type = static_cast<uint8_t>(type);
    h.payload = payload_size;
    return h;
}

bool WriteHeader(const TlsChannel& tls, const header::Header& h, std::span<const uint8_t> payload) {
    if (!tls.WriteFully(header::Encode(h)) || !tls.WriteFully(payload)) {
        LOG(ERROR) << "Failed to write out PairingPacketHeader";
        return false;
    }
    return true;
}

std::optional<header::Header> ReadHeader(const TlsChannel& tls) {
    Bytes data = tls.ReadFully(header::kSize);
    header::Header h;
    switch (header::Parse(data, kMaxPayloadSize, packet_type_valid, h)) {
        case header::Error::kNone:
            return h;
        case header::Error::kShort:
            return std::nullopt;
        case header::Error::kVersion:
            LOG(ERROR) << "PairingPacketHeader version mismatch (us=" << header::kCurrentVersion
                       << " them=" << h.version << ")";
            return std::nullopt;
        case header::Error::kType:
            LOG(ERROR) << "Unknown PairingPacket type=" << static_cast<uint32_t>(data[1]);
            return std::nullopt;
        case header::Error::kPayload:
            LOG(ERROR) << "header payload not within a safe payload size (size=" << h.payload
                       << ")";
            return std::nullopt;
    }
    return std::nullopt;
}

bool DoExchangeMsgs(const TlsChannel& tls, const PairingAuth& auth) {
    Bytes msg = auth.Spake2Msg();
    header::Header h =
            CreateHeader(adb::proto::PairingPacket::SPAKE2_MSG, static_cast<uint32_t>(msg.size()));

    // Write our SPAKE2 msg
    if (!WriteHeader(tls, h, msg)) {
        LOG(ERROR) << "Failed to write SPAKE2 msg.";
        return false;
    }

    // Read the peer's SPAKE2 msg header
    std::optional<header::Header> theirs = ReadHeader(tls);
    if (!theirs) {
        LOG(ERROR) << "Invalid PairingPacketHeader.";
        return false;
    }
    if (!CheckHeaderType(adb::proto::PairingPacket::SPAKE2_MSG, theirs->type)) {
        return false;
    }

    // Read the SPAKE2 msg payload and initialize the cipher for
    // encrypting the PeerInfo and certificate.
    Bytes their_msg = tls.ReadFully(theirs->payload);
    if (their_msg.empty() || !auth.InitCipher(their_msg)) {
        LOG(ERROR) << "Unable to initialize pairing cipher [their_msg.size=" << their_msg.size()
                   << "]";
        return false;
    }

    return true;
}

std::optional<Bytes> DoExchangePeerInfo(const TlsChannel& tls, const PairingAuth& auth,
                                        const Bytes& peer_info) {
    // Encrypt PeerInfo
    std::optional<Bytes> outbuf = auth.Encrypt(peer_info);
    if (!outbuf) {
        LOG(ERROR) << "Failed to encrypt peer info";
        return std::nullopt;
    }

    // Write out the packet header
    header::Header out_header = CreateHeader(adb::proto::PairingPacket::PEER_INFO,
                                             static_cast<uint32_t>(outbuf->size()));
    if (!tls.WriteFully(header::Encode(out_header))) {
        LOG(ERROR) << "Unable to write PairingPacketHeader";
        return std::nullopt;
    }

    // Write out the encrypted payload
    if (!tls.WriteFully(*outbuf)) {
        LOG(ERROR) << "Unable to write encrypted peer info";
        return std::nullopt;
    }

    // Read in the peer's packet header
    std::optional<header::Header> theirs = ReadHeader(tls);
    if (!theirs) {
        LOG(ERROR) << "Invalid PairingPacketHeader.";
        return std::nullopt;
    }

    if (!CheckHeaderType(adb::proto::PairingPacket::PEER_INFO, theirs->type)) {
        return std::nullopt;
    }

    // Read in the encrypted peer certificate
    Bytes buf = tls.ReadFully(theirs->payload);
    if (buf.empty()) {
        return std::nullopt;
    }

    // Try to decrypt the certificate
    size_t decrypted_size = auth.SafeDecryptedSize(buf);
    if (decrypted_size == 0) {
        LOG(ERROR) << "Unsupported payload while decrypting peer info.";
        return std::nullopt;
    }

    std::optional<Bytes> info = auth.Decrypt(buf, decrypted_size);
    if (!info) {
        LOG(ERROR) << "Failed to decrypt";
        return std::nullopt;
    }

    // The decrypted message should contain the PeerInfo.
    if (info->size() != sizeof(PeerInfo)) {
        LOG(ERROR) << "Got size=" << info->size() << "PeerInfo.size=" << sizeof(PeerInfo);
        return std::nullopt;
    }

    // Both users read PeerInfo.data as a C string (pairing_server.cpp's std::string(data),
    // adb_wifi.cpp's device_guid), so one without a NUL would be read past its end.
    bool has_nul = false;
    for (size_t i = 1; i < info->size(); ++i) {
        if ((*info)[i] == 0) {
            has_nul = true;
            break;
        }
    }
    if (!has_nul) {
        LOG(ERROR) << "PeerInfo data is not NUL-terminated";
        return std::nullopt;
    }

    return info;
}

void PairingWorker::Run() {
    // Setup the secure transport
    int fd = sock_->number();
    std::optional<Bytes> result;
    {
        TlsChannel tls(server_, cert_, priv_key_, sock_);
        if (!tls.ok()) {
            LOG(ERROR) << "Unable to start TlsConnection. Unable to pair fd=" << fd;
            sink_.Notify(std::nullopt, fd);
            return;
        }
        if (!tls.Handshake()) {
            LOG(ERROR) << "Failed to handshake with the peer fd=" << fd;
            sink_.Notify(std::nullopt, fd);
            return;
        }

        // To ensure the connection is not stolen while we do the PAKE, append the
        // exported key material from the tls connection to the password.
        Bytes exported_key_material = tls.ExportKeyingMaterial(kExportedKeySize);
        if (exported_key_material.empty()) {
            LOG(ERROR) << "Failed to export key material";
            sink_.Notify(std::nullopt, fd);
            return;
        }
        for (uint8_t b : exported_key_material) {
            pswd_.push_back(b);
        }
        PairingAuth auth(server_, pswd_);

        if (!DoExchangeMsgs(tls, auth)) {
            sink_.Notify(std::nullopt, fd);
            return;
        }
        result = DoExchangePeerInfo(tls, auth, peer_info_);
        sink_.Notify(result, fd);
    }
}

}  // namespace

/************ PairingConnectionCtx ****************/

// PairingConnectionCtx encapsulates the protocol to authenticate two peers with
// each other. This class will open the tcp sockets and handle the pairing
// process. On completion, both sides will have each other's public key
// (certificate) if successful, otherwise, the pairing failed. The tcp port
// number is hardcoded (see pairing_connection.cpp).
//
// Each PairingConnectionCtx instance represents a different device trying to
// pair. So for the device, we can have multiple PairingConnectionCtxs while the
// host may have only one (unless host has a PairingServer).
//
// See pairing_connection_test.cpp for example usage.
//
struct PairingConnectionCtx {
  public:
    using Data = std::vector<uint8_t>;
    enum class Role {
        Client,
        Server,
    };

    explicit PairingConnectionCtx(Role role, const Data& pswd, const Data& peer_info,
                                  const Data& certificate, const Data& priv_key);
    virtual ~PairingConnectionCtx();

    // Starts the pairing connection on a separate thread.
    // Upon completion, if the pairing was successful,
    // |sink| will be called with the peer information and certificate.
    // Otherwise, |sink| will be called with empty data. |fd| should already
    // be opened. PairingConnectionCtx will take ownership of the |fd| if this
    // returns true.
    //
    // Pairing is successful if both server/client uses the same non-empty
    // |pswd|, and they are able to exchange the information. |pswd| and
    // |certificate| must be non-empty. Start() can only be called once in the
    // lifetime of this object.
    //
    // Returns true if the thread was successfully started, false otherwise.
    bool Start(int fd, Sink sink);

  private:
    Role role_ = Role::Client;
    Data pswd_;
    Data peer_info_;
    Data cert_;
    Data priv_key_;

    std::atomic<bool> started_{false};
    std::shared_ptr<const Sock> _Nullable sock_;
    std::jthread thread_;
};  // PairingConnectionCtx

PairingConnectionCtx::PairingConnectionCtx(Role role, const Data& pswd, const Data& peer_info,
                                           const Data& cert, const Data& priv_key)
    : role_(role), pswd_(pswd), peer_info_(peer_info), cert_(cert), priv_key_(priv_key) {
    CHECK(!pswd_.empty() && !cert_.empty() && !priv_key_.empty());
}

PairingConnectionCtx::~PairingConnectionCtx() {
    // Wake the worker with shutdown(), not close(): the worker and its TlsConnection keep using
    // the fd number, which close() would free for the next accept() to reuse, and on Linux
    // close() does not wake a thread blocked in read() on it. The fd closes when the last of
    // sock_ and the worker's copy goes, after the join.
    if (sock_) {
        sock_->Shutdown();
    }
    if (thread_.joinable()) {
        thread_.join();
    }
}

bool PairingConnectionCtx::Start(int fd, Sink sink) {
    if (fd < 0) {
        return false;
    }

    // Claim the one start before taking the fd: a second Start() must not close the fd a running
    // worker uses, and on false the caller still owns |fd| (pairing_server.cpp closes it).
    bool expected = false;
    if (!started_.compare_exchange_strong(expected, true)) {
        return false;
    }

    // Start() runs once, so the worker takes the inputs.
    PairingWorker worker(role_ == Role::Server, std::move(pswd_), std::move(peer_info_),
                         std::move(cert_), std::move(priv_key_), sink, fd);
    sock_ = worker.socket();
    thread_ = std::jthread([w = std::move(worker)]() mutable { w.Run(); });
    return true;
}

/************ C API ****************/

// The C entry points. A class only because an __unsafe free function may not return a fresh
// pointer (PORT.md sockets finding 12).
class __unsafe PairingCApi{
    public : __unsafe static PairingConnectionCtx *
    CreateConnection(PairingConnectionCtx::Role role, const uint8_t* pswd, size_t pswd_len,
                     const PeerInfo* peer_info, const uint8_t* x509_cert_pem, size_t x509_size,
                     const uint8_t* priv_key_pem, size_t priv_size){CHECK(pswd);
CHECK_GT(pswd_len, 0U);
CHECK(x509_cert_pem);
CHECK_GT(x509_size, 0U);
CHECK(priv_key_pem);
CHECK_GT(priv_size, 0U);
CHECK(peer_info);
return new PairingConnectionCtx(role, copy_bytes(pswd, pswd_len), peer_info_bytes(*peer_info),
                                copy_bytes(x509_cert_pem, x509_size),
                                copy_bytes(priv_key_pem, priv_size));
}

__unsafe static void Destroy(PairingConnectionCtx* ctx) {
    CHECK(ctx);
    delete ctx;
}

__unsafe static bool Start(PairingConnectionCtx* ctx, int fd, pairing_result_cb cb, void* opaque) {
    return ctx->Start(fd, Sink(cb, opaque));
}
}
;

PairingConnectionCtx* pairing_connection_client_new(const uint8_t* pswd, size_t pswd_len,
                                                    const PeerInfo* peer_info,
                                                    const uint8_t* x509_cert_pem, size_t x509_size,
                                                    const uint8_t* priv_key_pem, size_t priv_size) {
    return PairingCApi::CreateConnection(PairingConnectionCtx::Role::Client, pswd, pswd_len,
                                         peer_info, x509_cert_pem, x509_size, priv_key_pem,
                                         priv_size);
}

PairingConnectionCtx* pairing_connection_server_new(const uint8_t* pswd, size_t pswd_len,
                                                    const PeerInfo* peer_info,
                                                    const uint8_t* x509_cert_pem, size_t x509_size,
                                                    const uint8_t* priv_key_pem, size_t priv_size) {
    return PairingCApi::CreateConnection(PairingConnectionCtx::Role::Server, pswd, pswd_len,
                                         peer_info, x509_cert_pem, x509_size, priv_key_pem,
                                         priv_size);
}

void pairing_connection_destroy(PairingConnectionCtx* ctx) {
    PairingCApi::Destroy(ctx);
}

bool pairing_connection_start(PairingConnectionCtx* ctx, int fd, pairing_result_cb cb,
                              void* opaque) {
    return PairingCApi::Start(ctx, fd, cb, opaque);
}
