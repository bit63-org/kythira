// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file boot_uplink_wire.hpp
/// @brief A boot node apart from the data layer: the uplink over mutual
///        TLS, the encrypted last-copy cache and the S3 image cache
///        (.kiro/specs/metal-host-lifecycle/ task 5b, Requirements 4.4,
///        4.5, 14.5 and 15.2).
///
/// The boot layer is stateless and sits on the hosts' LAN; it dials out to
/// the data layer (Requirement 4.5), so the LAN needs no inbound port. Two
/// calls, each over mutual TLS with the boot node's certificate, whose
/// public key's SHA-256 the operator registered (`PutBootNode`):
///
/// | Call | Body | Answer |
/// |---|---|---|
/// | `GET /kythira-metal/v1/boot/snapshot` | none | the boot snapshot's bytes
/// (`encode_boot_snapshot`) | | `POST /kythira-metal/v1/boot/discovery` | a discovery report
/// (discovery.hpp) | `{"Outcome", "HostId", "Detail"}`; 503 when it did not commit |
///
/// The data layer knows the caller only by its certificate: a key no boot
/// node was registered with gets 403, and the snapshot is always the
/// caller's own, so one boot node never sees another's hosts. A snapshot
/// fetch records the boot node as seen, at most once a minute, so a boot
/// node polling every few seconds costs the Raft log nothing.
///
/// **The last copy** (Requirement 14.5). Every snapshot a boot node takes is
/// written to disk sealed with AES-256-GCM under a key of the boot node's
/// own (a file only it reads), with its id as associated data, and read
/// back at start, so a boot node restarted while the data layer is down
/// still answers the hosts in service and changes nothing. The snapshot
/// holds what provisioning files say (including the wipe token of a host
/// being wiped), which is why it is not left on disk in the clear.
///
/// **The image cache** (Requirement 4.4). Image bytes come from Kythira S3
/// and are kept on the boot node by digest: a miss fetches the object,
/// checks its SHA-256 against the image record, and only then moves it
/// into the store, so a wrong or truncated object is never served.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/registry.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <boost/json.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

inline constexpr std::string_view boot_snapshot_path = "/kythira-metal/v1/boot/snapshot";
inline constexpr std::string_view boot_discovery_path = "/kythira-metal/v1/boot/discovery";
/// How stale a boot node's `last_seen_ms` may be before a fetch refreshes it.
inline constexpr std::int64_t boot_seen_interval_ms = 60'000;

// ---- discovery answers -------------------------------------------------------------

[[nodiscard]] inline auto encode_discovery_answer(const discovery_answer& a) -> std::string {
    return boost::json::serialize(boost::json::object{
        {"Outcome", to_string(a.outcome)}, {"HostId", a.host_id}, {"Detail", a.detail}});
}

[[nodiscard]] inline auto decode_discovery_answer(std::string_view body)
    -> tpm2::decoded<discovery_answer> {
    using result = tpm2::decoded<discovery_answer>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    discovery_answer a;
    const auto outcome = f.string("Outcome");
    a.host_id = f.u64("HostId");
    a.detail = f.string("Detail", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    for (const auto o2 : {discovery_outcome::unclaimed, discovery_outcome::discovered,
                          discovery_outcome::known, discovery_outcome::not_assigned,
                          discovery_outcome::mismatch, discovery_outcome::refused}) {
        if (to_string(o2) == outcome) {
            a.outcome = o2;
            return a;
        }
    }
    return result::fail("Outcome is not a discovery outcome");
}

// ---- the data layer's side ---------------------------------------------------------

/// The boot node whose registered certificate fingerprint is `fingerprint`.
[[nodiscard]] inline auto boot_node_for_peer(const registry_state_machine<>& sm,
                                             const bytes& fingerprint)
    -> std::optional<std::string> {
    if (fingerprint.size() != 32) {
        return std::nullopt;
    }
    for (const auto& [id, b] : sm.boot_nodes()) {
        if (b.certificate_fingerprint == fingerprint) {
            return id;
        }
    }
    return std::nullopt;
}

struct boot_uplink_response {
    unsigned status = 200;
    std::string content_type;
    std::string body;
};

/// Serves one uplink call from a boot node whose client certificate's
/// public key hashes to `peer_fingerprint`.
[[nodiscard]] inline auto serve_boot_uplink(registry_access& registry, std::string_view method,
                                            std::string_view path, std::string_view body,
                                            const bytes& peer_fingerprint, std::int64_t now_ms)
    -> boot_uplink_response {
    const auto json_error = [](unsigned status, std::string_view message) {
        return boot_uplink_response{
            .status = status,
            .content_type = "application/json",
            .body = boost::json::serialize(boost::json::object{{"message", message}})};
    };
    std::optional<std::string> node;
    std::int64_t last_seen = 0;
    std::optional<tpm2::decoded<boot_snapshot>> snapshot;
    const bool wants_snapshot = method == "GET" && path == boot_snapshot_path;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            node = boot_node_for_peer(sm, peer_fingerprint);
            if (node) {
                last_seen = sm.boot_node(*node)->last_seen_ms;
                if (wants_snapshot) {
                    snapshot.emplace(build_boot_snapshot(sm, *node));
                }
            }
        })) {
        return json_error(503, "the registry is unreachable");
    }
    if (!node) {
        return json_error(403, "no boot node is registered with this certificate");
    }
    if (wants_snapshot) {
        if (!*snapshot) {
            return json_error(500, snapshot->error());
        }
        if (now_ms - last_seen >= boot_seen_interval_ms) {
            (void)registry.propose({.now_ms = now_ms,
                                    .actor = "boot-node/" + *node,
                                    .op = boot_node_seen_command{.id = *node}});
        }
        const auto bytes = encode_boot_snapshot(snapshot->value());
        return {.status = 200,
                .content_type = "application/octet-stream",
                .body = std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size())};
    }
    if (method == "POST" && path == boot_discovery_path) {
        auto report = decode_discovery_report(body);
        if (!report) {
            return json_error(400, report.error());
        }
        auto answer = accept_discovery(registry, *node, report.value(), now_ms);
        if (!answer) {
            return json_error(503, "the report did not commit; send it again");
        }
        return {.status = 200,
                .content_type = "application/json",
                .body = encode_discovery_answer(*answer)};
    }
    return json_error(404, "no such boot uplink call");
}

// ---- the boot node's side ----------------------------------------------------------

/// One request over the boot node's mutual-TLS client: the method, the
/// path and the body; the status and body, or nothing when the exchange
/// failed.
using boot_uplink_transport = std::function<std::optional<std::pair<unsigned, std::string>>(
    std::string_view method, std::string_view path, std::string body)>;

/// The uplink of a boot node apart from the data layer.
class remote_uplink final : public boot_uplink {
public:
    explicit remote_uplink(boot_uplink_transport transport) : _transport(std::move(transport)) {}

    [[nodiscard]] auto snapshot() -> tpm2::decoded<boot_snapshot> override {
        using result = tpm2::decoded<boot_snapshot>;
        const auto r = _transport("GET", boot_snapshot_path, {});
        if (!r) {
            return result::fail("the data layer is unreachable");
        }
        if (r->first != 200) {
            return result::fail("the data layer answered HTTP " + std::to_string(r->first));
        }
        return decode_boot_snapshot(
            std::span(reinterpret_cast<const std::byte*>(r->second.data()), r->second.size()));
    }

    [[nodiscard]] auto discovery(const discovery_report& report)
        -> std::optional<discovery_answer> override {
        const auto r = _transport("POST", boot_discovery_path, encode_discovery_report(report));
        if (!r || r->first != 200) {
            return std::nullopt;
        }
        auto a = decode_discovery_answer(r->second);
        if (!a) {
            return std::nullopt;
        }
        return std::move(a).value();
    }

private:
    boot_uplink_transport _transport;
};

// ---- the encrypted last copy -------------------------------------------------------

namespace boot_cache_detail {

inline constexpr std::string_view magic = "KMBC1";
inline constexpr std::size_t nonce_bytes = 12;
inline constexpr std::size_t tag_bytes = 16;

struct cipher_free {
    void operator()(EVP_CIPHER_CTX* c) const noexcept { EVP_CIPHER_CTX_free(c); }
};

/// AES-256-GCM of `in` under `key` with `aad`; encrypts when `seal`, else
/// decrypts and checks the tag (nothing when it does not verify).
[[nodiscard]] inline auto gcm(bool seal, const bytes& key, const bytes& nonce, std::string_view aad,
                              const std::uint8_t* in, std::size_t n, bytes& tag)
    -> std::optional<bytes> {
    std::unique_ptr<EVP_CIPHER_CTX, cipher_free> ctx(EVP_CIPHER_CTX_new());
    int len = 0;
    bytes out(n + 16);
    if (!ctx ||
        EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, seal ? 1 : 0) !=
            1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                            nullptr) != 1 ||
        EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data(), -1) != 1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &len,
                         reinterpret_cast<const unsigned char*>(aad.data()),
                         static_cast<int>(aad.size())) != 1 ||
        EVP_CipherUpdate(ctx.get(), out.data(), &len, in, static_cast<int>(n)) != 1) {
        return std::nullopt;
    }
    auto total = static_cast<std::size_t>(len);
    if (!seal && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()),
                                     tag.data()) != 1) {
        return std::nullopt;
    }
    if (EVP_CipherFinal_ex(ctx.get(), out.data() + total, &len) != 1) {
        return std::nullopt;
    }
    total += static_cast<std::size_t>(len);
    if (seal) {
        tag.resize(tag_bytes);
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag_bytes),
                                tag.data()) != 1) {
            return std::nullopt;
        }
    }
    out.resize(total);
    return out;
}

}  // namespace boot_cache_detail

/// The boot node's last copy of its snapshot, sealed on disk.
class boot_snapshot_cache {
public:
    /// `key` is 32 bytes the boot node alone reads; `boot_node_id` binds a
    /// copy to the node that wrote it.
    boot_snapshot_cache(std::filesystem::path file, bytes key, std::string boot_node_id)
        : _file(std::move(file)), _key(std::move(key)), _id(std::move(boot_node_id)) {}

    /// Why this cache cannot be used, or nothing.
    [[nodiscard]] auto fault() const -> std::optional<std::string> {
        if (_key.size() != 32) {
            return "the boot cache key must be 32 bytes";
        }
        return std::nullopt;
    }

    /// Seals `s` and replaces the file atomically. False on any failure;
    /// the previous copy is left as it was.
    [[nodiscard]] auto save(const boot_snapshot& s) const -> bool {
        namespace bc = boot_cache_detail;
        if (fault()) {
            return false;
        }
        const auto plain = encode_boot_snapshot(s);
        bytes nonce(bc::nonce_bytes);
        if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
            return false;
        }
        bytes tag;
        auto sealed =
            bc::gcm(true, _key, nonce, _id, reinterpret_cast<const std::uint8_t*>(plain.data()),
                    plain.size(), tag);
        if (!sealed) {
            return false;
        }
        std::string out(bc::magic);
        out.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
        out.append(reinterpret_cast<const char*>(tag.data()), tag.size());
        out.append(reinterpret_cast<const char*>(sealed->data()), sealed->size());
        auto tmp = _file;
        tmp += ".tmp";
        {
            std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
            if (!f.write(out.data(), static_cast<std::streamsize>(out.size())) || !f.flush()) {
                return false;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, _file, ec);
        return !ec;
    }

    /// The last copy, or why there is none (absent, written under another
    /// key or by another boot node, or damaged).
    [[nodiscard]] auto load() const -> tpm2::decoded<boot_snapshot> {
        namespace bc = boot_cache_detail;
        using result = tpm2::decoded<boot_snapshot>;
        if (auto f = fault()) {
            return result::fail(*f);
        }
        std::ifstream f(_file, std::ios::binary);
        if (!f) {
            return result::fail("no last copy");
        }
        const std::string in((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        const auto head = bc::magic.size() + bc::nonce_bytes + bc::tag_bytes;
        if (in.size() < head || std::string_view(in).substr(0, bc::magic.size()) != bc::magic) {
            return result::fail("the last copy is not a sealed boot snapshot");
        }
        const auto* p = reinterpret_cast<const std::uint8_t*>(in.data()) + bc::magic.size();
        const bytes nonce(p, p + bc::nonce_bytes);
        bytes tag(p + bc::nonce_bytes, p + bc::nonce_bytes + bc::tag_bytes);
        auto plain = bc::gcm(false, _key, nonce, _id, p + bc::nonce_bytes + bc::tag_bytes,
                             in.size() - head, tag);
        if (!plain) {
            return result::fail(
                "the last copy does not open: another key, another boot node, "
                "or damage");
        }
        return decode_boot_snapshot(
            std::span(reinterpret_cast<const std::byte*>(plain->data()), plain->size()));
    }

private:
    std::filesystem::path _file;
    bytes _key;
    std::string _id;
};

// ---- the S3 image cache ------------------------------------------------------------

/// Fetches one S3 object to `to`; nothing on success, else why not.
using s3_object_fetch = std::function<std::optional<std::string>(
    const std::string& bucket, const std::string& key, const std::filesystem::path& to)>;

/// Images cached on disk by digest, fetched from S3 on a miss and moved
/// into the cache only once their SHA-256 matches the image record.
class s3_image_cache final : public image_store {
public:
    s3_image_cache(std::filesystem::path dir, s3_object_fetch fetch)
        : _dir(std::move(dir)), _store(_dir), _fetch(std::move(fetch)) {}

    [[nodiscard]] auto find(const boot_image_ref& image)
        -> std::optional<std::filesystem::path> override {
        if (auto p = _store.find(image)) {
            return p;
        }
        if (image.digest.size() != 32 || image.s3_bucket.empty() || image.s3_key.empty()) {
            return std::nullopt;
        }
        const std::scoped_lock lock(_fetching);
        if (auto p = _store.find(image)) {
            return p;  // another request fetched it meanwhile
        }
        const auto name = api_detail::hex(image.digest);
        auto tmp = _dir / (name + ".part");
        if (auto e = _fetch(image.s3_bucket, image.s3_key, tmp)) {
            _last_error = *e;
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            return std::nullopt;
        }
        std::error_code ec;
        std::filesystem::rename(tmp, _dir / (name + ".efi"), ec);
        if (ec) {
            _last_error = ec.message();
            return std::nullopt;
        }
        auto p = _store.find(image);
        if (!p) {
            // Not the bytes the record names: never served, and gone.
            _last_error = "s3://" + image.s3_bucket + "/" + image.s3_key +
                          " does not match the image's digest";
            std::filesystem::remove(_dir / (name + ".efi"), ec);
        }
        return p;
    }

    [[nodiscard]] auto last_error() const -> std::string {
        const std::scoped_lock lock(_fetching);
        return _last_error;
    }

private:
    std::filesystem::path _dir;
    directory_image_store _store;
    s3_object_fetch _fetch;
    mutable std::mutex _fetching;
    std::string _last_error;
};

}  // namespace kythira::metal
