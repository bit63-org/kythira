// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ca_state_machine.hpp
/// @brief Kythira `state_machine` implementation replicating a CA's root
///        material, issuance ledger, and revocation list across a Raft
///        cluster (`ca_cluster_node`, cmd/ca_cluster_node/main.cpp).
///
/// `apply()` only ever records already-computed facts supplied within the
/// command bytes — it never generates key material, computes a certificate
/// signature, or invokes any other non-deterministic cryptographic
/// primitive, so every replica applying the same command bytes reaches
/// identical state (Requirement 17.1). The encrypt/decrypt helpers below are
/// deliberately free functions, not methods on `ca_state_machine` — they are
/// called once by whichever node is bootstrapping or currently leading,
/// outside of `apply()`, with only the resulting ciphertext ever crossing
/// into a command.

#include <raft/certificate_serial.hpp>
#include <raft/composite_node_id.hpp>
#include <raft/oidc_issuer.hpp>
#include <raft/types.hpp>

#include <boost/json.hpp>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <ranges>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace raft::testing {

// `noop` carries no ledger effect — apply() returns immediately without
// touching any field. It exists solely so a freshly-elected leader can
// append and commit one entry in its own current term (the standard Raft
// technique, Raft paper §5.4.2/Figure 8: a leader cannot advance
// commit_index over entries from a previous term by replication count
// alone — it must commit an entry of its own term first, which then
// retroactively commits everything before it). Without this, a
// single-node — or any freshly-restarted — cluster with committed-but-not-
// yet-reapplied entries sitting in its persisted log from a prior run would
// never re-apply them until an unrelated client command happened to arrive.
enum class ca_command_type : std::uint8_t {
    bootstrap_ca = 0,
    record_issuance = 1,
    record_revocation = 2,
    noop = 3,
    record_rpc_tls_ready = 4,
    // OIDC issuer signing keys (`.kiro/specs/iam-compatible-auth/`,
    // Requirement 1.4-1.5). Both carry a leader-stamped "now"; apply() first
    // drops every retiring key whose retire_after is at or before it, so key
    // expiry is driven by the log, never by a replica's clock.
    record_oidc_key = 5,
    retire_oidc_key = 6,
    // The time floor (`.kiro/specs/az-cold-start/` Requirement 10.2): the
    // leader commits its clock every ten minutes, from a clock that passed
    // raft::check_issuing_clock(). apply() keeps the highest seen, so a
    // new leader with a slower clock never moves it back.
    record_time_floor = 7,
    // An intermediate CA the cluster signs with (az-cold-start
    // Requirements 3.4 and 9.4): its certificate, chain and sealed key.
    // Appended only, never removed or changed, like the ledger.
    record_intermediate = 8,
};

/// The kinds of intermediate a CA cluster holds (raft/bootstrap_identity.hpp):
/// "online" signs ordinary certificates, "bootstrap" the bootstrap tier's
/// identity certificates.
inline constexpr std::string_view k_online_intermediate = "online";
inline constexpr std::string_view k_bootstrap_intermediate = "bootstrap";

/// One intermediate CA as the replicated state keeps it. The key is sealed
/// like the root's (`encrypt_ca_private_key`); the rest is public.
struct ca_intermediate {
    std::string kind;
    std::string certificate_pem;
    std::string chain_pem;  ///< its issuers up to the root, nearest first
    std::string encrypted_key_pem;
    std::int64_t not_after{0};  ///< Unix seconds, from the certificate
    friend auto operator==(const ca_intermediate&, const ca_intermediate&) -> bool = default;
};

struct ca_ledger_entry {
    certificate_serial serial;
    std::string subject;
    std::vector<std::string> dns_names;
    std::vector<std::string> ip_addresses;
    std::vector<std::string> uri_names;
    std::string certificate_pem;  // never a private key
    std::chrono::system_clock::time_point not_before;
    std::chrono::system_clock::time_point not_after;
    std::optional<std::chrono::system_clock::time_point> revoked_at;
};

namespace ca_state_machine_detail {

// ---------------------------------------------------------------------------
// Minimal base64 codec, self-contained so this header doesn't depend on
// file_persistence.hpp's private statics.
// ---------------------------------------------------------------------------

constexpr std::string_view k_b64_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

[[nodiscard]] inline auto base64_encode(const std::vector<unsigned char>& in) -> std::string {
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < in.size(); i += 3) {
        std::uint32_t v = static_cast<std::uint32_t>(in[i]) << 16;
        if (i + 1 < in.size()) {
            v |= static_cast<std::uint32_t>(in[i + 1]) << 8;
        }
        if (i + 2 < in.size()) {
            v |= static_cast<std::uint32_t>(in[i + 2]);
        }
        out += k_b64_alphabet[(v >> 18) & 0x3F];
        out += k_b64_alphabet[(v >> 12) & 0x3F];
        out += (i + 1 < in.size()) ? k_b64_alphabet[(v >> 6) & 0x3F] : '=';
        out += (i + 2 < in.size()) ? k_b64_alphabet[v & 0x3F] : '=';
    }
    return out;
}

[[nodiscard]] inline auto base64_decode(const std::string& in) -> std::vector<unsigned char> {
    static const auto tbl = [] {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 64; ++i) {
            t[static_cast<std::uint8_t>(k_b64_alphabet[static_cast<std::size_t>(i)])] =
                static_cast<int8_t>(i);
        }
        return t;
    }();
    std::vector<unsigned char> out;
    out.reserve(in.size() * 3 / 4);
    std::uint32_t v = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=') {
            break;
        }
        int8_t b = tbl[static_cast<std::uint8_t>(c)];
        if (b < 0) {
            continue;
        }
        v = (v << 6) | static_cast<std::uint32_t>(b);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((v >> bits) & 0xFF));
        }
    }
    return out;
}

[[noreturn]] inline void throw_openssl_error(const std::string& context) {
    std::ostringstream out;
    unsigned long code = 0;  // NOLINT(google-runtime-int) — matches OpenSSL's own typedef
    bool first = true;
    while ((code = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(code, buf, sizeof(buf));
        if (!first) {
            out << "; ";
        }
        out << buf;
        first = false;
    }
    auto details = out.str();
    throw std::runtime_error(details.empty() ? context : context + ": " + details);
}

constexpr int k_pbkdf2_iterations = 200000;
constexpr int k_salt_len = 16;
constexpr int k_key_len = 32;    // AES-256
constexpr int k_nonce_len = 12;  // Standard GCM nonce size
constexpr int k_tag_len = 16;

[[nodiscard]] inline auto random_bytes(int n) -> std::vector<unsigned char> {
    std::vector<unsigned char> buf(static_cast<std::size_t>(n));
    if (RAND_bytes(buf.data(), n) != 1) {
        throw_openssl_error("ca_state_machine: RAND_bytes failed");
    }
    return buf;
}

[[nodiscard]] inline auto pbkdf2_derive_key(const std::string& passphrase,
                                            const unsigned char* salt, int salt_len)
    -> std::vector<unsigned char> {
    std::vector<unsigned char> key(static_cast<std::size_t>(k_key_len));
    if (PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()), salt, salt_len,
                          k_pbkdf2_iterations, EVP_sha256(), k_key_len, key.data()) != 1) {
        throw_openssl_error("ca_state_machine: PBKDF2 key derivation failed");
    }
    return key;
}

struct cipher_ctx_guard {
    EVP_CIPHER_CTX* ctx;
    explicit cipher_ctx_guard(EVP_CIPHER_CTX* c) : ctx(c) {}
    ~cipher_ctx_guard() { EVP_CIPHER_CTX_free(ctx); }
    cipher_ctx_guard(const cipher_ctx_guard&) = delete;
    cipher_ctx_guard& operator=(const cipher_ctx_guard&) = delete;
};

}  // namespace ca_state_machine_detail

/// Encrypts `key_pem` (the CA's private key, PEM text) with AES-256-GCM using
/// a key derived via PBKDF2-HMAC-SHA256 from `passphrase`. Returns a single
/// base64 string bundling salt ‖ nonce ‖ tag ‖ ciphertext — everything needed
/// to decrypt given the same passphrase, and safe to commit to the Raft log
/// (Requirement 17.4: the private key is never present in plaintext in
/// anything replicated or persisted).
[[nodiscard]] inline auto encrypt_ca_private_key(const std::string& key_pem,
                                                 const std::string& passphrase) -> std::string {
    namespace d = ca_state_machine_detail;

    auto salt = d::random_bytes(d::k_salt_len);
    auto nonce = d::random_bytes(d::k_nonce_len);
    auto key = d::pbkdf2_derive_key(passphrase, salt.data(), static_cast<int>(salt.size()));

    EVP_CIPHER_CTX* raw_ctx = EVP_CIPHER_CTX_new();
    if (raw_ctx == nullptr) {
        d::throw_openssl_error("ca_state_machine: EVP_CIPHER_CTX_new failed");
    }
    d::cipher_ctx_guard guard{raw_ctx};

    if (EVP_EncryptInit_ex(raw_ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_EncryptInit_ex (cipher) failed");
    }
    if (EVP_CIPHER_CTX_ctrl(raw_ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                            nullptr) != 1) {
        d::throw_openssl_error("ca_state_machine: setting GCM IV length failed");
    }
    if (EVP_EncryptInit_ex(raw_ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_EncryptInit_ex (key/iv) failed");
    }

    std::vector<unsigned char> ciphertext(key_pem.size());
    int out_len = 0;
    if (EVP_EncryptUpdate(raw_ctx, ciphertext.data(), &out_len,
                          reinterpret_cast<const unsigned char*>(key_pem.data()),
                          static_cast<int>(key_pem.size())) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_EncryptUpdate failed");
    }
    int total_len = out_len;
    int final_len = 0;
    if (EVP_EncryptFinal_ex(raw_ctx, ciphertext.data() + total_len, &final_len) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_EncryptFinal_ex failed");
    }
    total_len += final_len;
    ciphertext.resize(static_cast<std::size_t>(total_len));

    std::vector<unsigned char> tag(static_cast<std::size_t>(d::k_tag_len));
    if (EVP_CIPHER_CTX_ctrl(raw_ctx, EVP_CTRL_GCM_GET_TAG, d::k_tag_len, tag.data()) != 1) {
        d::throw_openssl_error("ca_state_machine: retrieving GCM tag failed");
    }

    std::vector<unsigned char> bundle;
    bundle.reserve(salt.size() + nonce.size() + tag.size() + ciphertext.size());
    bundle.insert(bundle.end(), salt.begin(), salt.end());
    bundle.insert(bundle.end(), nonce.begin(), nonce.end());
    bundle.insert(bundle.end(), tag.begin(), tag.end());
    bundle.insert(bundle.end(), ciphertext.begin(), ciphertext.end());
    return d::base64_encode(bundle);
}

/// Inverse of `encrypt_ca_private_key()`. Throws `std::invalid_argument` if
/// `passphrase` is wrong or `encrypted_b64` was corrupted/tampered with (GCM
/// authentication tag mismatch) — callers (`ca_cluster_node` at startup)
/// SHALL treat this as fatal rather than silently proceeding with no CA
/// signer.
[[nodiscard]] inline auto decrypt_ca_private_key(const std::string& encrypted_b64,
                                                 const std::string& passphrase) -> std::string {
    namespace d = ca_state_machine_detail;

    auto bundle = d::base64_decode(encrypted_b64);
    const std::size_t header_len = static_cast<std::size_t>(d::k_salt_len) +
                                   static_cast<std::size_t>(d::k_nonce_len) +
                                   static_cast<std::size_t>(d::k_tag_len);
    if (bundle.size() < header_len) {
        throw std::invalid_argument("ca_state_machine: encrypted bootstrap material is truncated");
    }

    const unsigned char* salt = bundle.data();
    const unsigned char* nonce = bundle.data() + d::k_salt_len;
    const unsigned char* tag = bundle.data() + d::k_salt_len + d::k_nonce_len;
    const unsigned char* ciphertext = bundle.data() + header_len;
    const std::size_t ciphertext_len = bundle.size() - header_len;

    auto key = d::pbkdf2_derive_key(passphrase, salt, d::k_salt_len);

    EVP_CIPHER_CTX* raw_ctx = EVP_CIPHER_CTX_new();
    if (raw_ctx == nullptr) {
        d::throw_openssl_error("ca_state_machine: EVP_CIPHER_CTX_new failed");
    }
    d::cipher_ctx_guard guard{raw_ctx};

    if (EVP_DecryptInit_ex(raw_ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_DecryptInit_ex (cipher) failed");
    }
    if (EVP_CIPHER_CTX_ctrl(raw_ctx, EVP_CTRL_GCM_SET_IVLEN, d::k_nonce_len, nullptr) != 1) {
        d::throw_openssl_error("ca_state_machine: setting GCM IV length failed");
    }
    if (EVP_DecryptInit_ex(raw_ctx, nullptr, nullptr, key.data(), nonce) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_DecryptInit_ex (key/iv) failed");
    }

    std::vector<unsigned char> plaintext(ciphertext_len);
    int out_len = 0;
    if (ciphertext_len > 0 && EVP_DecryptUpdate(raw_ctx, plaintext.data(), &out_len, ciphertext,
                                                static_cast<int>(ciphertext_len)) != 1) {
        d::throw_openssl_error("ca_state_machine: EVP_DecryptUpdate failed");
    }
    int total_len = out_len;

    if (EVP_CIPHER_CTX_ctrl(raw_ctx, EVP_CTRL_GCM_SET_TAG, d::k_tag_len,
                            const_cast<unsigned char*>(tag)) != 1) {
        d::throw_openssl_error("ca_state_machine: setting GCM tag failed");
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(raw_ctx, plaintext.data() + total_len, &final_len) != 1) {
        throw std::invalid_argument(
            "ca_state_machine: decryption failed — wrong passphrase or corrupted data (GCM "
            "authentication tag "
            "mismatch)");
    }
    total_len += final_len;
    plaintext.resize(static_cast<std::size_t>(total_len));

    return std::string(reinterpret_cast<char*>(plaintext.data()), plaintext.size());
}

namespace ca_state_machine_detail {

[[nodiscard]] inline auto epoch_seconds(std::chrono::system_clock::time_point tp) -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
}

[[nodiscard]] inline auto from_epoch_seconds(std::int64_t s)
    -> std::chrono::system_clock::time_point {
    return std::chrono::system_clock::time_point{std::chrono::seconds{s}};
}

[[nodiscard]] inline auto string_array(const std::vector<std::string>& v) -> boost::json::array {
    boost::json::array a;
    for (const auto& s : v) {
        a.push_back(boost::json::string(s));
    }
    return a;
}

[[nodiscard]] inline auto to_string_vector(const boost::json::array& a)
    -> std::vector<std::string> {
    std::vector<std::string> v;
    v.reserve(a.size());
    for (const auto& e : a) {
        v.emplace_back(e.as_string());
    }
    return v;
}

/// Encoding version of a ledger entry or `record_revocation` command whose
/// serial does not fit 64 bits (`.kiro/specs/cloud-composite-node-ids/`
/// Requirement 12.5): `"version": 2` with the serial as a lower-case hex
/// string. Version 1 is the original form, a JSON number and no "version"
/// field, and is still written for every serial that fits — which is every
/// serial the in-house CA issues — so a numeric cluster's log and snapshots
/// are byte-for-byte unchanged. A replica that predates version 2 reads
/// "serial" as a number, and boost::json refuses to convert a string, so it
/// rejects the entry rather than misreading it as some other serial; the same
/// scheme `record_rpc_tls_ready` uses (`k_rpc_tls_ready_textual_version`).
inline constexpr int k_wide_serial_version = 2;

inline void put_serial(boost::json::object& obj, const certificate_serial& serial) {
    if (auto narrow = serial.to_u64(); narrow.has_value()) {
        obj["serial"] = *narrow;
        return;
    }
    obj["version"] = k_wide_serial_version;
    obj["serial"] = serial.to_hex();
}

/// Throws std::invalid_argument on an unknown version or a malformed hex
/// serial.
[[nodiscard]] inline auto get_serial(const boost::json::object& obj) -> certificate_serial {
    const auto* version = obj.if_contains("version");
    if (version == nullptr) {
        return certificate_serial::from_u64(obj.at("serial").to_number<std::uint64_t>());
    }
    if (version->to_number<int>() != k_wide_serial_version) {
        throw std::invalid_argument("ca_state_machine: unknown serial encoding version");
    }
    const auto& text = obj.at("serial").as_string();
    auto serial = certificate_serial::from_hex(std::string_view(text.data(), text.size()));
    if (!serial.has_value()) {
        throw std::invalid_argument("ca_state_machine: malformed hex serial");
    }
    return *serial;
}

[[nodiscard]] inline auto ledger_entry_to_json(const ca_ledger_entry& e) -> boost::json::object {
    boost::json::object obj;
    put_serial(obj, e.serial);
    obj["subject"] = e.subject;
    obj["dns_names"] = string_array(e.dns_names);
    obj["ip_addresses"] = string_array(e.ip_addresses);
    // Only when present, so an entry without URI SANs encodes exactly as it
    // did before the field existed.
    if (!e.uri_names.empty()) {
        obj["uri_names"] = string_array(e.uri_names);
    }
    obj["certificate_pem"] = e.certificate_pem;
    obj["not_before"] = epoch_seconds(e.not_before);
    obj["not_after"] = epoch_seconds(e.not_after);
    if (e.revoked_at.has_value()) {
        obj["revoked_at"] = epoch_seconds(*e.revoked_at);
    }
    return obj;
}

[[nodiscard]] inline auto json_to_ledger_entry(const boost::json::object& obj) -> ca_ledger_entry {
    ca_ledger_entry e;
    e.serial = get_serial(obj);
    e.subject = std::string(obj.at("subject").as_string());
    e.dns_names = to_string_vector(obj.at("dns_names").as_array());
    e.ip_addresses = to_string_vector(obj.at("ip_addresses").as_array());
    if (const auto* v = obj.if_contains("uri_names")) {
        e.uri_names = to_string_vector(v->as_array());
    }
    e.certificate_pem = std::string(obj.at("certificate_pem").as_string());
    e.not_before = from_epoch_seconds(obj.at("not_before").to_number<std::int64_t>());
    e.not_after = from_epoch_seconds(obj.at("not_after").to_number<std::int64_t>());
    if (const auto* v = obj.if_contains("revoked_at")) {
        e.revoked_at = from_epoch_seconds(v->to_number<std::int64_t>());
    }
    return e;
}

[[nodiscard]] inline auto bytes_from_json(const boost::json::object& obj)
    -> std::vector<std::byte> {
    auto s = boost::json::serialize(obj);
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

[[nodiscard]] inline auto json_from_bytes(const std::vector<std::byte>& bytes)
    -> boost::json::value {
    std::string s(bytes.size(), '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        s[i] = static_cast<char>(bytes[i]);
    }
    return boost::json::parse(s);
}

}  // namespace ca_state_machine_detail

/// Encodes a `bootstrap_ca` command. `encrypted_ca_key_pem` SHALL already be
/// the output of `encrypt_ca_private_key()` — never a plaintext key — or,
/// for a root key kept on a PKCS#11 token, `pkcs11:` and the key's URI
/// without its library or PIN (ca_cluster_node --ca-key-uri).
[[nodiscard]] inline auto encode_bootstrap_ca_command(std::string root_cert_pem,
                                                      std::string encrypted_ca_key_pem)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::bootstrap_ca);
    obj["root_cert_pem"] = root_cert_pem;
    obj["encrypted_ca_key_pem"] = encrypted_ca_key_pem;
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `record_issuance` command from an already-computed
/// `ca_ledger_entry` (the leaf's private key never appears here or anywhere
/// else in the replicated log — Requirement 17.2).
[[nodiscard]] inline auto encode_record_issuance_command(const ca_ledger_entry& entry)
    -> std::vector<std::byte> {
    auto obj = ca_state_machine_detail::ledger_entry_to_json(entry);
    obj["type"] = static_cast<int>(ca_command_type::record_issuance);
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `record_revocation` command. A serial wider than 64 bits is
/// written as `ca_state_machine_detail::k_wide_serial_version`.
[[nodiscard]] inline auto encode_record_revocation_command(
    const certificate_serial& serial, std::chrono::system_clock::time_point revoked_at)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::record_revocation);
    ca_state_machine_detail::put_serial(obj, serial);
    obj["revoked_at"] = ca_state_machine_detail::epoch_seconds(revoked_at);
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `noop` command — see `ca_command_type::noop`.
[[nodiscard]] inline auto encode_noop_command() -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::noop);
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// `record_rpc_tls_ready` command version carrying a textual node id
/// (`.kiro/specs/cloud-composite-node-ids/` Requirement 12.4). Version 1 is
/// the original numeric form, which has no "version" field at all.
inline constexpr int k_rpc_tls_ready_textual_version = 2;

/// Encodes a `record_rpc_tls_ready` command (`.kiro/specs/ca-cluster-rpc-mtls/`,
/// Requirement 4.3) — a node submits this for its own `node_id` once it has
/// switched its RPC transport to also present and accept a CA-issued
/// certificate (Requirement 5.3). `apply()` treats a repeat of the same
/// `node_id` as a no-op (Requirement 4.1).
[[nodiscard]] inline auto encode_record_rpc_tls_ready_command(std::uint64_t node_id)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::record_rpc_tls_ready);
    obj["node_id"] = node_id;
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// The same command for a textual node id: version
/// `k_rpc_tls_ready_textual_version`, with the id's canonical text as a JSON
/// string. A replica that predates the version reads "node_id" as a number,
/// and boost::json refuses to convert a string, so it rejects the command
/// rather than misreading the id as some number.
template<typename NodeId>
requires kythira::node_id_traits<NodeId>::is_textual
[[nodiscard]] auto encode_record_rpc_tls_ready_command(const NodeId& node_id)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::record_rpc_tls_ready);
    obj["version"] = k_rpc_tls_ready_textual_version;
    obj["node_id"] = kythira::node_id_traits<NodeId>::to_text(node_id);
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `record_oidc_key` command. `key.sealed_private_key` SHALL
/// already be the output of `encrypt_ca_private_key()`; `key.retire_after`
/// must be unset. `now` is the leader's clock when it proposes the command.
[[nodiscard]] inline auto encode_record_oidc_key_command(const kythira::oidc::oidc_key_record& key,
                                                         std::int64_t now)
    -> std::vector<std::byte> {
    auto obj = kythira::oidc::key_record_to_json(key);
    obj.erase("retire_after");
    obj["type"] = static_cast<int>(ca_command_type::record_oidc_key);
    obj["now"] = now;
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `retire_oidc_key` command: `kid` stops signing now and leaves
/// the JWKS once a command stamped at or after `retire_after` applies.
[[nodiscard]] inline auto encode_retire_oidc_key_command(std::string_view kid,
                                                         std::int64_t retire_after,
                                                         std::int64_t now)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::retire_oidc_key);
    obj["kid"] = kid;
    obj["retire_after"] = retire_after;
    obj["now"] = now;
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Encodes a `record_time_floor` command: the cluster has passed `floor`
/// (Unix seconds).
[[nodiscard]] inline auto encode_record_time_floor_command(std::int64_t floor)
    -> std::vector<std::byte> {
    boost::json::object obj;
    obj["type"] = static_cast<int>(ca_command_type::record_time_floor);
    obj["floor"] = floor;
    return ca_state_machine_detail::bytes_from_json(obj);
}

namespace ca_state_machine_detail {

[[nodiscard]] inline auto intermediate_to_json(const ca_intermediate& i) -> boost::json::object {
    boost::json::object obj;
    obj["kind"] = i.kind;
    obj["certificate_pem"] = i.certificate_pem;
    obj["chain_pem"] = i.chain_pem;
    obj["encrypted_key_pem"] = i.encrypted_key_pem;
    obj["not_after"] = i.not_after;
    return obj;
}

[[nodiscard]] inline auto json_to_intermediate(const boost::json::object& obj) -> ca_intermediate {
    ca_intermediate i{
        .kind = std::string(obj.at("kind").as_string()),
        .certificate_pem = std::string(obj.at("certificate_pem").as_string()),
        .chain_pem = std::string(obj.at("chain_pem").as_string()),
        .encrypted_key_pem = std::string(obj.at("encrypted_key_pem").as_string()),
        .not_after = obj.at("not_after").to_number<std::int64_t>(),
    };
    if (i.kind != k_online_intermediate && i.kind != k_bootstrap_intermediate) {
        throw std::invalid_argument("ca_state_machine: unknown intermediate kind \"" + i.kind +
                                    "\"");
    }
    if (i.certificate_pem.empty() || i.chain_pem.empty() || i.encrypted_key_pem.empty()) {
        throw std::invalid_argument("ca_state_machine: incomplete intermediate");
    }
    return i;
}

}  // namespace ca_state_machine_detail

/// Encodes a `record_intermediate` command. `intermediate.encrypted_key_pem`
/// SHALL already be the output of `encrypt_ca_private_key()`.
[[nodiscard]] inline auto encode_record_intermediate_command(const ca_intermediate& intermediate)
    -> std::vector<std::byte> {
    auto obj = ca_state_machine_detail::intermediate_to_json(intermediate);
    obj["type"] = static_cast<int>(ca_command_type::record_intermediate);
    return ca_state_machine_detail::bytes_from_json(obj);
}

/// Replicated CA state: root material (encrypted key + plaintext cert, the
/// cert being public by nature) plus the full issuance/revocation ledger.
/// Satisfies `kythira::state_machine<ca_state_machine, std::uint64_t>` so it
/// can be plugged in directly as a Raft `Types::state_machine_type`
/// (`cmd/ca_cluster_node/main.cpp`).
class ca_state_machine {
public:
    using log_index_t = std::uint64_t;

    /// Dispatches on the command's `ca_command_type`. Returns an empty byte
    /// vector on success. Returns a boost::json `{"error": "..."}` payload
    /// (as bytes) — without throwing — for the deterministic business-logic
    /// rejections: a duplicate `bootstrap_ca`, a `record_revocation` naming a
    /// serial not present in the ledger, a `record_oidc_key` reusing a kid,
    /// a `retire_oidc_key` naming an unknown or already-retiring kid, and a
    /// `record_intermediate` repeating a recorded certificate.
    /// None of these changes state, except that an OIDC command's "now"
    /// still advances the OIDC clock (and so prunes expired keys) — every
    /// replica does the same, so they stay identical.
    /// Throws `std::invalid_argument` only for structurally malformed command
    /// bytes, which should never occur in practice since the leader
    /// validates everything before proposing (Requirement 17.1).
    auto apply(const std::vector<std::byte>& command, log_index_t index) -> std::vector<std::byte> {
        _last_applied_index = index;

        boost::json::object obj;
        try {
            obj = ca_state_machine_detail::json_from_bytes(command).as_object();
        } catch (const std::exception& ex) {
            throw std::invalid_argument(std::string("ca_state_machine: malformed command: ") +
                                        ex.what());
        }

        auto* type_val = obj.if_contains("type");
        if (type_val == nullptr) {
            throw std::invalid_argument("ca_state_machine: command missing \"type\"");
        }
        auto type = static_cast<ca_command_type>(type_val->to_number<int>());

        switch (type) {
            case ca_command_type::bootstrap_ca: {
                if (_bootstrapped) {
                    return error_result("already_bootstrapped");
                }
                _root_cert_pem = std::string(obj.at("root_cert_pem").as_string());
                _encrypted_ca_key_pem = std::string(obj.at("encrypted_ca_key_pem").as_string());
                _bootstrapped = true;
                return {};
            }
            case ca_command_type::record_issuance: {
                _ledger.push_back(ca_state_machine_detail::json_to_ledger_entry(obj));
                return {};
            }
            case ca_command_type::record_revocation: {
                auto serial = ca_state_machine_detail::get_serial(obj);
                auto it = std::find_if(
                    _ledger.begin(), _ledger.end(),
                    [&serial](const ca_ledger_entry& e) { return e.serial == serial; });
                if (it == _ledger.end()) {
                    return error_result("serial_not_found");
                }
                it->revoked_at = ca_state_machine_detail::from_epoch_seconds(
                    obj.at("revoked_at").to_number<std::int64_t>());
                return {};
            }
            case ca_command_type::noop: {
                return {};
            }
            case ca_command_type::record_rpc_tls_ready: {
                const auto* version = obj.if_contains("version");
                if (version == nullptr) {
                    _rpc_tls_ready.insert(obj.at("node_id").to_number<std::uint64_t>());
                    return {};
                }
                if (version->to_number<int>() != k_rpc_tls_ready_textual_version) {
                    throw std::invalid_argument(
                        "ca_state_machine: unknown record_rpc_tls_ready version");
                }
                const auto& text = obj.at("node_id").as_string();
                if (text.empty()) {
                    throw std::invalid_argument(
                        "ca_state_machine: record_rpc_tls_ready with an empty node id");
                }
                _rpc_tls_ready_textual.emplace(text);
                return {};
            }
            case ca_command_type::record_oidc_key: {
                auto key = kythira::oidc::key_record_from_json(obj);
                if (key.retire_after) {
                    throw std::invalid_argument(
                        "ca_state_machine: record_oidc_key with retire_after set");
                }
                advance_oidc_clock(obj.at("now").to_number<std::int64_t>());
                if (std::ranges::any_of(_oidc_keys,
                                        [&](const auto& k) { return k.kid == key.kid; })) {
                    return error_result("duplicate_kid");
                }
                _oidc_keys.push_back(std::move(key));
                return {};
            }
            case ca_command_type::retire_oidc_key: {
                const std::string kid(obj.at("kid").as_string());
                const auto retire_after = obj.at("retire_after").to_number<std::int64_t>();
                advance_oidc_clock(obj.at("now").to_number<std::int64_t>());
                auto it = std::ranges::find(_oidc_keys, kid, &kythira::oidc::oidc_key_record::kid);
                if (it == _oidc_keys.end()) {
                    return error_result("kid_not_found");
                }
                if (it->retire_after) {
                    return error_result("already_retiring");
                }
                it->retire_after = retire_after;
                return {};
            }
            case ca_command_type::record_time_floor: {
                _time_floor = std::max(_time_floor, obj.at("floor").to_number<std::int64_t>());
                return {};
            }
            case ca_command_type::record_intermediate: {
                auto intermediate = ca_state_machine_detail::json_to_intermediate(obj);
                if (std::ranges::any_of(_intermediates, [&](const ca_intermediate& i) {
                        return i.certificate_pem == intermediate.certificate_pem;
                    })) {
                    return error_result("duplicate_intermediate");
                }
                _intermediates.push_back(std::move(intermediate));
                return {};
            }
        }
        throw std::invalid_argument("ca_state_machine: unknown command type");
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        boost::json::object obj;
        obj["bootstrapped"] = _bootstrapped;
        obj["encrypted_ca_key_pem"] = _encrypted_ca_key_pem;
        obj["root_cert_pem"] = _root_cert_pem;
        boost::json::array ledger_arr;
        for (const auto& e : _ledger) {
            ledger_arr.push_back(ca_state_machine_detail::ledger_entry_to_json(e));
        }
        obj["ledger"] = ledger_arr;
        boost::json::array rpc_tls_ready_arr;
        for (auto id : _rpc_tls_ready) {
            rpc_tls_ready_arr.push_back(id);
        }
        obj["rpc_tls_ready"] = rpc_tls_ready_arr;
        // Only when present, so a numeric cluster's snapshot is unchanged.
        if (!_rpc_tls_ready_textual.empty()) {
            boost::json::array textual;
            for (const auto& id : _rpc_tls_ready_textual) {
                textual.emplace_back(id);
            }
            obj["rpc_tls_ready_textual"] = std::move(textual);
        }
        // Likewise only once the issuer has been used, so clusters without
        // --oidc-issuer-url keep their snapshot format.
        if (!_oidc_keys.empty() || _oidc_clock != 0) {
            boost::json::array keys;
            for (const auto& k : _oidc_keys) {
                keys.emplace_back(kythira::oidc::key_record_to_json(k));
            }
            obj["oidc_keys"] = std::move(keys);
            obj["oidc_clock"] = _oidc_clock;
        }
        // Likewise only once a floor has been committed.
        if (_time_floor != 0) {
            obj["time_floor"] = _time_floor;
        }
        // Likewise only once the cluster holds an intermediate.
        if (!_intermediates.empty()) {
            boost::json::array arr;
            for (const auto& i : _intermediates) {
                arr.emplace_back(ca_state_machine_detail::intermediate_to_json(i));
            }
            obj["intermediates"] = std::move(arr);
        }
        return ca_state_machine_detail::bytes_from_json(obj);
    }

    /// Replaces this state with a snapshot's contents.
    ///
    /// Snapshot bytes arrive over Raft RPC (InstallSnapshot) and are treated
    /// as untrusted input: they bypass every check apply() performs (notably
    /// the "already_bootstrapped" guard), so restoring them blindly let
    /// whoever could deliver an InstallSnapshot swap the cluster's root
    /// certificate (which /v1/root-ca serves and RPC TLS trusts), replace the
    /// encrypted CA key (crashing every future leader), or erase revocations.
    /// That is the same shape as the OpenBao/Vault snapshot-restore RCE
    /// (GHSA-j6wc-jpvg-xfxq): restored state trusted as if it had been
    /// validated when first written.
    ///
    /// Once this replica is bootstrapped, a snapshot is accepted only if it
    /// is a legitimate successor of the current state — the replicated log
    /// can never produce anything else:
    ///   - same root certificate and encrypted key, still bootstrapped;
    ///   - every current ledger entry still present with the same
    ///     certificate, and no revocation cleared;
    ///   - every recorded rpc_tls_ready node still recorded;
    ///   - the OIDC key clock not moved backwards, and every current OIDC
    ///     signing key either still present unchanged (apart from gaining a
    ///     retire_after) or retiring with a retire_after the snapshot's clock
    ///     has reached, which is the only way apply() drops one;
    ///   - every current intermediate CA still there, unchanged and in order.
    /// Anything else throws std::invalid_argument WITHOUT modifying state
    /// (node<Types> restores before touching its log, so the rejection
    /// leaves the replica exactly as it was). A fresh, unbootstrapped replica
    /// accepts any well-formed snapshot — it has nothing to compare against.
    auto restore_from_snapshot(const std::vector<std::byte>& snapshot, log_index_t index) -> void {
        bool bootstrapped = false;
        std::string encrypted_ca_key_pem;
        std::string root_cert_pem;
        std::vector<ca_ledger_entry> ledger;
        std::set<std::uint64_t> rpc_tls_ready;
        std::set<std::string> rpc_tls_ready_textual;
        std::vector<kythira::oidc::oidc_key_record> oidc_keys;
        std::int64_t oidc_clock = 0;
        std::int64_t time_floor = 0;
        std::vector<ca_intermediate> intermediates;

        if (!snapshot.empty()) {
            auto obj = ca_state_machine_detail::json_from_bytes(snapshot).as_object();
            bootstrapped = obj.at("bootstrapped").as_bool();
            encrypted_ca_key_pem = std::string(obj.at("encrypted_ca_key_pem").as_string());
            root_cert_pem = std::string(obj.at("root_cert_pem").as_string());
            for (const auto& v : obj.at("ledger").as_array()) {
                ledger.push_back(ca_state_machine_detail::json_to_ledger_entry(v.as_object()));
            }
            // Snapshots taken before this field existed (older log entries)
            // simply have no "rpc_tls_ready" key — treat that as an empty set
            // rather than throwing, so restoring an old snapshot doesn't crash.
            if (auto* v = obj.if_contains("rpc_tls_ready")) {
                for (const auto& e : v->as_array()) {
                    rpc_tls_ready.insert(e.to_number<std::uint64_t>());
                }
            }
            if (auto* v = obj.if_contains("rpc_tls_ready_textual")) {
                for (const auto& e : v->as_array()) {
                    rpc_tls_ready_textual.emplace(e.as_string());
                }
            }
            // Snapshots from before the OIDC issuer have neither field: no
            // keys, and the leader creates the first one after election.
            if (auto* v = obj.if_contains("oidc_keys")) {
                for (const auto& e : v->as_array()) {
                    oidc_keys.push_back(kythira::oidc::key_record_from_json(e.as_object()));
                }
            }
            if (auto* v = obj.if_contains("oidc_clock")) {
                oidc_clock = v->to_number<std::int64_t>();
            }
            // Snapshots from before the time floor have none: 0, no floor.
            if (auto* v = obj.if_contains("time_floor")) {
                time_floor = v->to_number<std::int64_t>();
            }
            // Snapshots from before intermediates have none.
            if (auto* v = obj.if_contains("intermediates")) {
                for (const auto& e : v->as_array()) {
                    intermediates.push_back(
                        ca_state_machine_detail::json_to_intermediate(e.as_object()));
                }
            }
        }

        if (_bootstrapped) {
            auto reject = [](const std::string& why) {
                throw std::invalid_argument("ca_state_machine: refusing snapshot: " + why);
            };
            if (!bootstrapped) {
                reject("it would un-bootstrap an already-bootstrapped CA");
            }
            if (root_cert_pem != _root_cert_pem) {
                reject("it replaces the root certificate");
            }
            if (encrypted_ca_key_pem != _encrypted_ca_key_pem) {
                reject("it replaces the encrypted CA key");
            }
            for (const auto& current : _ledger) {
                auto it = std::find_if(ledger.begin(), ledger.end(), [&](const ca_ledger_entry& e) {
                    return e.serial == current.serial;
                });
                if (it == ledger.end()) {
                    reject("it drops issued serial " + current.serial.to_hex());
                }
                if (it->certificate_pem != current.certificate_pem) {
                    reject("it alters the certificate for serial " + current.serial.to_hex());
                }
                if (current.revoked_at.has_value() && !it->revoked_at.has_value()) {
                    reject("it un-revokes serial " + current.serial.to_hex());
                }
            }
            for (auto id : _rpc_tls_ready) {
                if (!rpc_tls_ready.contains(id)) {
                    reject("it drops rpc_tls_ready for node " + std::to_string(id));
                }
            }
            for (const auto& id : _rpc_tls_ready_textual) {
                if (!rpc_tls_ready_textual.contains(id)) {
                    reject("it drops rpc_tls_ready for node " + id);
                }
            }
            if (oidc_clock < _oidc_clock) {
                reject("it moves the OIDC key clock backwards");
            }
            // A lower floor would let a node whose clock fell back into the
            // gap issue again, which is exactly what the floor prevents.
            if (time_floor < _time_floor) {
                reject("it moves the time floor backwards");
            }
            for (const auto& current : _oidc_keys) {
                auto it =
                    std::ranges::find(oidc_keys, current.kid, &kythira::oidc::oidc_key_record::kid);
                if (it == oidc_keys.end()) {
                    if (!current.retire_after || *current.retire_after > oidc_clock) {
                        reject("it drops OIDC key " + current.kid + " before its retirement");
                    }
                    continue;
                }
                auto unretired = *it;
                unretired.retire_after = current.retire_after;
                if (unretired != current) {
                    reject("it alters OIDC key " + current.kid);
                }
                if (current.retire_after && it->retire_after != current.retire_after) {
                    reject("it changes the retirement of OIDC key " + current.kid);
                }
            }
            // apply() only appends intermediates: the current list must be a
            // prefix of the snapshot's.
            if (intermediates.size() < _intermediates.size() ||
                !std::equal(_intermediates.begin(), _intermediates.end(), intermediates.begin())) {
                reject("it drops or alters an intermediate CA");
            }
        }

        _last_applied_index = index;
        _bootstrapped = bootstrapped;
        _encrypted_ca_key_pem = std::move(encrypted_ca_key_pem);
        _root_cert_pem = std::move(root_cert_pem);
        _ledger = std::move(ledger);
        _rpc_tls_ready = std::move(rpc_tls_ready);
        _rpc_tls_ready_textual = std::move(rpc_tls_ready_textual);
        _oidc_keys = std::move(oidc_keys);
        _oidc_clock = oidc_clock;
        _time_floor = time_floor;
        _intermediates = std::move(intermediates);
    }

    // Not part of the state_machine concept; used by ca_cluster_node's HTTP layer.
    [[nodiscard]] auto has_root_material() const -> bool { return _bootstrapped; }
    [[nodiscard]] auto encrypted_bootstrap_material() const -> const std::string& {
        return _encrypted_ca_key_pem;
    }
    [[nodiscard]] auto root_certificate_pem() const -> const std::string& { return _root_cert_pem; }
    [[nodiscard]] auto ledger() const -> const std::vector<ca_ledger_entry>& { return _ledger; }
    [[nodiscard]] auto last_applied_index() const -> log_index_t { return _last_applied_index; }

    // Requirement 4.2: the set of node ids that have committed their own
    // record_rpc_tls_ready(self) — a node uses this (via read_state()) to
    // decide when every configured peer has switched to CA-issued RPC
    // identity and it is therefore safe to finalize cutover (Requirement 6.2).
    [[nodiscard]] auto rpc_tls_ready_node_ids() const -> std::set<std::uint64_t> {
        return _rpc_tls_ready;
    }

    /// The textual node ids (canonical text) that have committed
    /// record_rpc_tls_ready(self). Separate from the numeric set: a cluster
    /// uses one id kind, and a numeric 7 and a textual "7" are different ids.
    [[nodiscard]] auto rpc_tls_ready_textual_node_ids() const -> const std::set<std::string>& {
        return _rpc_tls_ready_textual;
    }

    /// Whether `node_id` has committed record_rpc_tls_ready(self), for either
    /// id kind.
    template<typename NodeId>
    [[nodiscard]] auto is_rpc_tls_ready(const NodeId& node_id) const -> bool {
        if constexpr (kythira::node_id_traits<NodeId>::is_textual) {
            return _rpc_tls_ready_textual.contains(
                kythira::node_id_traits<NodeId>::to_text(node_id));
        } else {
            return _rpc_tls_ready.contains(static_cast<std::uint64_t>(node_id));
        }
    }

    /// The OIDC issuer's signing keys, retiring ones included (they stay in
    /// the JWKS until pruned). Private keys are sealed.
    [[nodiscard]] auto oidc_keys() const -> const std::vector<kythira::oidc::oidc_key_record>& {
        return _oidc_keys;
    }
    /// The latest leader-stamped time any OIDC command carried.
    [[nodiscard]] auto oidc_clock() const -> std::int64_t { return _oidc_clock; }
    /// The highest committed time floor (Unix seconds), or 0 for none.
    [[nodiscard]] auto time_floor() const -> std::int64_t { return _time_floor; }

    /// Every intermediate CA recorded, oldest first.
    [[nodiscard]] auto intermediates() const -> const std::vector<ca_intermediate>& {
        return _intermediates;
    }
    /// The intermediate of `kind` to sign with at `now` (Unix seconds): the
    /// newest one not yet expired. Null when there is none.
    [[nodiscard]] auto current_intermediate(std::string_view kind, std::int64_t now) const
        -> const ca_intermediate* {
        for (const auto& i : std::views::reverse(_intermediates)) {
            if (i.kind == kind && i.not_after > now) {
                return &i;
            }
        }
        return nullptr;
    }

private:
    // Moves the OIDC clock forward to `now` (never back: a new leader's clock
    // may trail the old one's) and drops keys whose retirement has passed.
    void advance_oidc_clock(std::int64_t now) {
        _oidc_clock = std::max(_oidc_clock, now);
        std::erase_if(_oidc_keys, [this](const kythira::oidc::oidc_key_record& k) {
            return k.retire_after && *k.retire_after <= _oidc_clock;
        });
    }

    [[nodiscard]] static auto error_result(std::string_view error) -> std::vector<std::byte> {
        boost::json::object obj;
        obj["error"] = boost::json::string(error);
        return ca_state_machine_detail::bytes_from_json(obj);
    }

    bool _bootstrapped{false};
    std::string _encrypted_ca_key_pem;  // AES-256-GCM ciphertext + nonce + tag + salt, base64
    std::string _root_cert_pem;         // plaintext — the CA cert itself is public
    std::vector<ca_ledger_entry> _ledger;
    std::set<std::uint64_t> _rpc_tls_ready;
    std::set<std::string> _rpc_tls_ready_textual;
    std::vector<kythira::oidc::oidc_key_record> _oidc_keys;
    std::int64_t _oidc_clock{0};
    std::int64_t _time_floor{0};
    std::vector<ca_intermediate> _intermediates;
    log_index_t _last_applied_index{0};
};

static_assert(kythira::state_machine<ca_state_machine, std::uint64_t>,
              "ca_state_machine must satisfy kythira::state_machine");

}  // namespace raft::testing
