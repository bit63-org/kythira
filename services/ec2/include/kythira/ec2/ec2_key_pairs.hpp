// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_key_pairs.hpp
/// @brief Key pairs (`.kiro/specs/ec2-compatible-api/` task 14,
///        Requirement 13.3): CreateKeyPair, ImportKeyPair, DeleteKeyPair
///        and DescribeKeyPairs, the key-pair group's state machine, and the
///        OpenSSH and fingerprint formats EC2 uses.
///
/// ### Private keys are returned once
///
/// CreateKeyPair generates the key pair on the front end, commits only
/// the public key and its fingerprint, and answers the private key in
/// that one response; nothing in the data layer ever holds it, so no
/// later call, snapshot or log can reveal it. A retried CreateKeyPair is
/// a new key pair (EC2 has no ClientToken here) and fails with
/// `InvalidKeyPair.Duplicate` once the name is taken.
///
/// ### Formats, as EC2 answers them
///
/// - RSA 2048 private keys in PKCS#1 PEM (`BEGIN RSA PRIVATE KEY`), with
///   the fingerprint EC2 gives created RSA keys: the SHA-1 of the PKCS#8
///   DER private key, as colon-separated hex.
/// - ED25519 private keys in OpenSSH's format (`BEGIN OPENSSH PRIVATE
///   KEY`, unencrypted), fingerprinted as OpenSSH does: the base64
///   SHA-256 of the public key blob.
/// - Imported keys: an OpenSSH public key line (`ssh-rsa` or
///   `ssh-ed25519`); RSA keys of 1024 to 16384 bits are fingerprinted as
///   EC2 does for imports, the MD5 of the DER SubjectPublicKeyInfo.
/// - `KeyFormat=ppk` and the PEM and RFC 4716 import forms are refused with
///   UnsupportedOperation until a client suite needs them.
///
/// ### The group
///
/// The key-pair group hands out key pair IDs itself (`key-` and 17 hex
/// digits, a counter in its state), so it needs nothing from the catalog,
/// and enforces one name per account and EC2's quota of 5,000 key pairs
/// per account. A create whose answer was lost and is proposed again
/// finds its name taken, which is what EC2 answers a client that retries a
/// timed-out CreateKeyPair. DeleteKeyPair of a name or ID the account does
/// not have succeeds, as on EC2.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include "proto/ec2_id.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

inline constexpr std::size_t k_max_key_pairs_per_account = 5000;
inline constexpr std::size_t k_max_key_name = 255;
inline constexpr std::string_view k_key_pair_prefix = "key-";

enum class key_type : std::uint8_t {
    rsa = 0,
    ed25519 = 1
};

[[nodiscard]] inline auto key_type_name(key_type t) -> std::string_view {
    return t == key_type::rsa ? "rsa" : "ed25519";
}

struct key_pair_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::string _name{};
    key_type _type = key_type::rsa;
    std::string _fingerprint{};
    std::string _public_key{};  ///< the OpenSSH line, `ssh-rsa AAAA...`
    std::int64_t _created_ms = 0;
    tag_map _tags{};
    friend auto operator==(const key_pair_record&, const key_pair_record&) -> bool = default;
};

/// Stores a key pair under the group's next ID.
struct create_key_pair_command {
    std::string _account{};
    std::string _name{};
    key_type _type = key_type::rsa;
    std::string _fingerprint{};
    std::string _public_key{};
    std::int64_t _created_ms = 0;
    tag_map _tags{};
};

/// Deletes by name or (when `_id` is non-zero) by ID.
struct delete_key_pair_command {
    std::string _account{};
    std::string _name{};
    std::uint64_t _id = 0;
};

using key_pair_command = std::variant<create_key_pair_command, delete_key_pair_command>;

struct key_pair_result {
    std::string _code{};
    std::string _message{};
    std::uint64_t _id = 0;
    [[nodiscard]] auto ok() const -> bool { return _code.empty(); }
};

inline constexpr std::uint8_t k_key_pair_command_version = 1;

[[nodiscard]] inline auto encode_command(const key_pair_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_key_pair_command_version).u8(static_cast<std::uint8_t>(c.index()));
    if (const auto* k = std::get_if<create_key_pair_command>(&c)) {
        w.str(k->_account).str(k->_name).u8(static_cast<std::uint8_t>(k->_type));
        w.str(k->_fingerprint).str(k->_public_key).i64(k->_created_ms).strings(k->_tags);
    } else {
        const auto& d = std::get<delete_key_pair_command>(c);
        w.str(d._account).str(d._name).u64(d._id);
    }
    return w.take();
}

[[nodiscard]] inline auto decode_key_pair_command(std::span<const std::byte> bytes)
    -> key_pair_command {
    codec::reader r(bytes);
    if (r.u8() != k_key_pair_command_version) {
        throw ec2_codec_error("ec2 codec: unknown key pair command version");
    }
    key_pair_command out;
    switch (r.u8()) {
        case 0: {
            create_key_pair_command c;
            c._account = r.str();
            c._name = r.str();
            const auto t = r.u8();
            if (t > static_cast<std::uint8_t>(key_type::ed25519)) {
                throw ec2_codec_error("ec2 codec: unknown key type");
            }
            c._type = static_cast<key_type>(t);
            c._fingerprint = r.str();
            c._public_key = r.str();
            c._created_ms = r.i64();
            c._tags = r.strings();
            out = std::move(c);
            break;
        }
        case 1: {
            delete_key_pair_command c;
            c._account = r.str();
            c._name = r.str();
            c._id = r.u64();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown key pair command");
    }
    r.expect_end("key pair command");
    return out;
}

[[nodiscard]] inline auto encode_key_pair_result(const key_pair_result& r)
    -> std::vector<std::byte> {
    codec::writer w;
    w.str(r._code).str(r._message).u64(r._id);
    return w.take();
}

[[nodiscard]] inline auto decode_key_pair_result(std::span<const std::byte> bytes)
    -> key_pair_result {
    codec::reader r(bytes);
    key_pair_result out;
    out._code = r.str();
    out._message = r.str();
    out._id = r.u64();
    r.expect_end("key pair result");
    return out;
}

class key_pair_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        key_pair_result res;
        try {
            const auto c = decode_key_pair_command(command);
            res = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error& e) {
            res = {._code = std::string(aws_ec2::codes::invalid_parameter_value),
                   ._message = e.what()};
        }
        return encode_key_pair_result(res);
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u64(_next_id).u32(static_cast<std::uint32_t>(_pairs.size()));
        for (const auto& [id, k] : _pairs) {
            w.u64(id).str(k._account).str(k._name).u8(static_cast<std::uint8_t>(k._type));
            w.str(k._fingerprint).str(k._public_key).i64(k._created_ms).strings(k._tags);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown key pair snapshot version");
        }
        const auto next = r.u64();
        std::map<std::uint64_t, key_pair_record> pairs;
        const auto n = r.count(8 + 4 + 4 + 1);
        for (std::uint32_t i = 0; i < n; ++i) {
            key_pair_record k;
            k._id = r.u64();
            k._account = r.str();
            k._name = r.str();
            const auto t = r.u8();
            if (t > static_cast<std::uint8_t>(key_type::ed25519)) {
                throw ec2_codec_error("ec2 codec: unknown key type");
            }
            k._type = static_cast<key_type>(t);
            k._fingerprint = r.str();
            k._public_key = r.str();
            k._created_ms = r.i64();
            k._tags = r.strings();
            if (k._id == 0 || k._id >= next || pairs.contains(k._id)) {
                throw ec2_codec_error("ec2 codec: bad key pair ID in snapshot");
            }
            pairs.emplace(k._id, std::move(k));
        }
        r.expect_end("key pair snapshot");
        _next_id = next;
        _pairs = std::move(pairs);
        _by_name.clear();
        for (const auto& [id, k] : _pairs) {
            _by_name[{k._account, k._name}] = id;
        }
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto pairs() const -> const std::map<std::uint64_t, key_pair_record>& {
        return _pairs;
    }
    [[nodiscard]] auto find(std::string_view account, std::string_view name) const
        -> const key_pair_record* {
        const auto it = _by_name.find(std::pair{std::string(account), std::string(name)});
        return it == _by_name.end() ? nullptr : &_pairs.at(it->second);
    }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    auto apply_one(const create_key_pair_command& c) -> key_pair_result {
        if (c._account.empty() || c._name.empty() || c._fingerprint.empty() ||
            c._public_key.empty()) {
            return {._code = std::string(aws_ec2::codes::invalid_parameter_value),
                    ._message = "The key pair is incomplete."};
        }
        if (find(c._account, c._name) != nullptr) {
            return {._code = "InvalidKeyPair.Duplicate",
                    ._message = "The keypair '" + c._name + "' already exists."};
        }
        const auto owned = static_cast<std::size_t>(std::ranges::count_if(
            _pairs, [&](const auto& kv) { return kv.second._account == c._account; }));
        if (owned >= k_max_key_pairs_per_account) {
            return {._code = "ResourceLimitExceeded",
                    ._message = "You have reached the limit of key pairs for this account."};
        }
        const auto id = _next_id++;
        _pairs.emplace(id, key_pair_record{._id = id,
                                           ._account = c._account,
                                           ._name = c._name,
                                           ._type = c._type,
                                           ._fingerprint = c._fingerprint,
                                           ._public_key = c._public_key,
                                           ._created_ms = c._created_ms,
                                           ._tags = c._tags});
        _by_name[{c._account, c._name}] = id;
        return {._id = id};
    }

    auto apply_one(const delete_key_pair_command& c) -> key_pair_result {
        std::uint64_t id = 0;
        if (c._id != 0) {
            if (const auto it = _pairs.find(c._id);
                it != _pairs.end() && it->second._account == c._account) {
                id = c._id;
            }
        } else if (const auto* k = find(c._account, c._name)) {
            id = k->_id;
        }
        if (id != 0) {
            const auto& k = _pairs.at(id);
            _by_name.erase({k._account, k._name});
            _pairs.erase(id);
        }
        return {._id = id};
    }

    std::uint64_t _next_id = 1;
    std::map<std::uint64_t, key_pair_record> _pairs;
    std::map<std::pair<std::string, std::string>, std::uint64_t> _by_name;
    std::uint64_t _last_applied = 0;
};

// ---- key material ---------------------------------------------------------------

namespace key_detail {

struct pkey_free {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;
struct bio_free {
    void operator()(BIO* b) const { BIO_free(b); }
};
using bio_ptr = std::unique_ptr<BIO, bio_free>;
struct bn_free {
    void operator()(BIGNUM* b) const { BN_free(b); }
};
using bn_ptr = std::unique_ptr<BIGNUM, bn_free>;

[[nodiscard]] inline auto base64(std::span<const std::uint8_t> in) -> std::string {
    std::string out(((in.size() + 2) / 3) * 4 + 1, '\0');
    const auto n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), in.data(),
                                   static_cast<int>(in.size()));
    out.resize(static_cast<std::size_t>(n));
    return out;
}

[[nodiscard]] inline auto unbase64(std::string_view in)
    -> std::optional<std::vector<std::uint8_t>> {
    std::string clean;
    for (const char c : in) {
        if (c != '\n' && c != '\r') {
            clean.push_back(c);
        }
    }
    if (clean.empty() || clean.size() % 4 != 0) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> out(clean.size() / 4 * 3);
    const auto n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(clean.data()),
                                   static_cast<int>(clean.size()));
    if (n < 0) {
        return std::nullopt;
    }
    std::size_t pad = 0;
    for (auto it = clean.rbegin(); it != clean.rend() && *it == '='; ++it) {
        ++pad;
    }
    out.resize(static_cast<std::size_t>(n) - pad);
    return out;
}

[[nodiscard]] inline auto digest(const EVP_MD* md, std::span<const std::uint8_t> in)
    -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned len = 0;
    if (EVP_Digest(in.data(), in.size(), out.data(), &len, md, nullptr) != 1) {
        return {};
    }
    out.resize(len);
    return out;
}

[[nodiscard]] inline auto colon_hex(std::span<const std::uint8_t> in) -> std::string {
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (i != 0) {
            out.push_back(':');
        }
        out.push_back(hex[in[i] >> 4U]);
        out.push_back(hex[in[i] & 0xFU]);
    }
    return out;
}

/// SSH wire encoding (RFC 4251): `string` and `mpint`.
struct ssh_writer {
    std::vector<std::uint8_t> _out;
    auto u32(std::uint32_t v) -> ssh_writer& {
        for (int s = 24; s >= 0; s -= 8) {
            _out.push_back(static_cast<std::uint8_t>(v >> static_cast<unsigned>(s)));
        }
        return *this;
    }
    auto string(std::span<const std::uint8_t> b) -> ssh_writer& {
        u32(static_cast<std::uint32_t>(b.size()));
        _out.insert(_out.end(), b.begin(), b.end());
        return *this;
    }
    auto string(std::string_view s) -> ssh_writer& {
        return string(std::span{reinterpret_cast<const std::uint8_t*>(s.data()), s.size()});
    }
    auto mpint(const BIGNUM* n) -> ssh_writer& {
        std::vector<std::uint8_t> b(static_cast<std::size_t>(BN_num_bytes(n)));
        BN_bn2bin(n, b.data());
        if (!b.empty() && (b.front() & 0x80U) != 0) {
            b.insert(b.begin(), 0);
        }
        return string(b);
    }
};

struct ssh_reader {
    std::span<const std::uint8_t> _in;
    auto string() -> std::optional<std::span<const std::uint8_t>> {
        if (_in.size() < 4) {
            return std::nullopt;
        }
        const std::uint32_t n = (std::uint32_t{_in[0]} << 24U) | (std::uint32_t{_in[1]} << 16U) |
                                (std::uint32_t{_in[2]} << 8U) | _in[3];
        if (_in.size() - 4 < n) {
            return std::nullopt;
        }
        auto out = _in.subspan(4, n);
        _in = _in.subspan(4 + n);
        return out;
    }
};

[[nodiscard]] inline auto rsa_blob(const EVP_PKEY* k) -> std::optional<std::vector<std::uint8_t>> {
    BIGNUM* n = nullptr;
    BIGNUM* e = nullptr;
    if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_N, &n) != 1 ||
        EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e) != 1) {
        BN_free(n);
        return std::nullopt;
    }
    const bn_ptr np{n};
    const bn_ptr ep{e};
    ssh_writer w;
    w.string("ssh-rsa").mpint(e).mpint(n);
    return std::move(w._out);
}

[[nodiscard]] inline auto ed25519_blob(std::span<const std::uint8_t, 32> pub)
    -> std::vector<std::uint8_t> {
    ssh_writer w;
    w.string("ssh-ed25519").string(pub);
    return std::move(w._out);
}

[[nodiscard]] inline auto sha256_fingerprint(std::span<const std::uint8_t> blob) -> std::string {
    return base64(digest(EVP_sha256(), blob));
}

[[nodiscard]] inline auto pem_lines(std::string_view label, std::span<const std::uint8_t> der)
    -> std::string {
    const auto b = base64(der);
    std::string out = "-----BEGIN " + std::string(label) + "-----\n";
    for (std::size_t i = 0; i < b.size(); i += 70) {
        out += b.substr(i, 70) + "\n";
    }
    out += "-----END " + std::string(label) + "-----\n";
    return out;
}

}  // namespace key_detail

/// A generated key pair: what is committed and what is answered once.
struct generated_key {
    std::string _private_key;
    std::string _public_key;  ///< OpenSSH line
    std::string _fingerprint;
};

/// Generates a key of type `t` (nullopt when OpenSSL fails).
[[nodiscard]] inline auto generate_key(key_type t) -> std::optional<generated_key> {
    using namespace key_detail;
    generated_key out;
    if (t == key_type::rsa) {
        const pkey_ptr k{EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", std::size_t{2048})};
        if (!k) {
            return std::nullopt;
        }
        const bio_ptr bio{BIO_new(BIO_s_mem())};
        if (!bio || PEM_write_bio_PrivateKey_traditional(bio.get(), k.get(), nullptr, nullptr, 0,
                                                         nullptr, nullptr) != 1) {
            return std::nullopt;
        }
        char* data = nullptr;
        const auto len = BIO_get_mem_data(bio.get(), &data);
        out._private_key.assign(data, static_cast<std::size_t>(len));
        PKCS8_PRIV_KEY_INFO* p8 = EVP_PKEY2PKCS8(k.get());
        if (p8 == nullptr) {
            return std::nullopt;
        }
        unsigned char* der = nullptr;
        const auto der_len = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
        PKCS8_PRIV_KEY_INFO_free(p8);
        if (der_len <= 0) {
            return std::nullopt;
        }
        out._fingerprint =
            colon_hex(digest(EVP_sha1(), std::span{der, static_cast<std::size_t>(der_len)}));
        OPENSSL_clear_free(der, static_cast<std::size_t>(der_len));
        const auto blob = rsa_blob(k.get());
        if (!blob) {
            return std::nullopt;
        }
        out._public_key = "ssh-rsa " + base64(*blob);
        return out;
    }
    const pkey_ptr k{EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519")};
    if (!k) {
        return std::nullopt;
    }
    std::array<std::uint8_t, 32> pub{};
    std::array<std::uint8_t, 32> seed{};
    std::size_t pub_len = pub.size();
    std::size_t seed_len = seed.size();
    if (EVP_PKEY_get_raw_public_key(k.get(), pub.data(), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(k.get(), seed.data(), &seed_len) != 1) {
        return std::nullopt;
    }
    const auto blob = ed25519_blob(pub);
    out._public_key = "ssh-ed25519 " + base64(blob);
    out._fingerprint = sha256_fingerprint(blob);
    // OpenSSH's private key format (PROTOCOL.key), unencrypted.
    std::uint32_t check = 0;
    RAND_bytes(reinterpret_cast<unsigned char*>(&check), sizeof check);
    ssh_writer priv;
    priv.u32(check).u32(check).string("ssh-ed25519").string(pub);
    std::array<std::uint8_t, 64> both{};
    std::ranges::copy(seed, both.begin());
    std::ranges::copy(pub, both.begin() + 32);
    priv.string(both).string("");
    for (std::uint8_t pad = 1; priv._out.size() % 8 != 0; ++pad) {
        priv._out.push_back(pad);
    }
    ssh_writer file;
    static constexpr std::string_view magic{"openssh-key-v1\0", 15};
    file._out.assign(magic.begin(), magic.end());
    file.string("none").string("none").string("").u32(1).string(blob).string(priv._out);
    out._private_key = pem_lines("OPENSSH PRIVATE KEY", file._out);
    OPENSSL_cleanse(seed.data(), seed.size());
    OPENSSL_cleanse(both.data(), both.size());
    OPENSSL_cleanse(priv._out.data(), priv._out.size());
    return out;
}

/// A parsed import: its type, normalized OpenSSH line and fingerprint.
struct imported_key {
    key_type _type = key_type::rsa;
    std::string _public_key;
    std::string _fingerprint;
};

/// Reads an OpenSSH public key line (`<type> <base64> [comment]`).
[[nodiscard]] inline auto import_key(std::string_view text) -> std::optional<imported_key> {
    using namespace key_detail;
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) {
        text.remove_suffix(1);
    }
    const auto sp = text.find(' ');
    if (sp == std::string_view::npos) {
        return std::nullopt;
    }
    const auto type = text.substr(0, sp);
    auto rest = text.substr(sp + 1);
    const auto sp2 = rest.find(' ');
    const auto b64 = rest.substr(0, sp2);
    const auto blob = unbase64(b64);
    if (!blob) {
        return std::nullopt;
    }
    ssh_reader r{*blob};
    const auto inner = r.string();
    if (!inner ||
        std::string_view(reinterpret_cast<const char*>(inner->data()), inner->size()) != type) {
        return std::nullopt;
    }
    imported_key out;
    if (type == "ssh-ed25519") {
        const auto pub = r.string();
        if (!pub || pub->size() != 32 || !r._in.empty()) {
            return std::nullopt;
        }
        out._type = key_type::ed25519;
        out._fingerprint = sha256_fingerprint(*blob);
    } else if (type == "ssh-rsa") {
        const auto e = r.string();
        const auto n = r.string();
        if (!e || !n || !r._in.empty() || e->empty() || n->empty()) {
            return std::nullopt;
        }
        const bn_ptr eb{BN_bin2bn(e->data(), static_cast<int>(e->size()), nullptr)};
        const bn_ptr nb{BN_bin2bn(n->data(), static_cast<int>(n->size()), nullptr)};
        if (!eb || !nb || BN_num_bits(nb.get()) < 1024 || BN_num_bits(nb.get()) > 16384 ||
            BN_is_odd(eb.get()) == 0) {
            return std::nullopt;
        }
        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
        if (bld == nullptr) {
            return std::nullopt;
        }
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, nb.get());
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, eb.get());
        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
        OSSL_PARAM_BLD_free(bld);
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
        EVP_PKEY* raw = nullptr;
        const bool made = params != nullptr && ctx != nullptr && EVP_PKEY_fromdata_init(ctx) == 1 &&
                          EVP_PKEY_fromdata(ctx, &raw, EVP_PKEY_PUBLIC_KEY, params) == 1;
        EVP_PKEY_CTX_free(ctx);
        OSSL_PARAM_free(params);
        const pkey_ptr k{raw};
        if (!made) {
            return std::nullopt;
        }
        unsigned char* der = nullptr;
        const auto der_len = i2d_PUBKEY(k.get(), &der);
        if (der_len <= 0) {
            return std::nullopt;
        }
        out._fingerprint =
            colon_hex(digest(EVP_md5(), std::span{der, static_cast<std::size_t>(der_len)}));
        OPENSSL_free(der);
        out._type = key_type::rsa;
    } else {
        return std::nullopt;
    }
    out._public_key = std::string(type) + " " + std::string(b64);
    return out;
}

// ---- the service -------------------------------------------------------------------

/// The key-pair group, as the service reaches it.
class key_pair_store {
public:
    key_pair_store() = default;
    key_pair_store(const key_pair_store&) = delete;
    key_pair_store(key_pair_store&&) = delete;
    auto operator=(const key_pair_store&) -> key_pair_store& = delete;
    auto operator=(key_pair_store&&) -> key_pair_store& = delete;
    virtual ~key_pair_store() = default;

    virtual auto submit(const key_pair_command& c) -> std::optional<key_pair_result> = 0;
    virtual auto read(const std::function<void(const key_pair_state_machine&)>& f) const
        -> void = 0;
};

/// The in-process store `ec2_node` serves key pairs from.
class local_key_pair_store final : public key_pair_store {
public:
    auto submit(const key_pair_command& c) -> std::optional<key_pair_result> override {
        const std::scoped_lock lock(_mutex);
        return decode_key_pair_result(_sm.apply(encode_command(c), ++_index));
    }
    auto read(const std::function<void(const key_pair_state_machine&)>& f) const -> void override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
    }

private:
    mutable std::mutex _mutex;
    key_pair_state_machine _sm;
    std::uint64_t _index = 0;
};

class key_pair_service {
public:
    explicit key_pair_service(key_pair_store& store) : _store(store) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("CreateKeyPair", bind(&key_pair_service::prepare_create, &key_pair_service::create));
        fe.on("ImportKeyPair", bind(&key_pair_service::prepare_import, &key_pair_service::import));
        fe.on("DeleteKeyPair", bind(&key_pair_service::prepare_delete, &key_pair_service::remove));
        fe.on("DescribeKeyPairs",
              operation_handler{
                  [](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                      return authz_plan{};
                  },
                  [this](call_context& c, const aws_ec2::params& p) { return describe(c, p); }});
    }

private:
    key_pair_store& _store;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    [[nodiscard]] static auto invalid(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(m));
    }

    static auto key_name(const aws_ec2::params& p) -> aws_ec2::result<std::string> {
        const auto v = p.get("KeyName");
        if (!v || v->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter KeyName");
        }
        if (v->size() > k_max_key_name || std::ranges::any_of(*v, [](char c) {
                return static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7E;
            })) {
            return invalid("Value (" + std::string(*v) +
                           ") for parameter keyName is invalid. Key names are at most 255 "
                           "ASCII characters.");
        }
        return std::string(*v);
    }

    static auto tags_of(const aws_ec2::params& p) -> aws_ec2::result<tag_map> {
        auto all = tags_on_create(p, {"key-pair"});
        if (!all) {
            return all.err();
        }
        const auto it = all->find("key-pair");
        return it == all->end() ? tag_map{} : it->second;
    }

    static auto plan_for_create(const call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto name = key_name(p);
        if (!name) {
            return name.err();
        }
        auto tags = tags_of(p);
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("key-pair", *name);
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "key-pair", *name, to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_create(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        const auto type = p.get("KeyType").value_or("rsa");
        if (type != "rsa" && type != "ed25519") {
            return invalid("Value (" + std::string(type) + ") for parameter keyType is invalid.");
        }
        const auto format = p.get("KeyFormat").value_or("pem");
        if (format == "ppk") {
            return aws_ec2::make_error(aws_ec2::codes::unsupported_operation,
                                       "KeyFormat ppk is not supported; use pem.");
        }
        if (format != "pem") {
            return invalid("Value (" + std::string(format) +
                           ") for parameter keyFormat is invalid.");
        }
        return plan_for_create(ctx, p);
    }

    auto prepare_import(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        if (const auto m = p.get("PublicKeyMaterial"); !m || m->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter "
                                       "PublicKeyMaterial");
        }
        return plan_for_create(ctx, p);
    }

    auto prepare_delete(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        const auto name = p.get("KeyName");
        const auto id = p.get("KeyPairId");
        if (!name && !id) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter KeyName or "
                                       "KeyPairId");
        }
        std::string resource(name.value_or(""));
        if (id) {
            const auto n = ak::proto::parse_ec2_id(k_key_pair_prefix, *id);
            if (!n) {
                return aws_ec2::make_error("InvalidKeyPair.Malformed",
                                           "Invalid id: \"" + std::string(*id) + "\"");
            }
            _store.read([&](const key_pair_state_machine& sm) {
                if (const auto it = sm.pairs().find(*n);
                    it != sm.pairs().end() && it->second._account == ctx._principal.account) {
                    resource = it->second._name;
                }
            });
        }
        tag_map tags;
        _store.read([&](const key_pair_state_machine& sm) {
            if (const auto* k = sm.find(ctx._principal.account, resource)) {
                tags = k->_tags;
            }
        });
        authz_plan plan;
        auto& c = plan.on("key-pair", resource.empty() ? std::string("*") : resource);
        c._resource_tags = to_pairs(tags);
        return plan;
    }

    auto commit(const call_context& ctx, const aws_ec2::params& p, key_type type,
                std::string fingerprint, std::string public_key) -> aws_ec2::result<std::uint64_t> {
        create_key_pair_command c;
        c._account = ctx._principal.account;
        c._name = *key_name(p);
        c._type = type;
        c._fingerprint = std::move(fingerprint);
        c._public_key = std::move(public_key);
        c._created_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
        c._tags = *tags_of(p);
        const auto r = _store.submit(c);
        if (!r) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The request could not be committed in time; retry it.");
        }
        if (!r->ok()) {
            return aws_ec2::make_error(r->_code, r->_message);
        }
        return r->_id;
    }

    [[nodiscard]] auto answer(std::uint64_t id, const std::string& extra) const -> std::string {
        std::string out;
        _store.read([&](const key_pair_state_machine& sm) {
            const auto& k = sm.pairs().at(id);
            aws_query::xml_writer w;
            w.element("keyName", k._name)
                .element("keyFingerprint", k._fingerprint)
                .element("keyPairId", ak::proto::ec2_id(k_key_pair_prefix, k._id));
            aws_ec2::tag_set(w, k._tags);
            out = w.str() + extra;
        });
        return out;
    }

    auto create(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto type =
            p.get("KeyType").value_or("rsa") == "ed25519" ? key_type::ed25519 : key_type::rsa;
        auto key = generate_key(type);
        if (!key) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The key pair could not be generated.");
        }
        auto id = commit(ctx, p, type, key->_fingerprint, key->_public_key);
        if (!id) {
            OPENSSL_cleanse(key->_private_key.data(), key->_private_key.size());
            return id.err();
        }
        aws_query::xml_writer w;
        w.element("keyMaterial", key->_private_key);
        OPENSSL_cleanse(key->_private_key.data(), key->_private_key.size());
        return answer(*id, w.str());
    }

    auto import(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto material = key_detail::unbase64(*p.get("PublicKeyMaterial"));
        const auto parsed =
            material
                ? import_key({reinterpret_cast<const char*>(material->data()), material->size()})
                : std::nullopt;
        if (!parsed) {
            return aws_ec2::make_error("InvalidKeyPair.Format",
                                       "Key is not in valid OpenSSH public key format");
        }
        auto id = commit(ctx, p, parsed->_type, parsed->_fingerprint, parsed->_public_key);
        if (!id) {
            return id.err();
        }
        return answer(*id, {});
    }

    auto remove(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        delete_key_pair_command c;
        c._account = ctx._principal.account;
        c._name = std::string(p.get("KeyName").value_or(""));
        if (const auto id = p.get("KeyPairId")) {
            c._id = ak::proto::parse_ec2_id(k_key_pair_prefix, *id).value_or(0);
        }
        const auto r = _store.submit(c);
        if (!r) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The request could not be committed in time; retry it.");
        }
        aws_query::xml_writer w;
        w.element("return", "true");
        if (r->_id != 0) {
            w.element("keyPairId", ak::proto::ec2_id(k_key_pair_prefix, r->_id));
        }
        return w.str();
    }

    auto describe(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fs = filter_set::read(p, {"fingerprint", "key-name", "key-pair-id", "key-type",
                                             "tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        const auto names = p.list("KeyName");
        const auto ids = p.list("KeyPairId");
        if (!names) {
            return names.err();
        }
        if (!ids) {
            return ids.err();
        }
        const auto with_public = p.boolean("IncludePublicKey");
        if (!with_public) {
            return with_public.err();
        }
        std::string out = "<keySet>";
        std::optional<aws_ec2::error> missing;
        _store.read([&](const key_pair_state_machine& sm) {
            std::set<std::string> found_names;
            std::set<std::string> found_ids;
            for (const auto& [id, k] : sm.pairs()) {
                if (k._account != ctx._principal.account) {
                    continue;
                }
                const auto rendered = ak::proto::ec2_id(k_key_pair_prefix, id);
                const bool named = std::ranges::find(*names, k._name) != names->end();
                const bool by_id = std::ranges::find(*ids, rendered) != ids->end();
                if ((!names->empty() || !ids->empty()) && !named && !by_id) {
                    continue;
                }
                if (named) {
                    found_names.insert(k._name);
                }
                if (by_id) {
                    found_ids.insert(rendered);
                }
                const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                    if (n == "fingerprint") {
                        return {k._fingerprint};
                    }
                    if (n == "key-name") {
                        return {k._name};
                    }
                    if (n == "key-pair-id") {
                        return {rendered};
                    }
                    return {std::string(key_type_name(k._type))};
                };
                if (!fs->matches(fields, k._tags)) {
                    continue;
                }
                aws_query::xml_writer w;
                w.open("item")
                    .element("keyPairId", rendered)
                    .element("keyName", k._name)
                    .element("keyFingerprint", k._fingerprint)
                    .element("keyType", key_type_name(k._type));
                aws_ec2::tag_set(w, k._tags);
                if (with_public->value_or(false)) {
                    w.element("publicKey", k._public_key);
                }
                w.element("createTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                            std::chrono::milliseconds(k._created_ms))));
                w.close();
                out += w.str();
            }
            for (const auto& n : *names) {
                if (!found_names.contains(n)) {
                    missing = aws_ec2::make_error("InvalidKeyPair.NotFound",
                                                  "The key pair '" + n + "' does not exist");
                    return;
                }
            }
            for (const auto& i : *ids) {
                if (!found_ids.contains(i)) {
                    missing = aws_ec2::make_error("InvalidKeyPair.NotFound",
                                                  "The key pair '" + i + "' does not exist");
                    return;
                }
            }
        });
        if (missing) {
            return *missing;
        }
        return out + "</keySet>";
    }
};

}  // namespace kythira::ec2
