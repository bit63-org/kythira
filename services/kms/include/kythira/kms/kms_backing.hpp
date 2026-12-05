// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The KMS's backing keys on a PKCS#11 token (.kiro/specs/kms-compatible-api/
// task 5, Requirements 4.1-4.5): the virtual HSM's `kms` token when
// co-located ("hsm.pkcs11"), the virtual HSM's client library, or any
// other PKCS#11 module, all through core's pkcs11::backend.
//
// Every backing key is a token object, private, sensitive and not
// extractable, generated on the token and labelled `kms:<key-id>:<version>`
// (with the same bytes as CKA_ID, which pairs an asymmetric key's halves).
// The catalog records the handle the token gave; the label is how the
// orphan sweep and a module whose handles change across sessions find it
// again. Key material never leaves the token, so nothing here can log or
// return it.
//
// Failures are backing_error. `unavailable` is a sealed or unreachable
// HSM (the virtual HSM answers CKR_DEVICE_ERROR while sealed): the API
// answers KMSInternalException (4.5). `unsupported` is a mechanism the
// module lacks: UnsupportedOperationException (4.3).

#include <kythira/kms/kms_catalog.hpp>
#include <kythira/kms/kms_ciphertext.hpp>
#include <kythira/kms/kms_public_key.hpp>

#include <raft/pkcs11_module.hpp>

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace kythira::kms {

class backing_error : public std::runtime_error {
public:
    enum class kind : std::uint8_t {
        unavailable,  // sealed, unreachable, not logged in
        unsupported,  // the module lacks the mechanism
        failed,       // anything else
    };

    backing_error(kind k, CK_RV rv, const std::string& what)
        : std::runtime_error(what), _kind(k), _rv(rv) {}

    [[nodiscard]] auto which() const noexcept -> kind { return _kind; }
    [[nodiscard]] auto rv() const noexcept -> CK_RV { return _rv; }

private:
    kind _kind;
    CK_RV _rv;
};

[[nodiscard]] inline auto classify_rv(CK_RV rv) -> backing_error::kind {
    if (kythira::pkcs11::session_lost(rv) || rv == CKR_GENERAL_ERROR || rv == CKR_PIN_INCORRECT ||
        rv == CKR_PIN_LOCKED) {
        return backing_error::kind::unavailable;
    }
    if (rv == CKR_MECHANISM_INVALID || rv == CKR_MECHANISM_PARAM_INVALID ||
        rv == CKR_FUNCTION_NOT_SUPPORTED || rv == CKR_CURVE_NOT_SUPPORTED ||
        rv == CKR_KEY_SIZE_RANGE) {
        return backing_error::kind::unsupported;
    }
    return backing_error::kind::failed;
}

/// A backing key's label, `kms:<key-id>:<version>`.
[[nodiscard]] inline auto backing_label(std::string_view key_id, std::uint32_t version)
    -> std::string {
    return "kms:" + std::string(key_id) + ":" + std::to_string(version);
}

struct backing_ref {
    std::string key_id;
    std::uint32_t version = 0;

    auto operator<=>(const backing_ref&) const = default;
};

/// The key id and version a label names, or nullopt for a label that is
/// not a KMS backing key's.
[[nodiscard]] inline auto parse_backing_label(std::string_view label)
    -> std::optional<backing_ref> {
    if (!label.starts_with("kms:")) {
        return std::nullopt;
    }
    label.remove_prefix(4);
    const auto colon = label.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 == label.size()) {
        return std::nullopt;
    }
    backing_ref r;
    r.key_id = std::string(label.substr(0, colon));
    const auto digits = label.substr(colon + 1);
    const auto [p, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), r.version);
    if (ec != std::errc{} || p != digits.data() + digits.size() || r.version == 0) {
        return std::nullopt;
    }
    return r;
}

namespace detail {

// DER ECParameters: the named curve's OID.
inline constexpr std::array<std::uint8_t, 10> ec_p256{0x06, 0x08, 0x2A, 0x86, 0x48,
                                                      0xCE, 0x3D, 0x03, 0x01, 0x07};
inline constexpr std::array<std::uint8_t, 7> ec_p384{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22};
inline constexpr std::array<std::uint8_t, 7> ec_p521{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23};
inline constexpr std::array<std::uint8_t, 7> ec_secp256k1{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A};

[[nodiscard]] inline auto label_bytes(const std::string& label) -> std::span<const std::uint8_t> {
    return {reinterpret_cast<const std::uint8_t*>(label.data()), label.size()};
}

}  // namespace detail

/// The HMAC key length AWS uses for an HMAC spec, in bytes.
[[nodiscard]] constexpr auto hmac_key_bytes(key_spec s) -> CK_ULONG {
    switch (s) {
        case key_spec::hmac_224:
            return 28;
        case key_spec::hmac_256:
            return 32;
        case key_spec::hmac_384:
            return 48;
        case key_spec::hmac_512:
            return 64;
        default:
            return 0;
    }
}

/// What AES-GCM made of a plaintext: the nonce the token generated, the
/// ciphertext and the tag.
struct gcm_sealed {
    std::array<std::uint8_t, k_gcm_nonce_size> nonce{};
    std::vector<std::uint8_t> ciphertext;
    std::array<std::uint8_t, k_gcm_tag_size> tag{};
};

/// The KMS's backing keys on one token, through one logged-in session.
/// Thread-safe: calls are serialized on the session, which is reopened
/// (and the call retried once) when the module lost it.
///
/// With a process lock, each call also holds an exclusive flock on that
/// file, so processes sharing a library that is not safe across processes
/// take turns. SoftHSM2 2.6's file store is one: a process that indexes
/// the token directory while another is creating an object can drop that
/// object from its view or persist it half built (CKA_TOKEN false, no
/// label), so a key one node generated is missing on the next. Its
/// generation number also needs a search before each creation (see
/// refresh_view).
class backing_store {
public:
    backing_store(std::shared_ptr<kythira::pkcs11::backend> backend, CK_SLOT_ID slot,
                  std::string pin, const std::filesystem::path& process_lock = {})
        : _b(std::move(backend)), _slot(slot), _pin(std::move(pin)) {
        if (!_b) {
            throw std::invalid_argument("kms backing_store: no backend");
        }
        if (!process_lock.empty()) {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg): POSIX open
            _lock_fd = ::open(process_lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
            if (_lock_fd < 0) {
                throw std::system_error(errno, std::generic_category(),
                                        "kms backing_store: open " + process_lock.string());
            }
        }
    }

    backing_store(const backing_store&) = delete;
    auto operator=(const backing_store&) -> backing_store& = delete;
    backing_store(backing_store&&) = delete;
    auto operator=(backing_store&&) -> backing_store& = delete;
    ~backing_store() {
        if (_session) {
            try {
                const process_turn turn(_lock_fd);
                _b->close_session(*_session);
            } catch (...) {  // NOLINT(bugprone-empty-catch): closing is best effort
            }
        }
        if (_lock_fd >= 0) {
            ::close(_lock_fd);
        }
    }

    /// Generates the backing key for `key_id`'s `version` (Requirement
    /// 4.1). Returns the handle of the secret or private key.
    auto generate(std::string_view key_id, std::uint32_t version, key_spec spec, key_usage usage)
        -> std::uint64_t {
        if (!usage_allowed(spec, usage)) {
            throw std::invalid_argument("kms backing_store: usage not allowed for the key spec");
        }
        const auto label = backing_label(key_id, version);
        return call([&](CK_SESSION_HANDLE s) -> std::uint64_t {
            using kythira::pkcs11::attribute;
            refresh_view(s, label);
            const auto id = detail::label_bytes(label);
            std::vector<attribute> priv{
                attribute::of_bool(CKA_TOKEN, true),     attribute::of_bool(CKA_PRIVATE, true),
                attribute::of_bool(CKA_SENSITIVE, true), attribute::of_bool(CKA_EXTRACTABLE, false),
                attribute::of_string(CKA_LABEL, label),  attribute::of_bytes(CKA_ID, id),
                attribute::of_bool(CKA_DERIVE, false)};
            if (is_symmetric(spec) || hmac_key_bytes(spec) != 0) {
                const bool aes = is_symmetric(spec);
                priv.push_back(attribute::of_ulong(CKA_CLASS, CKO_SECRET_KEY));
                priv.push_back(
                    attribute::of_ulong(CKA_KEY_TYPE, aes ? CKK_AES : CKK_GENERIC_SECRET));
                priv.push_back(attribute::of_ulong(CKA_VALUE_LEN, aes ? 32 : hmac_key_bytes(spec)));
                priv.push_back(attribute::of_bool(CKA_ENCRYPT, aes));
                priv.push_back(attribute::of_bool(CKA_DECRYPT, aes));
                priv.push_back(attribute::of_bool(CKA_SIGN, !aes));
                priv.push_back(attribute::of_bool(CKA_VERIFY, !aes));
                priv.push_back(attribute::of_bool(CKA_WRAP, false));
                priv.push_back(attribute::of_bool(CKA_UNWRAP, false));
                CK_MECHANISM m{aes ? CKM_AES_KEY_GEN : CKM_GENERIC_SECRET_KEY_GEN, nullptr, 0};
                return _b->generate_key(s, m, priv);
            }
            const bool rsa = spec == key_spec::rsa_2048 || spec == key_spec::rsa_3072 ||
                             spec == key_spec::rsa_4096;
            const bool sign = usage == key_usage::sign_verify;
            std::vector<attribute> pub{
                attribute::of_bool(CKA_TOKEN, true), attribute::of_string(CKA_LABEL, label),
                attribute::of_bytes(CKA_ID, id), attribute::of_bool(CKA_VERIFY, sign)};
            priv.push_back(attribute::of_bool(CKA_SIGN, sign));
            if (rsa) {
                pub.push_back(attribute::of_bool(CKA_ENCRYPT, !sign));
                pub.push_back(attribute::of_bool(CKA_WRAP, false));
                priv.push_back(attribute::of_bool(CKA_DECRYPT, !sign));
                priv.push_back(attribute::of_bool(CKA_UNWRAP, false));
                const CK_ULONG bits = spec == key_spec::rsa_2048   ? 2048
                                      : spec == key_spec::rsa_3072 ? 3072
                                                                   : 4096;
                pub.push_back(attribute::of_ulong(CKA_MODULUS_BITS, bits));
                pub.push_back(
                    attribute::of_bytes(CKA_PUBLIC_EXPONENT, std::array<std::uint8_t, 3>{1, 0, 1}));
            } else {
                std::span<const std::uint8_t> curve;
                switch (spec) {
                    case key_spec::ecc_nist_p256:
                        curve = detail::ec_p256;
                        break;
                    case key_spec::ecc_nist_p384:
                        curve = detail::ec_p384;
                        break;
                    case key_spec::ecc_nist_p521:
                        curve = detail::ec_p521;
                        break;
                    default:
                        curve = detail::ec_secp256k1;
                        break;
                }
                pub.push_back(attribute::of_bytes(CKA_EC_PARAMS, curve));
            }
            CK_MECHANISM m{rsa ? CKM_RSA_PKCS_KEY_PAIR_GEN : CKM_EC_KEY_PAIR_GEN, nullptr, 0};
            return _b->generate_key_pair(s, m, pub, priv).second;
        });
    }

    /// The secret or private key `key_id`'s `version` has on the token.
    [[nodiscard]] auto find(std::string_view key_id, std::uint32_t version)
        -> std::optional<std::uint64_t> {
        const auto label = backing_label(key_id, version);
        return call([&](CK_SESSION_HANDLE s) -> std::optional<std::uint64_t> {
            using kythira::pkcs11::attribute;
            for (const CK_OBJECT_CLASS cls : {CKO_SECRET_KEY, CKO_PRIVATE_KEY}) {
                const std::array tmpl{attribute::of_ulong(CKA_CLASS, cls),
                                      attribute::of_string(CKA_LABEL, label)};
                const auto found = _b->find_objects(s, tmpl);
                if (!found.empty()) {
                    return found.front();
                }
            }
            return std::nullopt;
        });
    }

    /// Every KMS backing key on the token, for the orphan sweep: the
    /// secret and private keys whose label is a backing label.
    [[nodiscard]] auto list() -> std::vector<backing_ref> {
        return call([&](CK_SESSION_HANDLE s) {
            using kythira::pkcs11::attribute;
            std::vector<backing_ref> out;
            for (const CK_OBJECT_CLASS cls : {CKO_SECRET_KEY, CKO_PRIVATE_KEY}) {
                const std::array tmpl{attribute::of_ulong(CKA_CLASS, cls)};
                for (const auto o : _b->find_objects(s, tmpl)) {
                    const std::array<CK_ATTRIBUTE_TYPE, 1> types{CKA_LABEL};
                    const auto v = _b->get_attributes(s, o, types);
                    if (!v.empty() && v[0]) {
                        const std::string label(v[0]->begin(), v[0]->end());
                        if (auto r = parse_backing_label(label)) {
                            out.push_back(std::move(*r));
                        }
                    }
                }
            }
            std::ranges::sort(out);
            return out;
        });
    }

    /// Destroys every object labelled for `key_id`'s `version` (both halves
    /// of a pair). Destroying what is already gone is not an error, so the
    /// deletion job can retry after a leader change (Requirement 9.4).
    auto destroy(std::string_view key_id, std::uint32_t version) -> void {
        const auto label = backing_label(key_id, version);
        call([&](CK_SESSION_HANDLE s) {
            using kythira::pkcs11::attribute;
            for (const CK_OBJECT_CLASS cls : {CKO_SECRET_KEY, CKO_PRIVATE_KEY, CKO_PUBLIC_KEY}) {
                _handles.erase(label + "#" + std::to_string(cls));
            }
            _public_keys.erase(label);
            const std::array tmpl{attribute::of_string(CKA_LABEL, label)};
            for (const auto o : _b->find_objects(s, tmpl)) {
                _b->destroy_object(s, o);
            }
            return 0;
        });
    }

    [[nodiscard]] auto backend() const -> kythira::pkcs11::backend& { return *_b; }

    /// `length` bytes from the token's random number generator.
    [[nodiscard]] auto random(std::size_t length) -> std::vector<std::uint8_t> {
        return call([&](CK_SESSION_HANDLE s) { return _b->generate_random(s, length); });
    }

    /// Encrypts `plain` under `key_id`'s `version` with AES-256-GCM, a
    /// nonce from the token's generator and `aad` as additional data
    /// (Requirement 5.2). The key never leaves the token.
    [[nodiscard]] auto gcm_encrypt(std::string_view key_id, std::uint32_t version,
                                   std::span<const std::uint8_t> plain,
                                   std::span<const std::uint8_t> aad) -> gcm_sealed {
        return call([&](CK_SESSION_HANDLE s) {
            gcm_sealed out;
            const auto nonce = _b->generate_random(s, out.nonce.size());
            if (nonce.size() != out.nonce.size()) {
                throw backing_error(backing_error::kind::failed, CKR_FUNCTION_FAILED,
                                    "kms backing store: short random");
            }
            std::ranges::copy(nonce, out.nonce.begin());
            auto params = gcm_params(out.nonce, aad);
            const CK_MECHANISM m{CKM_AES_GCM, &params, sizeof params};
            const auto sealed = with_key(s, key_id, version, [&](CK_OBJECT_HANDLE k) {
                return _b->encrypt(s, m, k, plain);
            });
            if (sealed.size() != plain.size() + k_gcm_tag_size) {
                throw backing_error(backing_error::kind::failed, CKR_FUNCTION_FAILED,
                                    "kms backing store: AES-GCM output of the wrong length");
            }
            out.ciphertext.assign(sealed.begin(),
                                  sealed.end() - static_cast<std::ptrdiff_t>(k_gcm_tag_size));
            std::copy(sealed.end() - static_cast<std::ptrdiff_t>(k_gcm_tag_size), sealed.end(),
                      out.tag.begin());
            return out;
        });
    }

    /// The plaintext of what gcm_encrypt made, or nullopt when the tag does
    /// not check (the ciphertext, nonce, tag or additional data changed).
    [[nodiscard]] auto gcm_decrypt(std::string_view key_id, std::uint32_t version,
                                   const gcm_sealed& sealed, std::span<const std::uint8_t> aad)
        -> std::optional<std::vector<std::uint8_t>> {
        std::vector<std::uint8_t> in(sealed.ciphertext);
        in.insert(in.end(), sealed.tag.begin(), sealed.tag.end());
        return call([&](CK_SESSION_HANDLE s) -> std::optional<std::vector<std::uint8_t>> {
            auto params = gcm_params(sealed.nonce, aad);
            const CK_MECHANISM m{CKM_AES_GCM, &params, sizeof params};
            try {
                return with_key(s, key_id, version,
                                [&](CK_OBJECT_HANDLE k) { return _b->decrypt(s, m, k, in); });
            } catch (const kythira::pkcs11::error& e) {
                if (e.rv() == CKR_ENCRYPTED_DATA_INVALID ||
                    e.rv() == CKR_ENCRYPTED_DATA_LEN_RANGE) {
                    return std::nullopt;
                }
                // Some modules (SoftHSM2 2.6) answer a failed tag with
                // CKR_GENERAL_ERROR. When the session still works, the data
                // was at fault, not the device.
                if (e.rv() == CKR_GENERAL_ERROR && session_works(s)) {
                    return std::nullopt;
                }
                throw;
            }
        });
    }

    /// Runs `f` on the logged-in session; for the cryptographic calls of
    /// later tasks.
    template<typename F> auto with_session(F&& f) -> std::invoke_result_t<F&, CK_SESSION_HANDLE> {
        return call(std::forward<F>(f));
    }

    /// Signs `data` with `mechanism` on the private key (`cls`
    /// CKO_PRIVATE_KEY) or HMAC key (CKO_SECRET_KEY) of `key_id`'s
    /// `version`. The key never leaves the token.
    [[nodiscard]] auto sign(std::string_view key_id, std::uint32_t version, CK_OBJECT_CLASS cls,
                            const CK_MECHANISM& mechanism, std::span<const std::uint8_t> data)
        -> std::vector<std::uint8_t> {
        return call([&](CK_SESSION_HANDLE s) {
            return with_key(
                s, key_id, version,
                [&](CK_OBJECT_HANDLE k) { return _b->sign(s, mechanism, k, data); }, cls);
        });
    }

    /// RSA decryption on the private key; nullopt when the ciphertext does
    /// not decode (OAEP padding, length).
    [[nodiscard]] auto private_decrypt(std::string_view key_id, std::uint32_t version,
                                       const CK_MECHANISM& mechanism,
                                       std::span<const std::uint8_t> data)
        -> std::optional<std::vector<std::uint8_t>> {
        return call([&](CK_SESSION_HANDLE s) -> std::optional<std::vector<std::uint8_t>> {
            try {
                return with_key(
                    s, key_id, version,
                    [&](CK_OBJECT_HANDLE k) { return _b->decrypt(s, mechanism, k, data); },
                    CKO_PRIVATE_KEY);
            } catch (const kythira::pkcs11::error& e) {
                if (e.rv() == CKR_ENCRYPTED_DATA_INVALID ||
                    e.rv() == CKR_ENCRYPTED_DATA_LEN_RANGE ||
                    (e.rv() == CKR_GENERAL_ERROR && session_works(s))) {
                    return std::nullopt;
                }
                throw;
            }
        });
    }

    /// The SubjectPublicKeyInfo of `key_id`'s `version`, read from the
    /// token's public key object once and remembered (it is public).
    [[nodiscard]] auto public_key(std::string_view key_id, std::uint32_t version) -> der_bytes {
        return call([&](CK_SESSION_HANDLE s) {
            const auto label = backing_label(key_id, version);
            if (const auto it = _public_keys.find(label); it != _public_keys.end()) {
                return it->second;
            }
            const std::array<CK_ATTRIBUTE_TYPE, 4> types{CKA_MODULUS, CKA_PUBLIC_EXPONENT,
                                                         CKA_EC_PARAMS, CKA_EC_POINT};
            const auto v = with_key(
                s, key_id, version,
                [&](CK_OBJECT_HANDLE k) { return _b->get_attributes(s, k, types); },
                CKO_PUBLIC_KEY);
            der_bytes spki;
            try {
                if (v.size() == 4 && v[0] && v[1]) {
                    spki = rsa_spki(*v[0], *v[1]);
                } else if (v.size() == 4 && v[2] && v[3]) {
                    spki = ec_spki(*v[2], *v[3]);
                } else {
                    throw std::runtime_error("no public key attributes");
                }
            } catch (const std::runtime_error& e) {
                throw backing_error(
                    backing_error::kind::failed, CKR_ATTRIBUTE_VALUE_INVALID,
                    std::string("kms backing store: public key of ") + label + ": " + e.what());
            }
            _public_keys.emplace(label, spki);
            return spki;
        });
    }

private:
    [[nodiscard]] static auto gcm_params(std::span<const std::uint8_t> nonce,
                                         std::span<const std::uint8_t> aad) -> CK_GCM_PARAMS {
        // PKCS#11 takes non-const pointers; the module only reads them.
        return CK_GCM_PARAMS{
            const_cast<CK_BYTE_PTR>(nonce.data()),  // NOLINT(cppcoreguidelines-pro-type-const-cast)
            static_cast<CK_ULONG>(nonce.size()),   static_cast<CK_ULONG>(nonce.size() * 8),
            const_cast<CK_BYTE_PTR>(aad.data()),  // NOLINT(cppcoreguidelines-pro-type-const-cast)
            static_cast<CK_ULONG>(aad.size()),     static_cast<CK_ULONG>(k_gcm_tag_size * 8)};
    }

    /// Brings this process's view of the token up to date before it
    /// creates an object, with a search the module answers from a fresh
    /// index. SoftHSM2 2.6 needs it when processes share its file store:
    /// creating an object writes the token's generation number (the
    /// counter other processes compare to decide whether to reindex) and
    /// takes the new value as this process's own without reindexing. An
    /// object another process created since this one last searched is
    /// then left out of this process's view for good, so a key one node
    /// generated is missing on the next node to generate a key. The
    /// search goes in the same call as the creation, so with a process
    /// lock nothing can land between them. A token safe across processes
    /// answers it like any other search.
    void refresh_view(CK_SESSION_HANDLE s, const std::string& label) {
        using kythira::pkcs11::attribute;
        const std::array tmpl{attribute::of_string(CKA_LABEL, label)};
        (void)_b->find_objects(s, tmpl);
    }

    /// Whether the module still answers on `s`.
    [[nodiscard]] auto session_works(CK_SESSION_HANDLE s) -> bool {
        try {
            (void)_b->generate_random(s, 1);
            return true;
        } catch (const kythira::pkcs11::error&) {
            return false;
        }
    }

    /// Runs `f` on the secret key of `key_id`'s `version`, found by label
    /// once and remembered; a remembered handle the module no longer knows
    /// is looked up again. No such key throws backing_error (failed).
    template<typename F>
    auto with_key(CK_SESSION_HANDLE s, std::string_view key_id, std::uint32_t version, F&& f,
                  CK_OBJECT_CLASS cls = CKO_SECRET_KEY)
        -> std::invoke_result_t<F&, CK_OBJECT_HANDLE> {
        const auto label = backing_label(key_id, version);
        const auto slot = label + "#" + std::to_string(cls);
        for (int attempt = 0;; ++attempt) {
            auto it = _handles.find(slot);
            if (it == _handles.end()) {
                using kythira::pkcs11::attribute;
                const std::array tmpl{attribute::of_ulong(CKA_CLASS, cls),
                                      attribute::of_string(CKA_LABEL, label)};
                const auto found = _b->find_objects(s, tmpl);
                if (found.empty()) {
                    throw backing_error(backing_error::kind::failed, CKR_KEY_HANDLE_INVALID,
                                        "kms backing store: no backing key " + label);
                }
                it = _handles.emplace(slot, found.front()).first;
            }
            try {
                return f(it->second);
            } catch (const kythira::pkcs11::error& e) {
                if (attempt == 0 &&
                    (e.rv() == CKR_KEY_HANDLE_INVALID || e.rv() == CKR_OBJECT_HANDLE_INVALID)) {
                    _handles.erase(slot);
                    continue;
                }
                throw;
            }
        }
    }

    /// The process lock for one call, when there is one; flock's lock
    /// belongs to the open file, so _mu still orders this process's
    /// threads.
    class process_turn {
    public:
        explicit process_turn(int fd) : _fd(fd) {
            if (_fd < 0) {
                return;
            }
            while (::flock(_fd, LOCK_EX) != 0) {
                if (errno != EINTR) {
                    throw backing_error(backing_error::kind::unavailable, CKR_GENERAL_ERROR,
                                        std::string("kms backing store: lock: ") +
                                            std::generic_category().message(errno));
                }
            }
        }
        process_turn(const process_turn&) = delete;
        auto operator=(const process_turn&) -> process_turn& = delete;
        process_turn(process_turn&&) = delete;
        auto operator=(process_turn&&) -> process_turn& = delete;
        ~process_turn() {
            if (_fd >= 0) {
                (void)::flock(_fd, LOCK_UN);
            }
        }

    private:
        int _fd;
    };

    template<typename F> auto call(F&& f) -> std::invoke_result_t<F&, CK_SESSION_HANDLE> {
        const std::lock_guard lock(_mu);
        const process_turn turn(_lock_fd);
        for (int attempt = 0;; ++attempt) {
            try {
                return f(session());
            } catch (const kythira::pkcs11::error& e) {
                if (attempt == 0 && kythira::pkcs11::session_lost(e.rv())) {
                    drop_session();
                    continue;
                }
                throw backing_error(classify_rv(e.rv()), e.rv(),
                                    std::string("kms backing store: ") + e.what());
            }
        }
    }

    auto session() -> CK_SESSION_HANDLE {
        if (!_session) {
            const auto s = _b->open_session(_slot);
            try {
                _b->login(s, _pin);
            } catch (...) {
                _b->close_session(s);
                throw;
            }
            _session = s;
        }
        return *_session;
    }

    auto drop_session() -> void {
        if (_session) {
            try {
                _b->close_session(*_session);
            } catch (...) {  // NOLINT(bugprone-empty-catch): the session is gone already
            }
            _session.reset();
        }
        _handles.clear();
    }

    std::shared_ptr<kythira::pkcs11::backend> _b;
    CK_SLOT_ID _slot;
    std::string _pin;
    int _lock_fd = -1;  // the process lock's file, or -1
    std::mutex _mu;
    std::optional<CK_SESSION_HANDLE> _session;
    // label#class to handle, and label to public key; under _mu.
    std::map<std::string, CK_OBJECT_HANDLE, std::less<>> _handles;
    std::map<std::string, der_bytes, std::less<>> _public_keys;
};

}  // namespace kythira::kms
