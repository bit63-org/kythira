// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file enrollment_json.hpp
/// @brief The enrollment and renewal messages as JSON: what a host (or
///        antikythera's helm) POSTs to the boot layer, and what comes back
///        (.kiro/specs/metal-host-lifecycle/ task 8; served over HTTPS by
///        the boot layer in task 5 and over mTLS for renewals).
///
/// Binary TPM structures travel as standard base64 (RFC 4648 section 4,
/// padded, no line breaks). Field by field (design "Enrollment wire
/// format"):
///
/// `POST /v1/enroll/begin`
/// ```
/// {"host_id": 7, "ek_public": "<TPM2B_PUBLIC>", "ak_public": "<TPM2B_PUBLIC>"}
/// ```
/// answered with a challenge:
/// ```
/// {"id_object": "<TPM2B_ID_OBJECT>", "encrypted_secret": "<TPM2B_ENCRYPTED_SECRET>",
///  "nonce": "<32 bytes>", "pcrs": [0, 2, 7, 11, 15], "expires_in": 600}
/// ```
/// A begin with `"host_id": 0` asks the data layer which host this is: an
/// antikythera helm booted from a fleet's shared image knows no server ID
/// until it enrolls (antikythera server-provisioning Requirement 2.5). The
/// data layer finds the one registered antikythera host whose EK hash is
/// the EK's, and its challenge then carries `"host_id": N`, which the
/// finish names; the certificate names N as every certificate does.
/// `POST /v1/enroll/renew/begin` (mTLS) takes `{"host_id": 7}` and answers
/// the same object without `id_object` and `encrypted_secret`.
///
/// `POST /v1/enroll/finish` and `POST /v1/enroll/renew/finish`
/// ```
/// {"host_id": 7,
///  "credential": "<ActivateCredential output>",          (finish only)
///  "quote": {"attest": "<TPMS_ATTEST>", "signature": "<TPMT_SIGNATURE>"},
///  "pcrs": {"0": "<SHA-256>", "2": "...", ...},
///  "key": {"public": "<TPM2B_PUBLIC>", "certify_attest": "<TPMS_ATTEST>",
///          "certify_signature": "<TPMT_SIGNATURE>"},
///  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n..."}
/// ```
/// A service VM adds `"service": "s3_storage"` to begin and finish, and to
/// finish `"host_frame": "<the AKPV frame hull gave it>"` (task 16), which
/// the data layer checks against the PCR 15 its host attested and the
/// layout the host record says it runs.
///
/// answered with `{"certificate": "<PEM>", "chain": "<PEM>", "not_after":
/// "<RFC 3339>"}`, or an error object `{"error": "<code>", "message":
/// "<text>"}` with the verdict's reason.
///
/// Decoders refuse unknown fields, missing fields, wrong types, bad base64
/// and bodies over 64 KiB, so a host's typo is an error it sees, not a
/// field silently dropped.

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <boost/json.hpp>

#include <openssl/evp.h>

#include <charconv>
#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// The largest enrollment message body accepted.
inline constexpr std::size_t max_enrollment_body = 64 * 1024;

/// Standard base64 with padding.
[[nodiscard]] inline auto base64_encode(tpm2::byte_view in) -> std::string {
    std::string out(4 * ((in.size() + 2) / 3), '\0');
    const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), in.data(),
                                  static_cast<int>(in.size()));
    out.resize(static_cast<std::size_t>(n));
    return out;
}

/// Strict standard base64: length a multiple of 4, only the alphabet, at
/// most two `=` at the end, and canonical (re-encoding gives the input).
[[nodiscard]] inline auto base64_decode(std::string_view in) -> tpm2::decoded<tpm2::bytes> {
    using result = tpm2::decoded<tpm2::bytes>;
    if (in.size() % 4 != 0 || in.size() > max_enrollment_body) {
        return result::fail("base64 length is not a multiple of 4");
    }
    for (std::size_t i = 0; i < in.size(); ++i) {
        const char c = in[i];
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9') || c == '+' || c == '/';
        const bool pad = c == '=' && i + 2 >= in.size() && (i + 1 == in.size() || in.back() == '=');
        if (!alpha && !pad) {
            return result::fail("base64 has a character outside the alphabet");
        }
    }
    tpm2::bytes out(in.size() / 4 * 3);
    const int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(in.data()),
                                  static_cast<int>(in.size()));
    if (n < 0) {
        return result::fail("base64 does not decode");
    }
    std::size_t len = static_cast<std::size_t>(n);
    if (!in.empty() && in.back() == '=') {
        --len;
        if (in[in.size() - 2] == '=') {
            --len;
        }
    }
    out.resize(len);
    if (base64_encode(out) != in) {
        return result::fail("base64 is not canonical");
    }
    return out;
}

namespace detail {

namespace json = boost::json;

/// A field reader over one JSON object: every accessor records the field
/// as known, and `finish` refuses any field nobody asked for.
class fields {
public:
    explicit fields(const json::object& o, std::string where) : _o(o), _where(std::move(where)) {}

    auto u64(std::string_view key) -> std::uint64_t {
        const auto* v = need(key);
        if (v == nullptr) {
            return 0;
        }
        if (v->is_uint64()) {
            return v->as_uint64();
        }
        if (v->is_int64() && v->as_int64() >= 0) {
            return static_cast<std::uint64_t>(v->as_int64());
        }
        fault(key, "is not a non-negative integer");
        return 0;
    }
    auto string(std::string_view key, bool required = true) -> std::string {
        const auto* v = required ? need(key) : find(key);
        if (v == nullptr) {
            return {};
        }
        if (!v->is_string()) {
            fault(key, "is not a string");
            return {};
        }
        return std::string(v->as_string());
    }
    auto b64(std::string_view key, bool required = true) -> tpm2::bytes {
        const auto* v = required ? need(key) : find(key);
        if (v == nullptr) {
            return {};
        }
        if (!v->is_string()) {
            fault(key, "is not a string");
            return {};
        }
        auto d = base64_decode(v->as_string());
        if (!d) {
            fault(key, d.error());
            return {};
        }
        return std::move(d).value();
    }
    auto boolean(std::string_view key, bool required = true) -> bool {
        const auto* v = required ? need(key) : find(key);
        if (v == nullptr) {
            return false;
        }
        if (!v->is_bool()) {
            fault(key, "is not a boolean");
            return false;
        }
        return v->as_bool();
    }
    /// Whether `key` is present (and read, so `finish` accepts it).
    auto has(std::string_view key) -> bool { return find(key) != nullptr; }
    auto object(std::string_view key) -> const json::object* {
        const auto* v = need(key);
        if (v == nullptr) {
            return nullptr;
        }
        if (!v->is_object()) {
            fault(key, "is not an object");
            return nullptr;
        }
        return &v->as_object();
    }
    auto array(std::string_view key) -> const json::array* {
        const auto* v = need(key);
        if (v == nullptr) {
            return nullptr;
        }
        if (!v->is_array()) {
            fault(key, "is not an array");
            return nullptr;
        }
        return &v->as_array();
    }
    void fault(std::string_view key, std::string_view why) {
        if (_error.empty()) {
            _error = _where + std::string(key) + " " + std::string(why);
        }
    }
    /// The first fault, after refusing fields nobody read.
    auto finish() -> std::string {
        if (_error.empty()) {
            for (const auto& kv : _o) {
                if (!_known.contains(std::string(kv.key()))) {
                    _error = _where + "unknown field \"" + std::string(kv.key()) + "\"";
                    break;
                }
            }
        }
        return _error;
    }

private:
    auto find(std::string_view key) -> const json::value* {
        _known.insert(std::string(key));
        return _o.if_contains(key);
    }
    auto need(std::string_view key) -> const json::value* {
        const auto* v = find(key);
        if (v == nullptr) {
            fault(key, "is missing");
        }
        return v;
    }
    const json::object& _o;
    std::string _where;
    std::set<std::string> _known;
    std::string _error;
};

inline auto parse_object(std::string_view body) -> tpm2::decoded<json::object> {
    using result = tpm2::decoded<json::object>;
    if (body.size() > max_enrollment_body) {
        return result::fail("body is larger than 64 KiB");
    }
    boost::system::error_code ec;
    json::parse_options opts;
    opts.max_depth = 8;
    auto v = json::parse(body, ec, {}, opts);
    if (ec) {
        return result::fail("body is not JSON: " + ec.message());
    }
    if (!v.is_object()) {
        return result::fail("body is not a JSON object");
    }
    return std::move(v.as_object());
}

}  // namespace detail

/// Whether a request's `service` names none of the services whose VM
/// enrolls here (empty is the host itself).
[[nodiscard]] inline auto service_name_fault(std::string_view service) -> bool {
    return !service.empty() && !enrolls_here(service);
}

/// `POST /v1/enroll/begin`.
struct begin_request {
    std::uint64_t host_id = 0;
    tpm2::bytes ek_public;
    tpm2::bytes ak_public;
    /// A service VM's service (`s3_storage`, task 19b); absent for the host.
    std::string service;
};

[[nodiscard]] inline auto decode_begin_request(std::string_view body)
    -> tpm2::decoded<begin_request> {
    using result = tpm2::decoded<begin_request>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    begin_request r;
    r.host_id = f.u64("host_id");
    r.ek_public = f.b64("ek_public");
    r.ak_public = f.b64("ak_public");
    r.service = f.string("service", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (service_name_fault(r.service)) {
        return result::fail("service is not one whose VM enrolls with metal (s3_storage)");
    }
    return r;
}

/// `POST /v1/enroll/renew/begin`: `{"host_id": 7}`, the host's own id
/// (the caller is the host its mutual-TLS certificate names), and the
/// service VM renewing, when it is one (task 7c).
struct renew_begin_request {
    std::uint64_t host_id = 0;
    std::string service;
};

[[nodiscard]] inline auto decode_renew_begin_request(std::string_view body)
    -> tpm2::decoded<renew_begin_request> {
    using result = tpm2::decoded<renew_begin_request>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    renew_begin_request r;
    r.host_id = f.u64("host_id");
    r.service = f.string("service", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (service_name_fault(r.service)) {
        return result::fail("service is not one whose VM enrolls with metal (s3_storage)");
    }
    return r;
}

[[nodiscard]] inline auto encode_begin_request(const begin_request& r) -> std::string {
    boost::json::object o;
    o["host_id"] = r.host_id;
    o["ek_public"] = base64_encode(r.ek_public);
    o["ak_public"] = base64_encode(r.ak_public);
    if (!r.service.empty()) {
        o["service"] = r.service;
    }
    return boost::json::serialize(o);
}

/// A challenge, with how long the session stays open.
[[nodiscard]] inline auto encode_challenge(const tpm_challenge& c, std::chrono::seconds expires_in)
    -> std::string {
    boost::json::object o;
    if (!c.id_object.empty()) {
        o["id_object"] = base64_encode(c.id_object);
        o["encrypted_secret"] = base64_encode(c.encrypted_secret);
    }
    o["nonce"] = base64_encode(c.nonce);
    boost::json::array pcrs;
    for (const auto p : c.pcrs) {
        pcrs.push_back(p);
    }
    o["pcrs"] = std::move(pcrs);
    o["expires_in"] = expires_in.count();
    if (c.host_id != 0) {
        o["host_id"] = c.host_id;
    }
    return boost::json::serialize(o);
}

/// The host's side: reads a challenge.
[[nodiscard]] inline auto decode_challenge(std::string_view body) -> tpm2::decoded<tpm_challenge> {
    using result = tpm2::decoded<tpm_challenge>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    tpm_challenge c;
    c.id_object = f.b64("id_object", false);
    c.encrypted_secret = f.b64("encrypted_secret", false);
    c.nonce = f.b64("nonce");
    (void)f.u64("expires_in");
    if (f.has("host_id")) {
        c.host_id = f.u64("host_id");
        if (c.host_id == 0) {
            f.fault("host_id", "must be positive");
        }
    }
    if (const auto* pcrs = f.array("pcrs")) {
        for (const auto& v : *pcrs) {
            if (!v.is_int64() || v.as_int64() < 0 || v.as_int64() > max_pcr) {
                f.fault("pcrs", "holds something that is not a PCR index");
                break;
            }
            c.pcrs.push_back(static_cast<unsigned>(v.as_int64()));
        }
    }
    if (c.id_object.empty() != c.encrypted_secret.empty()) {
        f.fault("id_object", "and encrypted_secret come together");
    }
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    return c;
}

/// `POST /v1/enroll/finish` and `/v1/enroll/renew/finish`.
struct finish_request {
    std::uint64_t host_id = 0;
    tpm_evidence evidence;
    /// As `begin_request::service`.
    std::string service;
    /// A service VM's only (task 16): the AKPV frame hull gave it, exactly
    /// as hull-init measured it into the host's PCR 15, so the data layer
    /// can check the layout hull runs against the host record.
    tpm2::bytes host_frame;
};

/// The largest AKPV frame: its head and a 2 KiB layout (akpv_frame.hpp).
inline constexpr std::size_t max_host_frame = 0x28 + 2048;

[[nodiscard]] inline auto encode_finish_request(std::uint64_t host_id, const tpm_evidence& e,
                                                std::string_view service = {},
                                                tpm2::byte_view host_frame = {}) -> std::string {
    boost::json::object o;
    o["host_id"] = host_id;
    if (!service.empty()) {
        o["service"] = service;
    }
    if (!host_frame.empty()) {
        o["host_frame"] = base64_encode(host_frame);
    }
    if (!e.credential.empty()) {
        o["credential"] = base64_encode(e.credential);
    }
    o["quote"] = boost::json::object{{"attest", base64_encode(e.quote_attest)},
                                     {"signature", base64_encode(e.quote_signature)}};
    boost::json::object pcrs;
    for (const auto& [index, value] : e.pcr_values) {
        pcrs[std::to_string(index)] = base64_encode(value);
    }
    o["pcrs"] = std::move(pcrs);
    o["key"] = boost::json::object{{"public", base64_encode(e.key_public)},
                                   {"certify_attest", base64_encode(e.certify_attest)},
                                   {"certify_signature", base64_encode(e.certify_signature)}};
    o["csr"] = e.csr_pem;
    return boost::json::serialize(o);
}

[[nodiscard]] inline auto decode_finish_request(std::string_view body)
    -> tpm2::decoded<finish_request> {
    using result = tpm2::decoded<finish_request>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    finish_request r;
    r.host_id = f.u64("host_id");
    r.evidence.credential = f.b64("credential", false);
    if (const auto* q = f.object("quote")) {
        detail::fields qf(*q, "quote.");
        r.evidence.quote_attest = qf.b64("attest");
        r.evidence.quote_signature = qf.b64("signature");
        if (auto e = qf.finish(); !e.empty()) {
            return result::fail(e);
        }
    }
    if (const auto* pcrs = f.object("pcrs")) {
        for (const auto& kv : *pcrs) {
            const std::string_view key = kv.key();
            unsigned index = 0;
            const auto [end, ec] = std::from_chars(key.data(), key.data() + key.size(), index);
            if (ec != std::errc{} || end != key.data() + key.size() || index > max_pcr ||
                (key.size() > 1 && key[0] == '0')) {
                return result::fail("pcrs has a key that is not a PCR index");
            }
            if (!kv.value().is_string()) {
                return result::fail("pcrs." + std::string(key) + " is not a string");
            }
            auto v = base64_decode(kv.value().as_string());
            if (!v) {
                return result::fail("pcrs." + std::string(key) + " " + v.error());
            }
            r.evidence.pcr_values[index] = std::move(v).value();
        }
    }
    if (const auto* k = f.object("key")) {
        detail::fields kf(*k, "key.");
        r.evidence.key_public = kf.b64("public");
        r.evidence.certify_attest = kf.b64("certify_attest");
        r.evidence.certify_signature = kf.b64("certify_signature");
        if (auto e = kf.finish(); !e.empty()) {
            return result::fail(e);
        }
    }
    r.evidence.csr_pem = f.string("csr");
    r.service = f.string("service", false);
    r.host_frame = f.b64("host_frame", false);
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (service_name_fault(r.service)) {
        return result::fail("service is not one whose VM enrolls with metal (s3_storage)");
    }
    if (!r.host_frame.empty() && r.service.empty()) {
        return result::fail("host_frame comes only from a service VM");
    }
    if (r.host_frame.size() > max_host_frame) {
        return result::fail("host_frame is longer than an AKPV frame can be");
    }
    return r;
}

/// The reply once a certificate was issued.
[[nodiscard]] inline auto encode_certificate_reply(std::string_view certificate_pem,
                                                   std::string_view chain_pem,
                                                   std::string_view not_after_rfc3339)
    -> std::string {
    boost::json::object o;
    o["certificate"] = certificate_pem;
    o["chain"] = chain_pem;
    o["not_after"] = not_after_rfc3339;
    return boost::json::serialize(o);
}

/// The reply to a refused call. `code` is one of `bad_request`,
/// `unknown_host`, `no_session`, `attestation_failed`, `not_allowed`.
[[nodiscard]] inline auto encode_error_reply(std::string_view code, std::string_view message)
    -> std::string {
    boost::json::object o;
    o["error"] = code;
    o["message"] = message;
    return boost::json::serialize(o);
}

// ---- enrollment through a window (task 21b, Requirements 6.2, 6.7, 6.8) ----------------

/// `POST /v1/enroll/window`: a host the operator opened a window for sends
/// the MAC it boots from and a CSR naming it; answered as
/// `/v1/enroll/finish` is.
///
///     {"host_id": 7, "mac": "02:00:00:00:00:07",
///      "csr": "-----BEGIN CERTIFICATE REQUEST-----\n..."}
struct window_request {
    std::uint64_t host_id = 0;
    std::string mac;
    std::string csr_pem;

    friend auto operator==(const window_request&, const window_request&) -> bool = default;
};

[[nodiscard]] inline auto encode_window_request(const window_request& r) -> std::string {
    return boost::json::serialize(
        boost::json::object{{"host_id", r.host_id}, {"mac", r.mac}, {"csr", r.csr_pem}});
}

[[nodiscard]] inline auto decode_window_request(std::string_view body)
    -> tpm2::decoded<window_request> {
    using result = tpm2::decoded<window_request>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    window_request r;
    r.host_id = f.u64("host_id");
    r.mac = f.string("mac");
    r.csr_pem = f.string("csr");
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (r.host_id == 0) {
        return result::fail("host_id must be positive");
    }
    if (r.csr_pem.size() > max_csr_pem) {
        return result::fail("csr is larger than 16 KiB");
    }
    return r;
}

/// `POST /kythira-metal/v1/host/renew/window` over mutual TLS: a host that
/// enrolled through a window renews with a CSR for the key its current
/// certificate holds (Requirement 6.8), with no quote.
///
///     {"csr": "-----BEGIN CERTIFICATE REQUEST-----\n..."}
[[nodiscard]] inline auto encode_window_renew_request(std::string_view csr_pem) -> std::string {
    return boost::json::serialize(boost::json::object{{"csr", csr_pem}});
}

[[nodiscard]] inline auto decode_window_renew_request(std::string_view body)
    -> tpm2::decoded<std::string> {
    using result = tpm2::decoded<std::string>;
    auto o = detail::parse_object(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    auto csr = f.string("csr");
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (csr.size() > max_csr_pem) {
        return result::fail("csr is larger than 16 KiB");
    }
    return csr;
}

}  // namespace kythira::metal
