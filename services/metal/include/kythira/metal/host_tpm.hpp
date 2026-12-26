// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file host_tpm.hpp
/// @brief The commands a Kythira boot image sends its machine's TPM, framed
///        by hand (.kiro/specs/metal-host-lifecycle/ task 6b; tasks 7 and
///        12c add the rest).
///
/// The discovery, host and wipe images run as PID 1 from an initramfs with
/// no tpm2-tools and no TSS: they speak TPM 2.0 directly through the
/// kernel's resource manager, `/dev/tpmrm0`, one command and one response
/// at a time. Each command is a pure function from its arguments to bytes
/// and each response a decoder, so the tests check them byte for byte and
/// against swtpm (`metal_host_tpm_swtpm`).
///
/// - The endorsement key: `TPM2_CreatePrimary` in the endorsement
///   hierarchy with the TCG default ECC template (EK Credential Profile
///   template L-2, P-256), then `TPM2_FlushContext`. A TPM derives the
///   same key from the same template every time, so this is the EK whose
///   hash (`ek_hash`, SHA-256 of its `TPMT_PUBLIC`) the operator registers
///   and the enrollment checks, and the one `simulated_tpm` imitates.
/// - `TPM2_PCR_Extend` of one SHA-256 digest: the image extends PCR 15
///   with the provisioning file's digest before it reads a byte of it.
/// - `TPM2_PCR_Read` of one SHA-256 PCR: the image prints PCR 11, which
///   systemd-stub extended with the UKI's sections, so a boot log can be
///   checked against the build's prediction.
///
/// Every authorization is the empty password session: the hierarchy and
/// the PCRs have no auth value on a machine the module provisions.

#include <kythira/metal/tpm2_wire.hpp>

#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <utility>

namespace kythira::metal::host_tpm {

using tpm2::byte_view;
using tpm2::bytes;
using tpm2::decoded;

/// TPM_CC values (Part 2, Table 12).
namespace cc {
inline constexpr std::uint32_t create_primary = 0x00000131;
inline constexpr std::uint32_t flush_context = 0x00000165;
inline constexpr std::uint32_t pcr_read = 0x0000017E;
inline constexpr std::uint32_t pcr_extend = 0x00000182;
}  // namespace cc

inline constexpr std::uint16_t st_no_sessions = 0x8001;
inline constexpr std::uint16_t st_sessions = 0x8002;
inline constexpr std::uint32_t rh_endorsement = 0x4000000B;
inline constexpr std::uint32_t rs_pw = 0x40000009;
/// The largest response the kernel hands back (TPM_BUFSIZE).
inline constexpr std::size_t max_response = 4096;

/// Sends one command and returns the whole response, or why it could not.
using transport = std::function<decoded<bytes>(byte_view command)>;

/// The TCG default EK template L-2 as a `TPMT_PUBLIC`: ECC P-256,
/// SHA-256 name, AES-128-CFB, `PolicySecret(TPM_RH_ENDORSEMENT)` as its
/// policy, and a unique field of two 32-byte zero coordinates.
[[nodiscard]] inline auto ek_template() -> tpm2::public_area {
    tpm2::public_area p;
    p.type = tpm2::alg::ecc;
    p.name_alg = tpm2::alg::sha256;
    p.attributes = tpm2::attr::fixed_tpm | tpm2::attr::fixed_parent |
                   tpm2::attr::sensitive_data_origin | tpm2::attr::admin_with_policy |
                   tpm2::attr::restricted | tpm2::attr::decrypt;
    p.auth_policy = {0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc,
                     0x8d, 0x46, 0xa5, 0xd7, 0x24, 0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52,
                     0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa};
    p.symmetric = {tpm2::alg::aes, 128, tpm2::alg::cfb};
    p.curve_id = tpm2::curve::nist_p256;
    p.ecc_x.assign(32, 0);
    p.ecc_y.assign(32, 0);
    p.marshaled = tpm2::marshal_tpmt_public(p);
    return p;
}

namespace detail {

/// A command: header with its size filled in at the end.
class command {
public:
    command(std::uint16_t tag, std::uint32_t code) {
        _w.u16(tag);
        _w.u32(0);
        _w.u32(code);
    }
    auto body() -> tpm2::writer& { return _w; }
    /// The empty password session, as the whole authorization area.
    void password_session() {
        _w.u32(9);  // authorizationSize
        _w.u32(rs_pw);
        _w.u16(0);  // nonce
        _w.u8(0);   // sessionAttributes
        _w.u16(0);  // hmac
    }
    [[nodiscard]] auto take() && -> bytes {
        auto out = std::move(_w).take();
        const auto n = static_cast<std::uint32_t>(out.size());
        for (std::size_t i = 0; i < 4; ++i) {
            out[2 + i] = static_cast<std::uint8_t>(n >> (24U - (8U * i)));
        }
        return out;
    }

private:
    tpm2::writer _w;
};

/// The header of a response: its tag and response code, once the size
/// field matches the bytes received.
struct response_header {
    std::uint16_t tag = 0;
    std::uint32_t code = 0;
};

inline auto read_header(tpm2::reader& r, std::size_t total) -> decoded<response_header> {
    response_header h;
    h.tag = r.u16();
    const auto size = r.u32();
    h.code = r.u32();
    if (r.failed()) {
        return decoded<response_header>::fail("TPM response shorter than its header");
    }
    if (size != total) {
        return decoded<response_header>::fail("TPM response says " + std::to_string(size) +
                                              " bytes, " + std::to_string(total) + " arrived");
    }
    return h;
}

inline auto hex32(std::uint32_t v) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string s = "0x";
    for (int shift = 28; shift >= 0; shift -= 4) {
        s += digits[(v >> static_cast<unsigned>(shift)) & 0xFU];
    }
    return s;
}

}  // namespace detail

/// The response code of a complete response (0 is success), or why the
/// bytes are not one.
[[nodiscard]] inline auto response_code(byte_view response) -> decoded<std::uint32_t> {
    tpm2::reader r(response);
    auto h = detail::read_header(r, response.size());
    if (!h.ok()) {
        return decoded<std::uint32_t>::fail(h.error());
    }
    return h->code;
}

/// `TPM2_CreatePrimary(hierarchy, template)` with empty sensitive data,
/// outside info and creation PCRs.
[[nodiscard]] inline auto create_primary_command(std::uint32_t hierarchy,
                                                 const tpm2::public_area& tmpl) -> bytes {
    detail::command c(st_sessions, cc::create_primary);
    c.body().u32(hierarchy);
    c.password_session();
    auto& w = c.body();
    w.u16(4);  // TPM2B_SENSITIVE_CREATE: empty userAuth and data
    w.u16(0);
    w.u16(0);
    w.tpm2b(tmpl.marshaled);
    w.u16(0);  // outsideInfo
    w.u32(0);  // creationPCR: no banks
    return std::move(c).take();
}

struct created_primary {
    std::uint32_t handle = 0;
    tpm2::public_area public_area;
};

/// The handle and public area of a `TPM2_CreatePrimary` response.
[[nodiscard]] inline auto parse_create_primary_response(byte_view response)
    -> decoded<created_primary> {
    using result = decoded<created_primary>;
    tpm2::reader r(response);
    auto h = detail::read_header(r, response.size());
    if (!h.ok()) {
        return result::fail(h.error());
    }
    if (h->code != 0) {
        return result::fail("TPM2_CreatePrimary: response code " + detail::hex32(h->code));
    }
    if (h->tag != st_sessions) {
        return result::fail("TPM2_CreatePrimary: response without its session area");
    }
    created_primary out;
    out.handle = r.u32();
    (void)r.u32();  // parameterSize
    const auto outside = r.tpm2b();
    if (r.failed()) {
        return result::fail("TPM2_CreatePrimary: truncated response");
    }
    auto p = tpm2::parse_tpmt_public(outside);
    if (!p.ok()) {
        return result::fail("TPM2_CreatePrimary: " + p.error());
    }
    out.public_area = std::move(p).value();
    return out;
}

/// `TPM2_FlushContext(handle)`.
[[nodiscard]] inline auto flush_context_command(std::uint32_t handle) -> bytes {
    detail::command c(st_no_sessions, cc::flush_context);
    c.body().u32(handle);
    return std::move(c).take();
}

/// `TPM2_PCR_Extend(pcr, {SHA-256: digest})`.
[[nodiscard]] inline auto pcr_extend_command(std::uint32_t pcr, byte_view sha256_digest) -> bytes {
    detail::command c(st_sessions, cc::pcr_extend);
    c.body().u32(pcr);
    c.password_session();
    auto& w = c.body();
    w.u32(1);  // TPML_DIGEST_VALUES count
    w.u16(tpm2::alg::sha256);
    w.raw(sha256_digest);
    return std::move(c).take();
}

/// `TPM2_PCR_Read` of SHA-256 PCR `pcr` alone.
[[nodiscard]] inline auto pcr_read_command(std::uint32_t pcr) -> bytes {
    detail::command c(st_no_sessions, cc::pcr_read);
    auto& w = c.body();
    w.u32(1);  // TPML_PCR_SELECTION count
    w.u16(tpm2::alg::sha256);
    w.u8(3);  // sizeofSelect: PCRs 0-23
    std::array<std::uint8_t, 3> select{};
    select.at(pcr / 8) = static_cast<std::uint8_t>(1U << (pcr % 8));
    w.raw(select);
    return std::move(c).take();
}

/// The PCR value of a `TPM2_PCR_Read` response for one PCR.
[[nodiscard]] inline auto parse_pcr_read_response(byte_view response) -> decoded<bytes> {
    using result = decoded<bytes>;
    tpm2::reader r(response);
    auto h = detail::read_header(r, response.size());
    if (!h.ok()) {
        return result::fail(h.error());
    }
    if (h->code != 0) {
        return result::fail("TPM2_PCR_Read: response code " + detail::hex32(h->code));
    }
    (void)r.u32();  // pcrUpdateCounter
    const auto banks = r.u32();
    for (std::uint32_t i = 0; i < banks && !r.failed(); ++i) {
        (void)r.u16();
        (void)r.take(r.u8());
    }
    const auto count = r.u32();
    if (r.failed() || count != 1) {
        return result::fail("TPM2_PCR_Read: the TPM returned no SHA-256 value for the PCR");
    }
    auto value = r.tpm2b();
    if (!r.at_end() || value.size() != 32) {
        return result::fail("TPM2_PCR_Read: malformed digest list");
    }
    return value;
}

/// Sends a command and checks only that it succeeded.
inline auto run(const transport& tpm, const bytes& command, std::string_view what)
    -> decoded<bytes> {
    auto r = tpm(command);
    if (!r.ok()) {
        return r;
    }
    auto code = response_code(*r);
    if (!code.ok()) {
        return decoded<bytes>::fail(std::string(what) + ": " + code.error());
    }
    if (*code != 0) {
        return decoded<bytes>::fail(std::string(what) + ": response code " + detail::hex32(*code));
    }
    return r;
}

/// The machine's endorsement key (template L-2), its handle flushed.
[[nodiscard]] inline auto endorsement_key(const transport& tpm) -> decoded<tpm2::public_area> {
    using result = decoded<tpm2::public_area>;
    auto r = tpm(create_primary_command(rh_endorsement, ek_template()));
    if (!r.ok()) {
        return result::fail(r.error());
    }
    auto created = parse_create_primary_response(*r);
    if (!created.ok()) {
        return result::fail(created.error());
    }
    if (auto f = run(tpm, flush_context_command(created->handle), "TPM2_FlushContext"); !f.ok()) {
        return result::fail(f.error());
    }
    return std::move(created).value().public_area;
}

/// Extends SHA-256 PCR `pcr` with `sha256_digest`.
[[nodiscard]] inline auto extend(const transport& tpm, std::uint32_t pcr, byte_view sha256_digest)
    -> decoded<bytes> {
    return run(tpm, pcr_extend_command(pcr, sha256_digest), "TPM2_PCR_Extend");
}

/// SHA-256 PCR `pcr`'s value.
[[nodiscard]] inline auto read_pcr(const transport& tpm, std::uint32_t pcr) -> decoded<bytes> {
    auto r = tpm(pcr_read_command(pcr));
    if (!r.ok()) {
        return r;
    }
    return parse_pcr_read_response(*r);
}

/// The kernel's TPM character device (`/dev/tpmrm0`): each write is one
/// command, the next read its whole response.
class device {
public:
    explicit device(const std::string& path) : _fd(::open(path.c_str(), O_RDWR | O_CLOEXEC)) {
        if (_fd < 0) {
            _error = path + ": " + std::strerror(errno);
        }
    }
    ~device() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    device(const device&) = delete;
    auto operator=(const device&) -> device& = delete;
    device(device&&) = delete;
    auto operator=(device&&) -> device& = delete;

    [[nodiscard]] auto ok() const noexcept -> bool { return _fd >= 0; }
    [[nodiscard]] auto error() const -> const std::string& { return _error; }

    auto operator()(byte_view command) -> decoded<bytes> {
        if (_fd < 0) {
            return decoded<bytes>::fail(_error);
        }
        if (::write(_fd, command.data(), command.size()) != static_cast<ssize_t>(command.size())) {
            return decoded<bytes>::fail(std::string("TPM write: ") + std::strerror(errno));
        }
        bytes out(max_response);
        const auto n = ::read(_fd, out.data(), out.size());
        if (n < 0) {
            return decoded<bytes>::fail(std::string("TPM read: ") + std::strerror(errno));
        }
        out.resize(static_cast<std::size_t>(n));
        return out;
    }

    /// This device as a `transport`, which must not outlive it.
    [[nodiscard]] auto as_transport() -> transport {
        return [this](byte_view command) { return (*this)(command); };
    }

private:
    int _fd = -1;
    std::string _error;
};

}  // namespace kythira::metal::host_tpm
