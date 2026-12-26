// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file tpm2_wire.hpp
/// @brief Decoders for the TPM 2.0 structures a host sends at enrollment
///        (.kiro/specs/metal-host-lifecycle/ task 8, Requirements 6.1 and
///        16.2).
///
/// Every structure here arrives from a host that has not yet proved what it
/// is, so every decoder reads with bounds checks, refuses trailing bytes,
/// and returns a `decoded<T>` naming the first fault instead of throwing.
/// Encodings follow TPM 2.0 Library Part 2 (Structures), big-endian:
///
/// | Structure            | Where it comes from                                |
/// |----------------------|----------------------------------------------------|
/// | `TPM2B_PUBLIC`       | the EK, the AK and the TLS key (`tpm2_createek -u`) |
/// | `TPMS_ATTEST`        | a quote or a certify, exactly the signed bytes     |
/// | `TPMT_SIGNATURE`     | the AK's signature over a `TPMS_ATTEST`            |
/// | `TPM2B_ID_OBJECT`, `TPM2B_ENCRYPTED_SECRET` | MakeCredential's output      |
///
/// Only what enrollment uses is decoded: RSA and ECC objects (a keyed-hash
/// or symmetric object is refused), quote and certify attestations, and
/// RSASSA, RSAPSS and ECDSA signatures. Antikythera's helm emulates the
/// same formats from its secure element, so one decoder serves both.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::metal::tpm2 {

using bytes = std::vector<std::uint8_t>;
using byte_view = std::span<const std::uint8_t>;

/// TPM_ALG_ID values (Part 2, Table 9) enrollment meets.
namespace alg {
inline constexpr std::uint16_t rsa = 0x0001;
inline constexpr std::uint16_t sha1 = 0x0004;
inline constexpr std::uint16_t hmac = 0x0005;
inline constexpr std::uint16_t aes = 0x0006;
inline constexpr std::uint16_t keyedhash = 0x0008;
inline constexpr std::uint16_t sha256 = 0x000B;
inline constexpr std::uint16_t sha384 = 0x000C;
inline constexpr std::uint16_t sha512 = 0x000D;
inline constexpr std::uint16_t null = 0x0010;
inline constexpr std::uint16_t rsassa = 0x0014;
inline constexpr std::uint16_t rsaes = 0x0015;
inline constexpr std::uint16_t rsapss = 0x0016;
inline constexpr std::uint16_t oaep = 0x0017;
inline constexpr std::uint16_t ecdsa = 0x0018;
inline constexpr std::uint16_t ecdh = 0x0019;
inline constexpr std::uint16_t ecdaa = 0x001A;
inline constexpr std::uint16_t ecschnorr = 0x001C;
inline constexpr std::uint16_t symcipher = 0x0025;
inline constexpr std::uint16_t ecc = 0x0023;
inline constexpr std::uint16_t cfb = 0x0043;
}  // namespace alg

/// TPM_ECC_CURVE values (Part 2, Table 10).
namespace curve {
inline constexpr std::uint16_t nist_p256 = 0x0003;
inline constexpr std::uint16_t nist_p384 = 0x0004;
}  // namespace curve

/// TPMA_OBJECT bits (Part 2, Table 31).
namespace attr {
inline constexpr std::uint32_t fixed_tpm = 1U << 1U;
inline constexpr std::uint32_t st_clear = 1U << 2U;
inline constexpr std::uint32_t fixed_parent = 1U << 4U;
inline constexpr std::uint32_t sensitive_data_origin = 1U << 5U;
inline constexpr std::uint32_t user_with_auth = 1U << 6U;
inline constexpr std::uint32_t admin_with_policy = 1U << 7U;
inline constexpr std::uint32_t no_da = 1U << 10U;
inline constexpr std::uint32_t encrypted_duplication = 1U << 11U;
inline constexpr std::uint32_t restricted = 1U << 16U;
inline constexpr std::uint32_t decrypt = 1U << 17U;
inline constexpr std::uint32_t sign = 1U << 18U;
}  // namespace attr

/// TPM_ST values for attestation structures (Part 2, Table 19).
namespace st {
inline constexpr std::uint16_t attest_certify = 0x8017;
inline constexpr std::uint16_t attest_quote = 0x8018;
}  // namespace st

/// TPM_GENERATED_VALUE: the magic every TPM-produced `TPMS_ATTEST` opens
/// with. A restricted signing key signs nothing that starts with it unless
/// the TPM produced it, which is what makes a quote trustworthy.
inline constexpr std::uint32_t generated_value = 0xFF544347U;

/// The largest TPM2B enrollment accepts. Real ones are under 1 KiB; the
/// cap keeps a hostile length from turning into a large allocation.
inline constexpr std::size_t max_tpm2b = 4096;

/// A failure on its way into a `decoded<T>` of any T, the way
/// `std::unexpected` converts into any `std::expected`: `return
/// tpm2::failed("why");` from a function returning `decoded<T>`.
struct failure {
    std::string why;
};
[[nodiscard]] inline auto failed(std::string why) -> failure {
    return failure{std::move(why)};
}

/// A decoder's answer: the value, or the first fault found. Kythira headers
/// avoid `std::expected` (clang 18 with libstdc++ lacks it).
template<typename T> class decoded {
public:
    decoded(T value) : _v(std::move(value)) {}           // NOLINT(google-explicit-constructor)
    decoded(failure f) : _v(fault{std::move(f.why)}) {}  // NOLINT(google-explicit-constructor)
    static auto fail(std::string why) -> decoded { return decoded(fault{std::move(why)}); }

    [[nodiscard]] auto ok() const noexcept -> bool { return _v.index() == 0; }
    [[nodiscard]] auto has_value() const noexcept -> bool { return ok(); }
    explicit operator bool() const noexcept { return ok(); }
    [[nodiscard]] auto value() const& -> const T& { return std::get<0>(_v); }
    [[nodiscard]] auto value() && -> T&& { return std::get<0>(std::move(_v)); }
    [[nodiscard]] auto operator*() const& -> const T& { return value(); }
    [[nodiscard]] auto operator->() const -> const T* { return &std::get<0>(_v); }
    /// Why decoding failed; empty when it did not.
    [[nodiscard]] auto error() const -> const std::string& {
        static const std::string none;
        return ok() ? none : std::get<1>(_v).why;
    }

private:
    struct fault {
        std::string why;
    };
    explicit decoded(fault f) : _v(std::move(f)) {}
    std::variant<T, fault> _v;
};

/// A bounds-checked big-endian reader. The first short read latches a
/// fault; every later read returns zeros, so a decoder checks once at the
/// end instead of after every field.
class reader {
public:
    explicit reader(byte_view in) noexcept : _in(in) {}

    [[nodiscard]] auto u8() noexcept -> std::uint8_t {
        if (!need(1)) {
            return 0;
        }
        return _in[_pos++];
    }
    [[nodiscard]] auto u16() noexcept -> std::uint16_t {
        if (!need(2)) {
            return 0;
        }
        const auto v = static_cast<std::uint16_t>((_in[_pos] << 8U) | _in[_pos + 1]);
        _pos += 2;
        return v;
    }
    [[nodiscard]] auto u32() noexcept -> std::uint32_t {
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            v = (v << 8U) | u8();
        }
        return v;
    }
    [[nodiscard]] auto u64() noexcept -> std::uint64_t {
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) {
            v = (v << 8U) | u8();
        }
        return v;
    }
    [[nodiscard]] auto take(std::size_t n) -> bytes {
        if (!need(n)) {
            return {};
        }
        bytes out(_in.begin() + static_cast<std::ptrdiff_t>(_pos),
                  _in.begin() + static_cast<std::ptrdiff_t>(_pos + n));
        _pos += n;
        return out;
    }
    /// A TPM2B: a 16-bit size, then that many bytes (at most `max_tpm2b`).
    [[nodiscard]] auto tpm2b() -> bytes {
        const std::size_t n = u16();
        if (n > max_tpm2b) {
            _failed = true;
            return {};
        }
        return take(n);
    }
    /// The bytes read so far from `from` on.
    [[nodiscard]] auto since(std::size_t from) const -> bytes {
        return {_in.begin() + static_cast<std::ptrdiff_t>(from),
                _in.begin() + static_cast<std::ptrdiff_t>(_pos)};
    }
    [[nodiscard]] auto position() const noexcept -> std::size_t { return _pos; }
    [[nodiscard]] auto failed() const noexcept -> bool { return _failed; }
    [[nodiscard]] auto at_end() const noexcept -> bool { return !_failed && _pos == _in.size(); }
    void fail() noexcept { _failed = true; }

private:
    auto need(std::size_t n) noexcept -> bool {
        if (_failed || _in.size() - _pos < n) {
            _failed = true;
            return false;
        }
        return true;
    }
    byte_view _in;
    std::size_t _pos = 0;
    bool _failed = false;
};

/// A big-endian writer, for the structures the data layer sends back.
class writer {
public:
    void u8(std::uint8_t v) { _out.push_back(v); }
    void u16(std::uint16_t v) {
        _out.push_back(static_cast<std::uint8_t>(v >> 8U));
        _out.push_back(static_cast<std::uint8_t>(v));
    }
    void u32(std::uint32_t v) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            _out.push_back(static_cast<std::uint8_t>(v >> static_cast<unsigned>(shift)));
        }
    }
    void raw(byte_view b) { _out.insert(_out.end(), b.begin(), b.end()); }
    void tpm2b(byte_view b) {
        u16(static_cast<std::uint16_t>(b.size()));
        raw(b);
    }
    [[nodiscard]] auto take() && -> bytes { return std::move(_out); }
    [[nodiscard]] auto view() const -> byte_view { return _out; }

private:
    bytes _out;
};

/// `TPMT_SYM_DEF_OBJECT`: an object's symmetric algorithm (the EK's protects
/// credentials). `algorithm == alg::null` means none.
struct sym_def {
    std::uint16_t algorithm = alg::null;
    std::uint16_t key_bits = 0;
    std::uint16_t mode = alg::null;
};

/// `TPMT_PUBLIC`, for RSA and ECC objects.
struct public_area {
    std::uint16_t type = alg::null;
    std::uint16_t name_alg = alg::null;
    std::uint32_t attributes = 0;
    bytes auth_policy;
    sym_def symmetric;
    /// The signing or encryption scheme and its hash; `alg::null` when the
    /// key leaves it to each use.
    std::uint16_t scheme = alg::null;
    std::uint16_t scheme_hash = alg::null;
    // RSA
    std::uint16_t rsa_bits = 0;
    std::uint32_t rsa_exponent = 0;  ///< 0 means the default, 65537.
    bytes rsa_modulus;
    // ECC
    std::uint16_t curve_id = 0;
    std::uint16_t kdf = alg::null;
    std::uint16_t kdf_hash = alg::null;
    bytes ecc_x;
    bytes ecc_y;
    /// The exact `TPMT_PUBLIC` bytes received: the name is their digest, so
    /// it is computed from these, never from a re-encoding.
    bytes marshaled;

    [[nodiscard]] auto has(std::uint32_t bits) const noexcept -> bool {
        return (attributes & bits) == bits;
    }
};

namespace detail {

inline void read_sym_def(reader& r, sym_def& out) {
    out.algorithm = r.u16();
    if (out.algorithm != alg::null) {
        out.key_bits = r.u16();
        out.mode = r.u16();
    }
}

inline void read_scheme(reader& r, std::uint16_t& scheme, std::uint16_t& hash) {
    scheme = r.u16();
    if (scheme == alg::ecdaa) {
        // ECDAA carries a commit count after the hash; enrollment refuses
        // it later, but the bytes still have to be stepped over.
        hash = r.u16();
        (void)r.u16();
    } else if (scheme != alg::null) {
        hash = r.u16();
    }
}

}  // namespace detail

/// Decodes a `TPMT_PUBLIC` (no size prefix) that fills `in` exactly.
[[nodiscard]] inline auto parse_tpmt_public(byte_view in) -> decoded<public_area> {
    reader r(in);
    public_area p;
    p.type = r.u16();
    p.name_alg = r.u16();
    p.attributes = r.u32();
    p.auth_policy = r.tpm2b();
    if (p.type == alg::rsa) {
        detail::read_sym_def(r, p.symmetric);
        detail::read_scheme(r, p.scheme, p.scheme_hash);
        p.rsa_bits = r.u16();
        p.rsa_exponent = r.u32();
        p.rsa_modulus = r.tpm2b();
    } else if (p.type == alg::ecc) {
        detail::read_sym_def(r, p.symmetric);
        detail::read_scheme(r, p.scheme, p.scheme_hash);
        p.curve_id = r.u16();
        detail::read_scheme(r, p.kdf, p.kdf_hash);
        p.ecc_x = r.tpm2b();
        p.ecc_y = r.tpm2b();
    } else if (!r.failed()) {
        return decoded<public_area>::fail("TPMT_PUBLIC: object type " + std::to_string(p.type) +
                                          " is neither RSA nor ECC");
    }
    if (r.failed()) {
        return decoded<public_area>::fail("TPMT_PUBLIC: truncated or oversized field");
    }
    if (!r.at_end()) {
        return decoded<public_area>::fail("TPMT_PUBLIC: trailing bytes");
    }
    if (p.type == alg::rsa && p.rsa_modulus.empty()) {
        return decoded<public_area>::fail("TPMT_PUBLIC: RSA key without a modulus");
    }
    if (p.type == alg::ecc && (p.ecc_x.empty() || p.ecc_y.empty())) {
        return decoded<public_area>::fail("TPMT_PUBLIC: ECC key without a point");
    }
    p.marshaled.assign(in.begin(), in.end());
    return p;
}

/// Encodes the fields of `p` as a `TPMT_PUBLIC` (no size prefix), the
/// inverse of `parse_tpmt_public` for RSA and ECC objects. Simulated hosts
/// and tests build objects with it; decoded objects keep the bytes they
/// arrived as in `marshaled` instead.
[[nodiscard]] inline auto marshal_tpmt_public(const public_area& p) -> bytes {
    writer w;
    w.u16(p.type);
    w.u16(p.name_alg);
    w.u32(p.attributes);
    w.tpm2b(p.auth_policy);
    w.u16(p.symmetric.algorithm);
    if (p.symmetric.algorithm != alg::null) {
        w.u16(p.symmetric.key_bits);
        w.u16(p.symmetric.mode);
    }
    w.u16(p.scheme);
    if (p.scheme != alg::null) {
        w.u16(p.scheme_hash);
    }
    if (p.type == alg::rsa) {
        w.u16(p.rsa_bits);
        w.u32(p.rsa_exponent);
        w.tpm2b(p.rsa_modulus);
    } else {
        w.u16(p.curve_id);
        w.u16(p.kdf);
        if (p.kdf != alg::null) {
            w.u16(p.kdf_hash);
        }
        w.tpm2b(p.ecc_x);
        w.tpm2b(p.ecc_y);
    }
    return std::move(w).take();
}

/// Decodes a `TPM2B_PUBLIC`: a 16-bit size, then a `TPMT_PUBLIC` of exactly
/// that size, filling `in`.
[[nodiscard]] inline auto parse_public(byte_view in) -> decoded<public_area> {
    if (in.size() < 2) {
        return decoded<public_area>::fail("TPM2B_PUBLIC: shorter than its size field");
    }
    const std::size_t n = (static_cast<std::size_t>(in[0]) << 8U) | in[1];
    if (n + 2 != in.size()) {
        return decoded<public_area>::fail("TPM2B_PUBLIC: size field says " + std::to_string(n) +
                                          " bytes, " + std::to_string(in.size() - 2) + " follow");
    }
    return parse_tpmt_public(in.subspan(2));
}

/// The size of a digest of hash algorithm `hash`; 0 for one not supported.
[[nodiscard]] constexpr auto digest_size(std::uint16_t hash) noexcept -> std::size_t {
    switch (hash) {
        case alg::sha1:
            return 20;
        case alg::sha256:
            return 32;
        case alg::sha384:
            return 48;
        case alg::sha512:
            return 64;
        default:
            return 0;
    }
}

/// One bank of a `TPML_PCR_SELECTION`: a hash and the PCR indices selected,
/// ascending, as the TPM concatenates them for the quote's digest.
struct pcr_bank {
    std::uint16_t hash = alg::null;
    std::vector<unsigned> pcrs;
    friend auto operator==(const pcr_bank&, const pcr_bank&) -> bool = default;
};

/// `TPMS_CLOCK_INFO`.
struct clock_info {
    std::uint64_t clock = 0;
    std::uint32_t reset_count = 0;
    std::uint32_t restart_count = 0;
    bool safe = false;
};

/// `TPMS_ATTEST` for a quote or a certify.
struct attest {
    std::uint16_t type = 0;
    bytes qualified_signer;
    /// The caller's nonce (`qualifyingData`), echoed by the TPM.
    bytes extra_data;
    clock_info clock;
    std::uint64_t firmware_version = 0;
    // TPMS_QUOTE_INFO
    std::vector<pcr_bank> selection;
    bytes pcr_digest;
    // TPMS_CERTIFY_INFO
    bytes certified_name;
    bytes certified_qualified_name;
    /// The exact bytes received: what the signature covers.
    bytes marshaled;
};

/// The most PCR banks and select bytes a selection may carry (a TPM has at
/// most a handful of banks and 24 PCRs).
inline constexpr std::uint32_t max_pcr_banks = 8;
inline constexpr std::uint8_t max_pcr_select = 8;

namespace detail {

inline auto read_pcr_selection(reader& r, std::vector<pcr_bank>& out) -> bool {
    const auto count = r.u32();
    if (count > max_pcr_banks) {
        r.fail();
        return false;
    }
    for (std::uint32_t i = 0; i < count && !r.failed(); ++i) {
        pcr_bank bank;
        bank.hash = r.u16();
        const auto size = r.u8();
        if (size > max_pcr_select) {
            r.fail();
            return false;
        }
        const auto select = r.take(size);
        for (std::size_t byte = 0; byte < select.size(); ++byte) {
            for (unsigned bit = 0; bit < 8; ++bit) {
                if ((select[byte] & (1U << bit)) != 0) {
                    bank.pcrs.push_back(static_cast<unsigned>(byte * 8 + bit));
                }
            }
        }
        out.push_back(std::move(bank));
    }
    return !r.failed();
}

}  // namespace detail

/// Decodes a `TPMS_ATTEST` (no size prefix) that fills `in` exactly; only
/// quote and certify attestations are accepted.
[[nodiscard]] inline auto parse_attest(byte_view in) -> decoded<attest> {
    reader r(in);
    attest a;
    const auto magic = r.u32();
    a.type = r.u16();
    if (!r.failed() && magic != generated_value) {
        return decoded<attest>::fail("TPMS_ATTEST: magic is not TPM_GENERATED_VALUE");
    }
    a.qualified_signer = r.tpm2b();
    a.extra_data = r.tpm2b();
    a.clock.clock = r.u64();
    a.clock.reset_count = r.u32();
    a.clock.restart_count = r.u32();
    const auto safe = r.u8();
    a.clock.safe = safe != 0;
    a.firmware_version = r.u64();
    if (r.failed()) {
        return decoded<attest>::fail("TPMS_ATTEST: truncated or oversized field");
    }
    if (safe > 1) {
        return decoded<attest>::fail("TPMS_ATTEST: clock safe flag is not a boolean");
    }
    if (a.type == st::attest_quote) {
        detail::read_pcr_selection(r, a.selection);
        a.pcr_digest = r.tpm2b();
    } else if (a.type == st::attest_certify) {
        a.certified_name = r.tpm2b();
        a.certified_qualified_name = r.tpm2b();
    } else {
        return decoded<attest>::fail("TPMS_ATTEST: type " + std::to_string(a.type) +
                                     " is neither a quote nor a certify");
    }
    if (r.failed()) {
        return decoded<attest>::fail("TPMS_ATTEST: truncated or oversized field");
    }
    if (!r.at_end()) {
        return decoded<attest>::fail("TPMS_ATTEST: trailing bytes");
    }
    a.marshaled.assign(in.begin(), in.end());
    return a;
}

/// `TPMT_SIGNATURE` for RSASSA, RSAPSS and ECDSA.
struct signature {
    std::uint16_t sig_alg = alg::null;
    std::uint16_t hash = alg::null;
    bytes rsa;  ///< RSASSA/RSAPSS signature.
    bytes ecdsa_r;
    bytes ecdsa_s;
};

/// Decodes a `TPMT_SIGNATURE` that fills `in` exactly.
[[nodiscard]] inline auto parse_signature(byte_view in) -> decoded<signature> {
    reader r(in);
    signature s;
    s.sig_alg = r.u16();
    if (s.sig_alg == alg::rsassa || s.sig_alg == alg::rsapss) {
        s.hash = r.u16();
        s.rsa = r.tpm2b();
    } else if (s.sig_alg == alg::ecdsa) {
        s.hash = r.u16();
        s.ecdsa_r = r.tpm2b();
        s.ecdsa_s = r.tpm2b();
    } else if (!r.failed()) {
        return decoded<signature>::fail("TPMT_SIGNATURE: algorithm " + std::to_string(s.sig_alg) +
                                        " is not RSASSA, RSAPSS or ECDSA");
    }
    if (r.failed()) {
        return decoded<signature>::fail("TPMT_SIGNATURE: truncated or oversized field");
    }
    if (!r.at_end()) {
        return decoded<signature>::fail("TPMT_SIGNATURE: trailing bytes");
    }
    return s;
}

}  // namespace kythira::metal::tpm2
