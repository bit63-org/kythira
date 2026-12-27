// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file tpm_key_provider.hpp
/// @brief The pieces of the TPM key provider a host image's node binary
///        signs its TLS handshakes through (.kiro/specs/metal-host-lifecycle/
///        task 7b-2a, Requirements 4.4 and 6.1).
///
/// A role image's TLS key is a primary key of the TPM's owner hierarchy,
/// made again from 32 `unique` bytes (`host_attestation.hpp`); its private
/// half never leaves the TPM. The node binary the image runs reads its key
/// as every Kythira node does, from the file `KYTHIRA_NODE_TLS_KEY` names,
/// through OpenSSL. So the image gives it:
///
/// - a **key file** that is a PEM block labelled `KYTHIRA METAL TPM KEY`
///   whose body is the 32 `unique` bytes and nothing else (no key: the
///   bytes make the key only in this TPM, under its current owner seed);
/// - an **OpenSSL configuration** (`OPENSSL_CONF`) that activates the
///   default provider and the module `kythira-metal-tpm.so`
///   (`services/metal/cmd/metal_tpm_provider/`), with the TPM it talks to
///   as the module's `tpm` setting.
///
/// The module decodes that PEM block into an EC key whose public half the
/// TPM returned when it made the key and whose signatures are
/// `TPM2_Sign` (ECDSA), so `SSL_CTX_use_PrivateKey_file`, the certificate
/// check and every handshake work unchanged in any node binary whose TLS is
/// OpenSSL's. This header holds what the module and the init share, so the
/// unit tests check it without loading the module: the key file codec, the
/// configuration text, and the channel to the TPM (the kernel's resource
/// manager, or swtpm's raw TCP port for tests), safe across the threads a
/// server signs handshakes on.
///
/// The image-side rule holds: no `std::expected`, nothing of the registry.

#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/tpm2_wire.hpp>

#include <openssl/evp.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal::tpm_key {

using tpm2::byte_view;
using tpm2::bytes;
using tpm2::decoded;

/// The PEM label of a TPM key file.
inline constexpr std::string_view pem_label = "KYTHIRA METAL TPM KEY";
/// The provider's name in an OpenSSL configuration, and so in property
/// queries (`provider=kythira_metal_tpm`).
inline constexpr std::string_view provider_name = "kythira_metal_tpm";
/// Where an image keeps the module.
inline constexpr std::string_view module_path = "/usr/lib/kythira/kythira-metal-tpm.so";
/// The TPM a host image's module talks to.
inline constexpr std::string_view default_tpm = "/dev/tpmrm0";
/// The size of an ECDSA P-256 signature in DER at most.
inline constexpr std::size_t max_signature = 72;

namespace detail {

inline auto begin_line() -> std::string {
    return "-----BEGIN " + std::string(pem_label) + "-----";
}
inline auto end_line() -> std::string {
    return "-----END " + std::string(pem_label) + "-----";
}

}  // namespace detail

/// The key file for the TLS key made from `unique` (32 bytes).
[[nodiscard]] inline auto key_file(byte_view unique) -> std::string {
    std::string b64(((unique.size() + 2) / 3) * 4 + 1, '\0');
    const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(b64.data()), unique.data(),
                                  static_cast<int>(unique.size()));
    b64.resize(n < 0 ? 0 : static_cast<std::size_t>(n));
    return detail::begin_line() + "\n" + b64 + "\n" + detail::end_line() + "\n";
}

/// Whether `text` holds a TPM key file's block at all: what the module's
/// decoder asks before it claims an input, so every other PEM file is left
/// to the default provider untouched.
[[nodiscard]] inline auto is_key_file(std::string_view text) -> bool {
    return text.find(detail::begin_line()) != std::string_view::npos;
}

/// The `unique` bytes of a key file: one block, base64 of exactly 32
/// bytes, nothing but white space around it.
[[nodiscard]] inline auto parse_key_file(std::string_view text) -> decoded<bytes> {
    using result = decoded<bytes>;
    const auto begin = detail::begin_line();
    const auto end = detail::end_line();
    const auto b = text.find(begin);
    if (b == std::string_view::npos) {
        return result::fail("not a TPM key file: no " + begin + " line");
    }
    const auto is_space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    for (const char c : text.substr(0, b)) {
        if (!is_space(c)) {
            return result::fail("a TPM key file has text before its block");
        }
    }
    const auto body_at = b + begin.size();
    const auto e = text.find(end, body_at);
    if (e == std::string_view::npos) {
        return result::fail("a TPM key file has no " + end + " line");
    }
    for (const char c : text.substr(e + end.size())) {
        if (!is_space(c)) {
            return result::fail("a TPM key file has text after its block");
        }
    }
    std::string b64;
    for (const char c : text.substr(body_at, e - body_at)) {
        if (!is_space(c)) {
            b64 += c;
        }
    }
    // 32 bytes are 44 characters with one '=' of padding.
    if (b64.size() != 44 || b64[43] != '=' || b64[42] == '=') {
        return result::fail("a TPM key file's body is not 32 bytes of base64");
    }
    bytes out(33);
    const int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(b64.data()),
                                  static_cast<int>(b64.size()));
    if (n != 33) {
        return result::fail("a TPM key file's body is not base64");
    }
    out.resize(32);  // EVP_DecodeBlock counts the padding as a zero byte
    return out;
}

/// The OpenSSL configuration a node binary loads the module by: the
/// default provider (which a configuration that names any provider must
/// activate itself) and this one, at `module`, talking to `tpm`.
[[nodiscard]] inline auto openssl_config(std::string_view module = module_path,
                                         std::string_view tpm = default_tpm) -> std::string {
    std::string out;
    out += "# Written by kythira-metal-image: the node's TLS key is in the TPM.\n";
    out += "openssl_conf = openssl_init\n\n";
    out += "[openssl_init]\nproviders = provider_sect\n\n";
    out += "[provider_sect]\ndefault = default_sect\n";
    out += std::string(provider_name) + " = tpm_sect\n\n";
    out += "[default_sect]\nactivate = 1\n\n";
    out += "[tpm_sect]\nmodule = " + std::string(module) + "\ntpm = " + std::string(tpm) +
           "\nactivate = 1\n";
    return out;
}

/// The TPM the module talks to, one command at a time whichever thread
/// sends it. `spec` is a character device (`/dev/tpmrm0`) or, for tests,
/// `tcp:HOST:PORT`, swtpm's raw command port.
class channel {
public:
    explicit channel(std::string spec) : _spec(std::move(spec)) {}
    ~channel() { close(); }
    channel(const channel&) = delete;
    auto operator=(const channel&) -> channel& = delete;
    channel(channel&&) = delete;
    auto operator=(channel&&) -> channel& = delete;

    [[nodiscard]] auto spec() const -> const std::string& { return _spec; }

    /// Sends `command` and returns its whole response, opening the TPM on
    /// first use.
    auto send(byte_view command) -> decoded<bytes> {
        const std::lock_guard lock(_mu);
        if (_fd < 0) {
            if (auto opened = open(); !opened.ok()) {
                return decoded<bytes>::fail(opened.error());
            }
        }
        if (!write_all(command)) {
            const auto why = std::string("TPM ") + _spec + ": write: " + std::strerror(errno);
            close();
            return decoded<bytes>::fail(why);
        }
        bytes out(host_tpm::max_response);
        std::size_t got = 0;
        std::size_t want = 10;
        while (got < want) {
            const auto n = ::read(_fd, out.data() + got, out.size() - got);
            if (n <= 0) {
                const auto why = std::string("TPM ") + _spec + ": read: " +
                                 (n == 0 ? std::string("closed") : std::strerror(errno));
                close();
                return decoded<bytes>::fail(why);
            }
            got += static_cast<std::size_t>(n);
            if (!_stream) {
                break;  // the kernel's device hands back one whole response a read
            }
            if (got >= 6) {
                want = (std::size_t{out[2]} << 24U) | (std::size_t{out[3]} << 16U) |
                       (std::size_t{out[4]} << 8U) | out[5];
                if (want > out.size()) {
                    close();
                    return decoded<bytes>::fail("TPM " + _spec + ": response too large");
                }
            }
        }
        out.resize(got);
        return out;
    }

    /// This channel as a `host_tpm::transport` (which must not outlive it),
    /// resending what the TPM asks to have resent.
    [[nodiscard]] auto as_transport() -> host_tpm::transport {
        return host_tpm::retrying([this](byte_view c) { return send(c); });
    }

private:
    auto open() -> decoded<bool> {
        constexpr std::string_view tcp = "tcp:";
        if (!_spec.starts_with(tcp)) {
            _fd = ::open(_spec.c_str(), O_RDWR | O_CLOEXEC);
            if (_fd < 0) {
                return decoded<bool>::fail("TPM " + _spec + ": " + std::strerror(errno));
            }
            _stream = false;
            return true;
        }
        const std::string_view rest = std::string_view(_spec).substr(tcp.size());
        const auto colon = rest.rfind(':');
        if (colon == std::string_view::npos) {
            return decoded<bool>::fail("TPM " + _spec + ": expected tcp:HOST:PORT");
        }
        const std::string host(rest.substr(0, colon));
        const std::string port(rest.substr(colon + 1));
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* found = nullptr;
        if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &found) != 0 || found == nullptr) {
            return decoded<bool>::fail("TPM " + _spec + ": cannot resolve");
        }
        const std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> owner(found, &::freeaddrinfo);
        for (auto* a = found; a != nullptr; a = a->ai_next) {
            const int fd = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
            if (fd < 0) {
                continue;
            }
            if (::connect(fd, a->ai_addr, a->ai_addrlen) == 0) {
                _fd = fd;
                _stream = true;
                return true;
            }
            ::close(fd);
        }
        return decoded<bool>::fail("TPM " + _spec + ": cannot connect");
    }

    auto write_all(byte_view c) -> bool {
        std::size_t done = 0;
        while (done < c.size()) {
            const auto n = ::write(_fd, c.data() + done, c.size() - done);
            if (n <= 0) {
                return false;
            }
            done += static_cast<std::size_t>(n);
            if (!_stream && done != c.size()) {
                return false;  // the device takes a command in one write or not at all
            }
        }
        return true;
    }

    void close() {
        if (_fd >= 0) {
            ::close(_fd);
            _fd = -1;
        }
    }

    std::string _spec;
    std::mutex _mu;
    int _fd = -1;
    bool _stream = false;
};

/// A TLS key made in the TPM: its handle there and its public point.
struct loaded_key {
    std::uint32_t handle = 0;
    bytes unique;
    bytes x;
    bytes y;

    /// The uncompressed point (`04 || x || y`), as OpenSSL's EC keys
    /// encode a public key.
    [[nodiscard]] auto encoded_point() const -> bytes {
        bytes out{0x04};
        out.insert(out.end(), x.begin(), x.end());
        out.insert(out.end(), y.begin(), y.end());
        return out;
    }
};

/// Makes the TLS key from `unique` in the TPM behind `tpm`.
[[nodiscard]] inline auto load(const host_tpm::transport& tpm, byte_view unique)
    -> decoded<loaded_key> {
    using result = decoded<loaded_key>;
    if (unique.size() != 32) {
        return result::fail("a TLS key's unique value is not 32 bytes");
    }
    auto made =
        host_tpm::create_primary(tpm, host_tpm::rh_owner, host_tpm::tls_key_template(unique));
    if (!made.ok()) {
        return result::fail("the TLS key: " + made.error());
    }
    const auto& p = made->public_area;
    if (p.type != tpm2::alg::ecc || p.curve_id != tpm2::curve::nist_p256 || p.ecc_x.size() != 32 ||
        p.ecc_y.size() != 32) {
        (void)tpm(host_tpm::flush_context_command(made->handle));
        return result::fail("the TLS key: the TPM did not make a P-256 key");
    }
    loaded_key k;
    k.handle = made->handle;
    k.unique.assign(unique.begin(), unique.end());
    k.x = p.ecc_x;
    k.y = p.ecc_y;
    return k;
}

/// The DER ECDSA signature the TPM makes with `k` over `digest`. ECDSA on
/// P-256 signs the leftmost 256 bits of whatever digest it is given, so a
/// longer digest (TLS 1.2 may pair SHA-384 with a P-256 key) is cut to 32
/// bytes and a shorter one is zero-extended on the left, which is the same
/// integer: the signature is the one a software key would make.
[[nodiscard]] inline auto sign(const host_tpm::transport& tpm, const loaded_key& k,
                               byte_view digest) -> decoded<bytes> {
    bytes d(32, 0);
    if (digest.size() >= 32) {
        std::copy_n(digest.begin(), 32, d.begin());
    } else {
        std::copy(digest.begin(), digest.end(),
                  d.begin() + static_cast<std::ptrdiff_t>(32 - digest.size()));
    }
    auto r = tpm(host_tpm::sign_command(k.handle, d));
    if (!r.ok()) {
        return decoded<bytes>::fail(r.error());
    }
    return host_tpm::parse_sign_response(*r);
}

}  // namespace kythira::metal::tpm_key
