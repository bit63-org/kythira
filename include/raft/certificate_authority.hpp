// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file certificate_authority.hpp
/// @brief In-process X.509 certificate authority for issuing real, cryptographically
///        valid root CA and leaf certificates in tests and tooling.
///
/// No OpenSSL types appear in this header: all cryptographic state lives behind a
/// pimpl (`certificate_authority::impl`), so consumers do not need OpenSSL headers
/// merely to hold a `certificate_authority`. See `certificate_authority_impl.hpp`
/// for the implementation.

#include <raft/certificate_serial.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace raft::testing {

class certificate_authority;

namespace detail_testing {
/// Test-only accessor for the CA's own private key PEM. Not part of the stable
/// public API — `certificate_authority` deliberately has no such accessor
/// (Requirement 1.3); this exists solely so test code can round-trip a CA's
/// material through `certificate_authority::from_existing()`.
[[nodiscard]] auto unsafe_extract_ca_private_key_pem(const certificate_authority& ca)
    -> std::string;
}  // namespace detail_testing

/// Key algorithm used when generating a root CA or leaf certificate's key pair.
enum class key_algorithm : std::uint8_t {
    rsa_2048,
    rsa_4096,
    ecdsa_p256,
    ecdsa_p384
};

/// Subject/issuer distinguished name fields used when building a certificate.
struct distinguished_name {
    std::string common_name;
    std::string organization{"Kythira Test CA"};
    std::string country{"US"};
};

/// Options controlling root CA generation. See `certificate_authority::certificate_authority`.
struct ca_options {
    distinguished_name subject{.common_name = "Kythira Test Root CA"};
    key_algorithm algorithm{key_algorithm::ecdsa_p256};
    std::chrono::seconds validity{std::chrono::hours(24 * 365)};
};

/// Options for `certificate_authority::issue_intermediate`: a subordinate CA
/// whose certificate this CA signs. An offline root issues an online
/// intermediate for ordinary certificates and a bootstrap intermediate for
/// bootstrap identity certificates (`raft/bootstrap_identity.hpp`,
/// `.kiro/specs/az-cold-start/` Requirements 3.4 and 9.4).
struct intermediate_options {
    distinguished_name subject{.common_name = "Kythira Intermediate CA"};
    key_algorithm algorithm{key_algorithm::ecdsa_p256};
    /// A minute in the past by default; see `leaf_certificate_options`.
    std::chrono::system_clock::time_point not_before{std::chrono::system_clock::now() -
                                                     std::chrono::minutes(1)};
    std::chrono::seconds validity{std::chrono::hours(24 * 365)};
    /// basicConstraints pathLenConstraint: 0 lets it issue only leaves.
    int path_length{0};
    /// certificatePolicies, dotted decimal. A verifier that requires a
    /// policy (X509_V_FLAG_EXPLICIT_POLICY) then accepts only chains whose
    /// every CA certificate names it.
    std::vector<std::string> policy_oids;
};

/// A CA key that signs somewhere else, such as on a PKCS#11 token
/// (raft/pkcs11_ca_key.hpp): `certificate_authority::from_external` uses it
/// for every certificate and CRL, and never holds the private key.
struct external_ca_key {
    /// Signs `digest`, the SHA-384 of what is signed for a P-384 key and its
    /// SHA-256 otherwise, and returns the signature as X.509 carries it: a
    /// DER ECDSA-Sig-Value for an EC key, the PKCS#1 v1.5 signature for RSA.
    std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t> digest)> sign;
};

/// Options controlling leaf certificate issuance. See `certificate_authority::issue`.
struct leaf_certificate_options {
    distinguished_name subject;
    key_algorithm algorithm{key_algorithm::ecdsa_p256};
    std::vector<std::string> dns_names;
    std::vector<std::string> ip_addresses;
    /// URI SANs, e.g. a textual node id's `urn:kythira:node:<id>` peer name
    /// (`ca_http_helpers.hpp`). Absolute URIs only; see
    /// `detail::validate_uri_san`.
    std::vector<std::string> uri_names;
    bool server_auth{true};
    bool client_auth{false};
    /// A minute in the past by default, as the root's is. OpenSSL checks
    /// validity against time(), which on Linux reads the coarse clock and
    /// can trail system_clock::now() across a second boundary; a notBefore
    /// of exactly "now" then reads as not yet valid for a few milliseconds.
    std::chrono::system_clock::time_point not_before{std::chrono::system_clock::now() -
                                                     std::chrono::minutes(1)};
    std::chrono::seconds validity{std::chrono::hours(24 * 30)};
    /// certificatePolicies, dotted decimal ("2.25.<n>"); none by default.
    /// Bootstrap identity certificates carry
    /// `raft::testing::bootstrap::policy_oid`.
    std::vector<std::string> policy_oids;
};

/// PEM-encoded output of a certificate issuance call.
struct pem_material {
    std::string certificate_pem;
    std::string private_key_pem;  ///< Empty for `sign_csr()` results — the CA never sees the key.
    std::string chain_pem;        ///< Leaf first, then each issuer up to and including the
                                  ///< root, PEM-concatenated. Empty only for the root itself.
    /// Exposed so `revoke()` can match without reparsing PEM. Up to 20 octets
    /// for a cloud provider's certificate; this CA's own serials fit 64 bits.
    /// Zero when a provider could not read it.
    certificate_serial serial;
};

/// Options controlling `certificate_authority::sign_csr()`: the same SAN/keyUsage/
/// EKU/validity fields as `leaf_certificate_options`, minus the key-algorithm
/// selector (the key already exists inside the CSR) and the subject (taken from
/// the CSR's own embedded subject).
struct csr_signing_options {
    std::vector<std::string> dns_names;
    std::vector<std::string> ip_addresses;
    std::vector<std::string> uri_names;  ///< See `leaf_certificate_options::uri_names`.
    bool server_auth{true};
    bool client_auth{false};
    std::chrono::seconds validity{std::chrono::hours(24 * 30)};
    std::vector<std::string> policy_oids;  ///< See `leaf_certificate_options::policy_oids`.
};

/// Output of `generate_key_and_csr()`: a freshly generated private key plus a CSR
/// carrying the corresponding public key. The private key never leaves the caller.
struct csr_material {
    std::string private_key_pem;
    std::string csr_pem;
};

/// In-process X.509 certificate authority: generates a self-signed root CA on
/// construction (no filesystem or network I/O) and issues leaf certificates signed
/// by that root. Safe to call concurrently from multiple threads on one instance.
class certificate_authority {
public:
    explicit certificate_authority(ca_options options = {});
    ~certificate_authority();

    certificate_authority(const certificate_authority&) = delete;
    certificate_authority& operator=(const certificate_authority&) = delete;
    certificate_authority(certificate_authority&&) noexcept;
    certificate_authority& operator=(certificate_authority&&) noexcept;

    /// Returns this CA's own certificate as PEM text: the root for a root CA,
    /// the intermediate's certificate for one built with an issuer chain. No
    /// accessor exposes the CA's private key in PEM form — it is consumed
    /// internally for signing only.
    [[nodiscard]] auto root_certificate_pem() const -> const std::string&;

    /// This CA's certificate followed by its issuers up to the root, PEM-
    /// concatenated: what every certificate it issues carries after itself
    /// in `pem_material::chain_pem`. Just the root for a root CA.
    [[nodiscard]] auto ca_chain_pem() const -> std::string;

    /// Issues a subordinate CA certificate with a fresh key. Its
    /// `chain_pem` is the intermediate followed by `ca_chain_pem()`, which
    /// is what `from_existing(cert, key, issuer_chain)` takes back (minus the
    /// intermediate itself). Throws `std::invalid_argument` when its validity
    /// would end after this CA's own, or for a bad policy OID or a negative
    /// path length. The serial is recorded, so `revoke()` accepts it.
    [[nodiscard]] auto issue_intermediate(intermediate_options options) -> pem_material;

    /// As `issue_intermediate`, for a key that already exists elsewhere (a
    /// CA cluster's own, an HSM's): the subject and public key come from
    /// the CSR, whose self-signature is checked; `options.subject` and
    /// `options.algorithm` are unused, and `private_key_pem` is empty. How
    /// an offline root signs an intermediate it never sees the key of.
    [[nodiscard]] auto sign_intermediate_csr(std::string csr_pem, intermediate_options options)
        -> pem_material;

    /// Issues a leaf certificate signed by this instance's root CA. Throws
    /// `std::invalid_argument` when `dns_names`, `ip_addresses` and `uri_names`
    /// are all empty.
    [[nodiscard]] auto issue(leaf_certificate_options options) -> pem_material;

    /// Same as `issue()`, but with `notBefore`/`notAfter` both shifted into the past
    /// (default: issued 2 days ago, expired 1 day ago).
    [[nodiscard]] auto issue_expired(leaf_certificate_options options) -> pem_material;

    /// Same as `issue()`, but with `notBefore` shifted into the future (default: +1 day).
    [[nodiscard]] auto issue_not_yet_valid(leaf_certificate_options options) -> pem_material;

    /// Marks the certificate identified by `cert.serial` as revoked (revocation time
    /// "now"). Throws `std::invalid_argument` if that serial was not issued by this
    /// instance.
    auto revoke(const pem_material& cert) -> void;

    /// Records `serial` as revoked without requiring that this instance
    /// issued it — for reconstructing revocation history (e.g.
    /// `ca_cluster_node` replaying a replicated ledger into a signer rebuilt
    /// via `from_existing()` after a leader failover, which has no local
    /// record of certificates issued by a different instance). Idempotent.
    auto mark_revoked_externally(const certificate_serial& serial,
                                 std::chrono::system_clock::time_point revoked_at) -> void;

    /// Returns a PEM-encoded, CA-signed CRL listing every revoked serial and its
    /// revocation time. Rebuilt fresh on every call.
    [[nodiscard]] auto crl_pem() const -> std::string;

    /// Parses `csr_pem`'s embedded public key and subject, applies SAN/keyUsage/
    /// EKU/validity from `options`, signs the resulting certificate with this
    /// instance's CA key, and returns a `pem_material` whose `private_key_pem` is
    /// empty — the CA never sees the requester's private key. Throws
    /// `std::invalid_argument` on an unparseable CSR, a CSR whose self-signature
    /// doesn't verify, or SAN-less `options`.
    [[nodiscard]] auto sign_csr(std::string csr_pem, csr_signing_options options) -> pem_material;

    /// Constructs a `certificate_authority` around already-existing root CA
    /// material instead of generating a fresh root. Throws `std::invalid_argument`
    /// on unparseable PEM or a key/certificate mismatch.
    [[nodiscard]] static auto from_existing(std::string ca_cert_pem, std::string ca_key_pem)
        -> certificate_authority;

    /// As above for an intermediate: `issuer_chain_pem` holds the issuers of
    /// `ca_cert_pem`, nearest first, up to and including the root. Throws
    /// `std::invalid_argument` when the chain does not parse, is empty, or
    /// its first certificate did not issue `ca_cert_pem`.
    [[nodiscard]] static auto from_existing(std::string ca_cert_pem, std::string ca_key_pem,
                                            std::string issuer_chain_pem) -> certificate_authority;

    /// Constructs a `certificate_authority` whose root key signs elsewhere
    /// (`external_ca_key`); `ca_cert_pem` holds its public half. Every
    /// signature is checked against that certificate, and a first CRL is
    /// signed here, so a key that is not the certificate's fails now with
    /// `std::invalid_argument`. EC (P-256, P-384) and RSA keys.
    [[nodiscard]] static auto from_external(std::string ca_cert_pem, external_ca_key key)
        -> certificate_authority;

    /// As above for an intermediate whose key signs elsewhere; the chain
    /// is checked as `from_existing`'s is.
    [[nodiscard]] static auto from_external(std::string ca_cert_pem, external_ca_key key,
                                            std::string issuer_chain_pem) -> certificate_authority;

    /// A self-signed root certificate (PEM) for the key whose public half is
    /// `public_key_pem` (SubjectPublicKeyInfo), signed through `key`: how a
    /// CA whose key was made on a token gets its certificate. `options`
    /// gives the subject and validity; its algorithm is unused.
    [[nodiscard]] static auto make_external_root(const ca_options& options,
                                                 const std::string& public_key_pem,
                                                 const external_ca_key& key) -> std::string;

    /// Exports this instance's own root CA certificate and private key as
    /// PEM (in `pem_material::certificate_pem`/`private_key_pem`; `chain_pem`
    /// and `serial` are unused and left default). For callers that need to
    /// durably persist or replicate the CA's identity themselves rather than
    /// relying on this in-process instance's lifetime — e.g.
    /// `ca_cluster_node`'s `--bootstrap-ca` path, which encrypts this key
    /// before committing it to the replicated Raft log (Requirement 17.4) and
    /// later reconstructs an equivalent instance via `from_existing()`.
    /// Ordinary callers SHOULD NOT need this: `certificate_authority`
    /// otherwise deliberately never exposes its own private key
    /// (Requirement 1.3) — reach for `issue()`/`sign_csr()` instead. A CA
    /// made with `from_external()` has no private key to export and throws
    /// `std::logic_error`.
    [[nodiscard]] auto export_root_material() const -> pem_material;

private:
    friend auto detail_testing::unsafe_extract_ca_private_key_pem(const certificate_authority&)
        -> std::string;

    struct impl;
    std::unique_ptr<impl> _impl;

    explicit certificate_authority(std::unique_ptr<impl> existing_impl);
};

/// The policy OIDs a PEM certificate's certificatePolicies extension names,
/// dotted decimal, in order; empty when it has none. Throws
/// `std::invalid_argument` on unparseable PEM or an undecodable extension.
[[nodiscard]] auto certificate_policy_oids(const std::string& cert_pem) -> std::vector<std::string>;

/// A PEM certificate's notBefore and notAfter. Throws
/// `std::invalid_argument` on unparseable PEM.
struct certificate_validity {
    std::chrono::system_clock::time_point not_before;
    std::chrono::system_clock::time_point not_after;
};
[[nodiscard]] auto read_certificate_validity(const std::string& cert_pem) -> certificate_validity;

/// Fixture defined in `tests/ca_test_fixture.hpp`; forward-declared here only so
/// `temp_cert_files` can grant it access to `replace_atomically()`.
class ca_test_fixture;

/// RAII helper: materializes a `pem_material`'s non-empty fields as files under a
/// uniquely-named directory beneath the system temp directory, and removes that
/// directory (best-effort) on destruction. The private key file is created with
/// mode 0600.
class temp_cert_files {
public:
    explicit temp_cert_files(const pem_material& material);
    ~temp_cert_files();

    temp_cert_files(const temp_cert_files&) = delete;
    temp_cert_files& operator=(const temp_cert_files&) = delete;
    temp_cert_files(temp_cert_files&&) = delete;
    temp_cert_files& operator=(temp_cert_files&&) = delete;

    [[nodiscard]] auto cert_path() const -> const std::string&;
    [[nodiscard]] auto key_path() const -> const std::string&;
    [[nodiscard]] auto chain_path() const -> const std::string&;  ///< "" if no chain material.

private:
    friend class ca_test_fixture;

    /// Writes `cert.pem.tmp`/`key.pem.tmp`/`chain.pem.tmp` in the same directory,
    /// then `std::filesystem::rename()`s each over its non-`.tmp` counterpart — an
    /// atomic same-filesystem replace per POSIX, so a concurrent reader (e.g. a
    /// transport's `reload_tls_material()` poller) never observes a
    /// partially-written file. Used only by `ca_test_fixture::renew()`.
    auto replace_atomically(const pem_material& material) -> void;

    std::string _dir;
    std::string _cert_path;
    std::string _key_path;
    std::string _chain_path;
};

}  // namespace raft::testing
