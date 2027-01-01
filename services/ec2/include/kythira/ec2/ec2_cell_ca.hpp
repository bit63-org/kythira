// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_cell_ca.hpp
/// @brief The per-cell certificate hierarchy: which intermediates the
///        regional root issues, what every cell certificate carries, leaf
///        lifetimes and renewal, storage role key rotation, and the check a
///        verifier makes of a peer's chain (`.kiro/specs/fleet-cells/` task
///        4, CA half, Requirements 6.1-6.4; design "Keys and certificates",
///        CA).
///
/// ### The hierarchy (Requirement 6.1)
///
/// The existing Kythira CA (`raft/certificate_authority.hpp`) runs the
/// regional root, offline-ish in the HSM, and issues only intermediates:
/// one per cell and purpose. The purposes are server mTLS, storage role,
/// network role and VTEP credentials, so a cell's storage intermediate can
/// be lost or rotated without touching its VTEPs, and no cell's CA can
/// issue for another cell. `cell_intermediate_options` builds what the root
/// signs (through `issue_intermediate`, or `sign_intermediate_csr` when the
/// intermediate's key was made in the cell's HSM); path length 0, so an
/// intermediate issues leaves only.
///
/// ### Naming the cell (Requirement 6.2)
///
/// Every intermediate and every leaf names its purpose and its cell twice:
///
/// - two certificate policies under this module's arc
///   (`2.25.<uuid>`, RFC 4122 UUID-derived, so no registration is needed):
///   `<arc>.<purpose>` and `<arc>.<purpose>.<cell>`. OpenSSL's explicit
///   policy check (`X509_V_FLAG_EXPLICIT_POLICY`) then accepts a chain only
///   when the intermediate and the leaf both carry the required policy, so
///   a leaf cannot claim a cell its issuer was not made for;
/// - a URI SAN, `urn:kythira:ec2:cell:<cell>:<purpose>`, for logs and for
///   peers that read the name rather than verify policy.
///
/// `verify_cell_peer` requires `<arc>.<purpose>.<verifier's cell>` where
/// only same-cell peers are expected (server mTLS to the cell's
/// controller, storage roles) and `<arc>.<purpose>` where cross-cell peers
/// are expected (network roles, which read regional VPC streams, and
/// VTEPs, whose tunnels cross cells).
///
/// ### Lifetimes, renewal and key rotation (Requirements 6.3, 6.4)
///
/// Leaves are short so revocation lists stay small: server mTLS 7 days,
/// role certificates 3 days, VTEP credentials 24 hours. A holder renews
/// once a third of the lifetime is left (`renewal_due`). Storage role keys
/// are replaced on the renewal that falls at or after the configured
/// interval (30 days by default) since the key was made, by signing the
/// CSR of a fresh key (`plan_leaf_renewal`), which closes the
/// block-volume-service gap where a renewed certificate kept the same key
/// for ever. Other purposes keep their key on renewal, as today.
///
/// Builds on every toolchain; the verifier needs OpenSSL, which every EC2
/// build has.

#include <raft/certificate_authority.hpp>

#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <kythira/ec2/ec2_cells.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

enum class cell_cert_purpose : std::uint8_t {
    server_mtls = 1,   ///< a server's mTLS to its cell's controller
    storage_role = 2,  ///< storage roles (hold, khold targets)
    network_role = 3,  ///< network roles
    vtep = 4,          ///< VTEP credentials
};

inline constexpr std::array<cell_cert_purpose, 4> k_cell_cert_purposes{
    cell_cert_purpose::server_mtls, cell_cert_purpose::storage_role,
    cell_cert_purpose::network_role, cell_cert_purpose::vtep};

[[nodiscard]] constexpr auto cell_cert_purpose_name(cell_cert_purpose p) noexcept
    -> std::string_view {
    switch (p) {
        case cell_cert_purpose::server_mtls:
            return "server-mtls";
        case cell_cert_purpose::storage_role:
            return "storage-role";
        case cell_cert_purpose::network_role:
            return "network-role";
        case cell_cert_purpose::vtep:
            return "vtep";
    }
    return "unknown";
}

enum class cell_peer_scope : std::uint8_t {
    same_cell,  ///< only peers from the verifier's own cell
    any_cell,   ///< peers from any cell of the region
};

/// Which peers a verifier of `p` certificates accepts (Requirement 6.2).
[[nodiscard]] constexpr auto peer_scope_of(cell_cert_purpose p) noexcept -> cell_peer_scope {
    switch (p) {
        case cell_cert_purpose::server_mtls:
        case cell_cert_purpose::storage_role:
            return cell_peer_scope::same_cell;
        case cell_cert_purpose::network_role:
        case cell_cert_purpose::vtep:
            return cell_peer_scope::any_cell;
    }
    return cell_peer_scope::same_cell;
}

/// The policy arc for cell certificates: `2.25.` and a random UUID as an
/// integer (ITU-T X.667), so it needs no registration and clashes with
/// nothing else (bootstrap identities use another UUID).
inline constexpr std::string_view k_cell_policy_arc =
    "2.25.193022804953964945018378701808819034959";

[[nodiscard]] inline auto purpose_policy_oid(cell_cert_purpose p) -> std::string {
    return std::string(k_cell_policy_arc) + "." + std::to_string(static_cast<unsigned>(p));
}

[[nodiscard]] inline auto cell_policy_oid(cell_id cell, cell_cert_purpose p) -> std::string {
    return purpose_policy_oid(p) + "." + std::to_string(cell);
}

[[nodiscard]] inline auto cell_uri(cell_id cell, cell_cert_purpose p) -> std::string {
    return "urn:kythira:ec2:cell:" + std::to_string(cell) + ":" +
           std::string(cell_cert_purpose_name(p));
}

/// The policy a verifier in `verifier_cell` requires of `p` peers.
[[nodiscard]] inline auto required_peer_policy(cell_id verifier_cell, cell_cert_purpose p)
    -> std::string {
    return peer_scope_of(p) == cell_peer_scope::same_cell ? cell_policy_oid(verifier_cell, p)
                                                          : purpose_policy_oid(p);
}

/// Lifetimes and rotation (Requirements 6.3, 6.4); the defaults are the
/// spec's.
struct cell_ca_config {
    std::chrono::seconds _intermediate{std::chrono::hours(24 * 365)};
    std::chrono::seconds _server_mtls{std::chrono::hours(24 * 7)};
    std::chrono::seconds _role{std::chrono::hours(24 * 3)};
    std::chrono::seconds _vtep{std::chrono::hours(24)};
    std::chrono::seconds _storage_key_rotation{std::chrono::hours(24 * 30)};
    std::string _organization{"Kythira"};
};

[[nodiscard]] inline auto leaf_lifetime(const cell_ca_config& c, cell_cert_purpose p)
    -> std::chrono::seconds {
    switch (p) {
        case cell_cert_purpose::server_mtls:
            return c._server_mtls;
        case cell_cert_purpose::storage_role:
        case cell_cert_purpose::network_role:
            return c._role;
        case cell_cert_purpose::vtep:
            return c._vtep;
    }
    return c._vtep;
}

/// How often `p` keys are replaced on renewal; nullopt keeps the key.
[[nodiscard]] inline auto key_rotation_interval(const cell_ca_config& c, cell_cert_purpose p)
    -> std::optional<std::chrono::seconds> {
    if (p == cell_cert_purpose::storage_role) {
        return c._storage_key_rotation;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto cell_policies(cell_id cell, cell_cert_purpose p)
    -> std::vector<std::string> {
    return {purpose_policy_oid(p), cell_policy_oid(cell, p)};
}

/// What the regional root signs for `cell`'s `p` intermediate.
[[nodiscard]] inline auto cell_intermediate_options(
    cell_id cell, cell_cert_purpose p, const cell_ca_config& c = {},
    std::chrono::system_clock::time_point not_before = std::chrono::system_clock::now() -
                                                       std::chrono::minutes(1))
    -> raft::testing::intermediate_options {
    raft::testing::intermediate_options o;
    o.subject.common_name = "Kythira EC2 cell " + std::to_string(cell) + " " +
                            std::string(cell_cert_purpose_name(p)) + " CA";
    o.subject.organization = c._organization;
    o.not_before = not_before;
    o.validity = c._intermediate;
    o.path_length = 0;
    o.policy_oids = cell_policies(cell, p);
    return o;
}

/// A leaf the cell's `p` intermediate issues with a key it makes. mTLS
/// both ways; the caller adds the holder's DNS names or addresses.
[[nodiscard]] inline auto cell_leaf_options(
    cell_id cell, cell_cert_purpose p, std::string common_name, const cell_ca_config& c = {},
    std::chrono::system_clock::time_point not_before = std::chrono::system_clock::now() -
                                                       std::chrono::minutes(1))
    -> raft::testing::leaf_certificate_options {
    raft::testing::leaf_certificate_options o;
    o.subject.common_name = std::move(common_name);
    o.subject.organization = c._organization;
    o.uri_names = {cell_uri(cell, p)};
    o.server_auth = true;
    o.client_auth = true;
    o.not_before = not_before;
    o.validity = leaf_lifetime(c, p);
    o.policy_oids = cell_policies(cell, p);
    return o;
}

/// As `cell_leaf_options`, for a CSR whose key the holder made.
[[nodiscard]] inline auto cell_csr_options(cell_id cell, cell_cert_purpose p,
                                           const cell_ca_config& c = {})
    -> raft::testing::csr_signing_options {
    raft::testing::csr_signing_options o;
    o.uri_names = {cell_uri(cell, p)};
    o.server_auth = true;
    o.client_auth = true;
    o.validity = leaf_lifetime(c, p);
    o.policy_oids = cell_policies(cell, p);
    return o;
}

/// True once a third of `[not_before, not_after)` or less is left.
[[nodiscard]] inline auto renewal_due(std::chrono::system_clock::time_point not_before,
                                      std::chrono::system_clock::time_point not_after,
                                      std::chrono::system_clock::time_point now) -> bool {
    if (not_after <= not_before) {
        return true;
    }
    return now >= not_after - ((not_after - not_before) / 3);
}

struct leaf_renewal_plan {
    bool _renew = false;      ///< ask for a new certificate now
    bool _fresh_key = false;  ///< with a new key (a new CSR), not the current one
    friend auto operator==(const leaf_renewal_plan&, const leaf_renewal_plan&) -> bool = default;
};

/// What a holder of a `p` certificate valid over `[not_before, not_after)`
/// with a key made at `key_made` does at `now`.
[[nodiscard]] inline auto plan_leaf_renewal(cell_cert_purpose p,
                                            std::chrono::system_clock::time_point not_before,
                                            std::chrono::system_clock::time_point not_after,
                                            std::chrono::system_clock::time_point key_made,
                                            std::chrono::system_clock::time_point now,
                                            const cell_ca_config& c = {}) -> leaf_renewal_plan {
    if (!renewal_due(not_before, not_after, now)) {
        return {};
    }
    const auto interval = key_rotation_interval(c, p);
    return {._renew = true, ._fresh_key = interval.has_value() && now - key_made >= *interval};
}

/// The intermediates the root issues for `cells`: every purpose of each.
[[nodiscard]] inline auto cell_intermediates(const std::vector<cell_id>& cells)
    -> std::vector<std::pair<cell_id, cell_cert_purpose>> {
    std::vector<std::pair<cell_id, cell_cert_purpose>> out;
    out.reserve(cells.size() * k_cell_cert_purposes.size());
    for (const auto cell : cells) {
        for (const auto p : k_cell_cert_purposes) {
            out.emplace_back(cell, p);
        }
    }
    return out;
}

// ---- verification ------------------------------------------------------------------

namespace detail {

struct x509_free {
    auto operator()(X509* x) const noexcept -> void { X509_free(x); }
};
using x509_ptr = std::unique_ptr<X509, x509_free>;
struct x509_stack_free {
    auto operator()(STACK_OF(X509) * s) const noexcept -> void { sk_X509_free(s); }
};
struct x509_store_free {
    auto operator()(X509_STORE* s) const noexcept -> void { X509_STORE_free(s); }
};
struct x509_store_ctx_free {
    auto operator()(X509_STORE_CTX* c) const noexcept -> void { X509_STORE_CTX_free(c); }
};
struct bio_free {
    auto operator()(BIO* b) const noexcept -> void { BIO_free(b); }
};

[[nodiscard]] inline auto read_pem_bundle(const std::string& pem) -> std::vector<x509_ptr> {
    std::vector<x509_ptr> out;
    const std::unique_ptr<BIO, bio_free> bio{
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    if (!bio) {
        return out;
    }
    while (X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) {
        out.emplace_back(cert);
    }
    ERR_clear_error();
    return out;
}

}  // namespace detail

/// Verifies a peer's `chain_pem` (leaf first, then its intermediate)
/// against the regional root(s) in `roots_pem` for a verifier in
/// `verifier_cell` expecting `p` peers: the chain must carry
/// `required_peer_policy` in every certificate below the root. Returns
/// OpenSSL's verification result (`X509_V_OK` when accepted).
[[nodiscard]] inline auto verify_cell_peer(const std::string& chain_pem,
                                           const std::string& roots_pem, cell_id verifier_cell,
                                           cell_cert_purpose p) -> int {
    const auto chain = detail::read_pem_bundle(chain_pem);
    const auto roots = detail::read_pem_bundle(roots_pem);
    if (chain.empty() || roots.empty()) {
        return X509_V_ERR_UNSPECIFIED;
    }
    const std::unique_ptr<X509_STORE, detail::x509_store_free> store{X509_STORE_new()};
    const std::unique_ptr<STACK_OF(X509), detail::x509_stack_free> untrusted{sk_X509_new_null()};
    const std::unique_ptr<X509_STORE_CTX, detail::x509_store_ctx_free> ctx{X509_STORE_CTX_new()};
    if (!store || !untrusted || !ctx) {
        return X509_V_ERR_OUT_OF_MEM;
    }
    for (const auto& r : roots) {
        X509_STORE_add_cert(store.get(), r.get());
    }
    for (std::size_t i = 1; i < chain.size(); ++i) {
        sk_X509_push(untrusted.get(), chain[i].get());
    }
    if (X509_STORE_CTX_init(ctx.get(), store.get(), chain.front().get(), untrusted.get()) != 1) {
        ERR_clear_error();
        return X509_V_ERR_UNSPECIFIED;
    }
    X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx.get());
    X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_POLICY_CHECK | X509_V_FLAG_EXPLICIT_POLICY);
    const auto policy = required_peer_policy(verifier_cell, p);
    ASN1_OBJECT* oid = OBJ_txt2obj(policy.c_str(), 1);
    if (oid == nullptr || X509_VERIFY_PARAM_add0_policy(param, oid) != 1) {
        ASN1_OBJECT_free(oid);
        ERR_clear_error();
        return X509_V_ERR_UNSPECIFIED;
    }
    const int ok = X509_verify_cert(ctx.get());
    const int err = ok == 1 ? X509_V_OK : X509_STORE_CTX_get_error(ctx.get());
    ERR_clear_error();
    return err;
}

}  // namespace kythira::ec2
