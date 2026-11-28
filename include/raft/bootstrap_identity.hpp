// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file bootstrap_identity.hpp
/// @brief The CA hierarchy that survives a long AZ outage, and the bootstrap
/// identity certificates of `.kiro/specs/az-cold-start/` (Requirements 3.4
/// and 9.4).
///
/// Short-lived certificates would leave the CA's own Raft group unable to
/// form a quorum after an outage longer than their lifetime, since its
/// members authenticate with certificates the CA issues. Expired
/// certificates are never accepted (Requirement 9.1), so the bootstrap
/// tier instead uses longer-lived certificates from a separate
/// intermediate, kept to that tier by a certificate policy:
///
///   offline root            20 years   signs only the two intermediates
///   online intermediate      1 year    every ordinary certificate;
///                                      renewed with 3 months left
///   bootstrap intermediate   5 years   bootstrap identity certificates only
///   bootstrap identity     400 days    the bootstrap tier's Raft, unseal and
///                                      CA traffic; renewed with a third left
///
/// The bootstrap intermediate and every certificate it issues carry
/// `policy_oid`. `accepted_on()` refuses a certificate carrying it on any
/// channel other than those three, so a stolen bootstrap key cannot reach an
/// ordinary service.

#include <raft/certificate_authority.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace raft::testing::bootstrap {

/// The bootstrap identity certificate policy. An OID under the UUID arc
/// 2.25 (ITU-T X.667), which needs no registration.
inline constexpr std::string_view policy_oid = "2.25.333202698586552400475716300524890720963";

using days = std::chrono::days;

inline constexpr auto root_validity = days{20 * 365 + 5};
inline constexpr auto online_intermediate_validity = days{365};
inline constexpr auto online_intermediate_renew_before = days{90};
inline constexpr auto bootstrap_intermediate_validity = days{5 * 365 + 1};
inline constexpr auto identity_validity = days{400};

/// The offline root's options.
[[nodiscard]] inline auto root_options(
    distinguished_name subject = {.common_name = "Kythira Offline Root CA"}) -> ca_options {
    return {.subject = std::move(subject),
            .algorithm = key_algorithm::ecdsa_p384,
            .validity = root_validity};
}

/// The online intermediate: ordinary certificates, no bootstrap policy.
[[nodiscard]] inline auto online_intermediate_options(
    distinguished_name subject = {.common_name = "Kythira Online Intermediate CA"},
    std::chrono::system_clock::time_point now = std::chrono::system_clock::now())
    -> intermediate_options {
    return {.subject = std::move(subject),
            .algorithm = key_algorithm::ecdsa_p256,
            .not_before = now - std::chrono::minutes(1),
            .validity = online_intermediate_validity,
            .path_length = 0,
            .policy_oids = {}};
}

/// The bootstrap intermediate: carries `policy_oid`, so a verifier that
/// requires the policy accepts only its chains.
[[nodiscard]] inline auto bootstrap_intermediate_options(
    distinguished_name subject = {.common_name = "Kythira Bootstrap Intermediate CA"},
    std::chrono::system_clock::time_point now = std::chrono::system_clock::now())
    -> intermediate_options {
    return {.subject = std::move(subject),
            .algorithm = key_algorithm::ecdsa_p256,
            .not_before = now - std::chrono::minutes(1),
            .validity = bootstrap_intermediate_validity,
            .path_length = 0,
            .policy_oids = {std::string{policy_oid}}};
}

/// `base` turned into a bootstrap identity certificate: 400 days, both
/// server and client authentication (Raft and unseal peers are both), and
/// `policy_oid`. Issue it from the bootstrap intermediate.
[[nodiscard]] inline auto identity_options(
    leaf_certificate_options base,
    std::chrono::system_clock::time_point now = std::chrono::system_clock::now())
    -> leaf_certificate_options {
    base.server_auth = true;
    base.client_auth = true;
    base.not_before = now - std::chrono::minutes(1);
    base.validity = identity_validity;
    if (std::ranges::find(base.policy_oids, policy_oid) == base.policy_oids.end()) {
        base.policy_oids.emplace_back(policy_oid);
    }
    return base;
}

/// The same for a CSR the bootstrap intermediate signs.
[[nodiscard]] inline auto identity_csr_options(csr_signing_options base) -> csr_signing_options {
    base.server_auth = true;
    base.client_auth = true;
    base.validity = identity_validity;
    if (std::ranges::find(base.policy_oids, policy_oid) == base.policy_oids.end()) {
        base.policy_oids.emplace_back(policy_oid);
    }
    return base;
}

/// True once less than `fraction_left` of [not_before, not_after) remains
/// at `now`, or the window is empty. A bootstrap identity certificate is
/// renewed with a third of its lifetime left (Requirement 3.4).
[[nodiscard]] inline auto renewal_due(const certificate_validity& validity,
                                      std::chrono::system_clock::time_point now,
                                      double fraction_left = 1.0 / 3.0) -> bool {
    const auto lifetime = validity.not_after - validity.not_before;
    if (lifetime <= decltype(lifetime)::zero()) {
        return true;
    }
    using seconds = std::chrono::duration<double>;
    return seconds{validity.not_after - now} < seconds{lifetime} * fraction_left;
}

/// The online intermediate is renewed with three months left
/// (Requirement 9.4).
[[nodiscard]] inline auto online_intermediate_renewal_due(const certificate_validity& validity,
                                                          std::chrono::system_clock::time_point now)
    -> bool {
    return validity.not_after - now < online_intermediate_renew_before;
}

/// Whether a PEM certificate carries the bootstrap policy. Throws
/// `std::invalid_argument` on unparseable PEM.
[[nodiscard]] inline auto is_bootstrap_identity(const std::string& cert_pem) -> bool {
    const auto oids = certificate_policy_oids(cert_pem);
    return std::ranges::find(oids, policy_oid) != oids.end();
}

/// Where a peer certificate is being presented.
enum class channel : std::uint8_t {
    raft,    ///< the bootstrap tier's own Raft groups
    unseal,  ///< HSM node unseal share exchange
    ca,      ///< the CA's enrollment and issuance traffic
    other,   ///< everything else
};

/// Whether a verified peer certificate may be used on `on`: a bootstrap
/// identity certificate only on the bootstrap tier's Raft, unseal and CA
/// traffic; any other certificate anywhere. Call after chain verification,
/// never instead of it.
[[nodiscard]] inline auto accepted_on(const std::string& cert_pem, channel on) -> bool {
    return on != channel::other || !is_bootstrap_identity(cert_pem);
}

}  // namespace raft::testing::bootstrap
