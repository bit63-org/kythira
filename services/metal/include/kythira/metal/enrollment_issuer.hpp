// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file enrollment_issuer.hpp
/// @brief Issuing a host's certificate once enrollment or renewal is
///        accepted (.kiro/specs/metal-host-lifecycle/ task 8, Requirement
///        6.4).
///
/// The certificate is signed from the host's CSR by Kythira's CA, so the
/// private key never leaves the host's TPM (Requirement 6.5). It names the
/// host twice over, as URI subjectAltNames:
///
/// - `urn:kythira:metal:host:<host_id>` for every host, and
/// - `urn:antikythera:server:<host_id>` for an antikythera host, whose
///   `server_id` is its `host_id` (Requirement 1.4). That is the name
///   antikythera's roles and the EC2 fleet link read
///   (`src/proto/server_identity.hpp` in bit63-org/antikythera), which
///   require exactly one such URI.
///
/// A service VM's certificate (task 19b, Requirement 17.5) names only
/// `urn:kythira:metal:host:<host_id>:service:<service>`: the host it runs on
/// and the service, never the host alone or the antikythera server, so it
/// can act for its service and for nothing the host does.
///
/// The subject is the CSR's, which `check_csr` already pinned to
/// `CN=kythira-metal-host-<host_id>` (with `-service-<service>` for a
/// service VM). Validity is at most 7 days by
/// default; the host renews with a fresh quote well before that.
///
/// Kept apart from `enrollment.hpp` so the verifier compiles without
/// core's `certificate_authority` library; this header needs it linked.

#include <kythira/metal/enrollment.hpp>

#include <raft/certificate_authority.hpp>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace kythira::metal {

/// The default and largest validity of a host certificate.
inline constexpr std::chrono::seconds host_certificate_validity = std::chrono::hours(24 * 7);

inline constexpr std::string_view host_uri_prefix = "urn:kythira:metal:host:";
inline constexpr std::string_view server_uri_prefix = "urn:antikythera:server:";

[[nodiscard]] inline auto host_uri(std::uint64_t host_id) -> std::string {
    return std::string(host_uri_prefix) + std::to_string(host_id);
}
[[nodiscard]] inline auto server_uri(std::uint64_t server_id) -> std::string {
    return std::string(server_uri_prefix) + std::to_string(server_id);
}
[[nodiscard]] inline auto service_vm_uri(std::uint64_t host_id, std::string_view service)
    -> std::string {
    return host_uri(host_id) + ":service:" + std::string(service);
}

/// What to issue for an accepted enrollment or renewal.
struct host_certificate_request {
    std::uint64_t host_id = 0;
    host_kind kind = host_kind::linux_host;
    /// The accepted verdict's `csr_pem`.
    std::string csr_pem;
    std::chrono::seconds validity = host_certificate_validity;
    /// The verdict's session's service; empty for the host itself.
    std::string service;
};

/// Signs `request.csr_pem` with `ca`. Throws `std::invalid_argument` for a
/// validity that is not positive or exceeds 7 days, and whatever `ca`
/// throws for a CSR it refuses. The CSR is checked again here (the same
/// subject rule), so a caller that skipped the verifier still cannot get a
/// certificate for a name of the host's choosing.
[[nodiscard]] inline auto issue_host_certificate(raft::testing::certificate_authority& ca,
                                                 const host_certificate_request& request)
    -> raft::testing::pem_material {
    if (request.validity <= std::chrono::seconds::zero() ||
        request.validity > host_certificate_validity) {
        throw std::invalid_argument("host certificate validity must be within 7 days");
    }
    if (!request.service.empty() && !enrolls_here(request.service)) {
        throw std::invalid_argument("no service VM of service " + request.service +
                                    " enrolls with metal");
    }
    auto csr =
        check_csr(request.csr_pem, request.service.empty()
                                       ? host_common_name(request.host_id)
                                       : service_common_name(request.host_id, request.service));
    if (!csr) {
        throw std::invalid_argument("host CSR: " + csr.error());
    }
    raft::testing::csr_signing_options options;
    if (!request.service.empty()) {
        options.uri_names.push_back(service_vm_uri(request.host_id, request.service));
    } else {
        options.uri_names.push_back(host_uri(request.host_id));
        if (request.kind == host_kind::antikythera) {
            options.uri_names.push_back(server_uri(request.host_id));
        }
    }
    // A host is a client of the data layer and the fleet link, and a server
    // to its peers (khold replicas, S3 storage, helm's management port).
    options.server_auth = true;
    options.client_auth = true;
    options.validity = request.validity;
    return ca.sign_csr(csr->pem, options);
}

}  // namespace kythira::metal
