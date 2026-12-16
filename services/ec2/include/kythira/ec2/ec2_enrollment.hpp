// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_enrollment.hpp
/// @brief Storage-role enrollment: answering `cert_request` reports with
///        certificates from the storage CA (`.kiro/specs/ec2-compatible-api/`
///        task 5, Requirement 5.7; antikythera block-volume-service design
///        "VolumeKey" and `tls/role_identity.hpp`).
///
/// A storage role (hold, oar-blk's initiator, a khold node) makes its own
/// key and sends a PKCS#10 request through helm. The controller answers
/// with a certificate from the storage CA that names:
///
/// - the reporting server only, as `urn:antikythera:server:<id>` (the
///   server comes from the authenticated link, never from the request);
/// - for a hold or khold role, the IP addresses its storage endpoints
///   listen on, as registered for the server; an initiator gets none.
///
/// What the request asks for beyond its key is ignored: the controller
/// decides the names, so a role cannot ask for another server's identity.
/// The request's self-signature must verify, so the key is the role's.
///
/// `enrollment_worker` runs on the server group's leader: for each pending
/// request it issues (or refuses, with an empty chain) and commits
/// `record_certificate`; the fleet then sends the chain as a
/// `role_certificate` record. Issuing twice for one request (a new leader
/// re-running the step) is harmless: the second commit is `stale`.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_server_group.hpp>

#include <raft/certificate_authority.hpp>

#include "proto/report.hpp"
#include "proto/server_identity.hpp"

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

namespace detail {

struct bio_free {
    auto operator()(BIO* b) const noexcept -> void { BIO_free_all(b); }
};
struct x509_free {
    auto operator()(X509* x) const noexcept -> void { X509_free(x); }
};
struct x509_req_free {
    auto operator()(X509_REQ* r) const noexcept -> void { X509_REQ_free(r); }
};

/// DER PKCS#10 to PEM, or empty when it does not parse.
[[nodiscard]] inline auto csr_der_to_pem(std::span<const std::byte> der) -> std::string {
    const auto* p = reinterpret_cast<const unsigned char*>(der.data());
    std::unique_ptr<X509_REQ, x509_req_free> req{
        d2i_X509_REQ(nullptr, &p, static_cast<long>(der.size()))};
    if (!req || p != reinterpret_cast<const unsigned char*>(der.data()) + der.size()) {
        return {};
    }
    std::unique_ptr<BIO, bio_free> bio{BIO_new(BIO_s_mem())};
    if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
        return {};
    }
    char* data = nullptr;
    const auto len = BIO_get_mem_data(bio.get(), &data);
    return {data, static_cast<std::size_t>(len)};
}

/// Every certificate of a PEM bundle as DER, back to back, in order.
[[nodiscard]] inline auto pem_chain_to_der(const std::string& pem) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    std::unique_ptr<BIO, bio_free> bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    if (!bio) {
        return out;
    }
    for (;;) {
        std::unique_ptr<X509, x509_free> cert{
            PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            break;
        }
        unsigned char* der = nullptr;
        const int len = i2d_X509(cert.get(), &der);
        if (len <= 0) {
            return {};
        }
        const auto* b = reinterpret_cast<const std::byte*>(der);
        out.insert(out.end(), b, b + len);
        OPENSSL_free(der);
    }
    return out;
}

}  // namespace detail

/// How long a role certificate lasts. The role renews once a third is left
/// (`tls/role_identity.hpp`).
inline constexpr std::chrono::hours k_role_certificate_validity{24 * 30};

/// The DER chain (leaf first, then the storage CA) to answer `request`
/// from `server` with, or nullopt when the request is refused (it does not
/// parse, its signature does not verify, or the chain would exceed what a
/// `role_certificate` record carries).
[[nodiscard]] inline auto issue_role_certificate(raft::testing::certificate_authority& storage_ca,
                                                 const server_record& server,
                                                 const cert_request_record& request)
    -> std::optional<std::vector<std::byte>> {
    auto pem = detail::csr_der_to_pem(request._csr);
    if (pem.empty()) {
        return std::nullopt;
    }
    raft::testing::csr_signing_options o;
    o.uri_names = {ak::proto::server_uri(server._server_id)};
    if (request._role == ak::proto::StorageRole::hold ||
        request._role == ak::proto::StorageRole::khold) {
        o.ip_addresses = server._storage_addresses;
    }
    // Storage roles both serve and dial on the storage segment.
    o.server_auth = true;
    o.client_auth = true;
    o.validity = k_role_certificate_validity;
    try {
        const auto issued = storage_ca.sign_csr(std::move(pem), std::move(o));
        auto chain = detail::pem_chain_to_der(issued.chain_pem.empty() ? issued.certificate_pem
                                                                       : issued.chain_pem);
        if (chain.empty() || chain.size() > ak::proto::max_cert_chain_size) {
            return std::nullopt;
        }
        return chain;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

/// Answers every pending request of `server` on the group's leader.
/// Returns how many answers were committed. Works on a copy of the
/// record: on an in-process group each commit changes `server` under us.
inline auto answer_cert_requests(raft::testing::certificate_authority& storage_ca,
                                 const server_record& server, const server_group_propose& propose)
    -> std::size_t {
    const server_record snapshot = server;
    std::size_t committed = 0;
    for (const auto& [slot, req] : snapshot._pending_certs) {
        auto chain = issue_role_certificate(storage_ca, snapshot, req);
        record_certificate_command c{._server_id = snapshot._server_id,
                                     ._slot = slot,
                                     ._report_seq = req._report_seq,
                                     ._chain = chain.value_or(std::vector<std::byte>{})};
        const auto r = propose(snapshot._server_id, encode_command(c));
        if (r && decode_server_result(*r)._status == server_group_status::ok) {
            ++committed;
        }
    }
    return committed;
}

}  // namespace kythira::ec2
