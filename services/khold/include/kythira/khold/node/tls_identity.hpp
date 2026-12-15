// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Which server a TLS peer is (.kiro/specs/khold-block-service/ task 13;
// Requirement 16.2). The storage CA's certificates name their server by a
// URI SAN, `urn:antikythera:server:<id>` (antikythera's
// proto/server_identity.hpp, the form ak-khold's enrollment asks for).
// A certificate naming no server, or two different ones, names none.

#include <proto/server_identity.hpp>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::khold::node {

[[nodiscard]] inline auto server_from_uris(const std::vector<std::string>& uris)
    -> std::optional<std::uint64_t> {
    std::optional<std::uint64_t> found;
    for (const auto& u : uris) {
        const auto id = ak::proto::parse_server_uri(u);
        if (!id) {
            continue;
        }
        if (found && *found != *id) {
            return std::nullopt;
        }
        found = *id;
    }
    return found;
}

[[nodiscard]] inline auto cert_uris(X509* cert) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (cert == nullptr) {
        return out;
    }
    auto* names =
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (names == nullptr) {
        return out;
    }
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME* gn = sk_GENERAL_NAME_value(names, i);
        if (gn->type != GEN_URI) {
            continue;
        }
        const ASN1_STRING* s = gn->d.uniformResourceIdentifier;
        out.emplace_back(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                         static_cast<std::size_t>(ASN1_STRING_length(s)));
    }
    GENERAL_NAMES_free(names);
    return out;
}

[[nodiscard]] inline auto server_from_cert(X509* cert) -> std::optional<std::uint64_t> {
    return server_from_uris(cert_uris(cert));
}

}  // namespace kythira::khold::node
