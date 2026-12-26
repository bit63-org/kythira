// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file host_checks_json.hpp
/// @brief The self-check report's JSON and its signed envelope
///        (host_checks_wire.hpp has the format), apart from the data
///        layer's verifier and handler so that the role image's init,
///        which must not include the registry, encodes reports with the
///        same code that decodes them (.kiro/specs/metal-host-lifecycle/
///        tasks 9b and 7b).

#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/host_checks.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <boost/json.hpp>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal {

/// The largest signed report and report the data layer reads.
inline constexpr std::size_t max_checks_body = std::size_t{512} << 10U;
inline constexpr std::size_t max_checks_certificate = std::size_t{16} << 10U;

/// A report and the checks step it finishes.
struct checks_submission {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    self_check_report report;

    friend auto operator==(const checks_submission&, const checks_submission&) -> bool = default;
};

/// A report as it travels: its JSON bytes, the host's certificate and the
/// host's signature over those bytes.
struct signed_checks {
    std::string report;
    std::string certificate_pem;
    bytes signature;

    friend auto operator==(const signed_checks&, const signed_checks&) -> bool = default;
};

namespace checks_detail {

namespace json = boost::json;

inline auto parse(std::string_view body) -> tpm2::decoded<json::object> {
    using result = tpm2::decoded<json::object>;
    if (body.size() > max_checks_body) {
        return result::fail("body is larger than 512 KiB");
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

/// A u32 field; past 2^32 is a fault.
inline auto u32(detail::fields& f, std::string_view key) -> std::uint32_t {
    const auto v = f.u64(key);
    if (v > std::numeric_limits<std::uint32_t>::max()) {
        f.fault(key, "is past 2^32");
        return 0;
    }
    return static_cast<std::uint32_t>(v);
}

/// Each element of `key`'s array as an object, through `each`; the array
/// at most `max` long.
template<typename F>
inline auto objects(detail::fields& f, std::string_view key, std::size_t max, F each) -> void {
    const auto* a = f.array(key);
    if (a == nullptr) {
        return;
    }
    if (a->size() > max) {
        f.fault(key, "has too many entries");
        return;
    }
    for (std::size_t i = 0; i < a->size(); ++i) {
        const auto where = std::string(key) + "[" + std::to_string(i) + "].";
        if (!(*a)[i].is_object()) {
            f.fault(key, "has an entry that is not an object");
            return;
        }
        detail::fields g((*a)[i].as_object(), where);
        each(g);
        if (auto e = g.finish(); !e.empty()) {
            f.fault(key, "entry: " + e);
            return;
        }
    }
}

inline auto topology_json(const host_topology& t) -> json::object {
    json::array nodes;
    for (const auto& n : t.nodes) {
        nodes.push_back(json::object{{"Id", n.id}, {"Cpus", n.cpus}, {"MemoryMib", n.memory_mib}});
    }
    json::array cores;
    for (const auto& c : t.cores) {
        cores.emplace_back(c);
    }
    json::object drives;
    for (const auto& [serial, node] : t.drive_nodes) {
        drives[serial] = node;
    }
    return {{"IommuStrict", t.iommu_strict},
            {"Nodes", std::move(nodes)},
            {"Cores", std::move(cores)},
            {"DriveNodes", std::move(drives)}};
}

inline auto get_topology(detail::fields& f, std::string_view key) -> host_topology {
    host_topology t;
    const auto* o = f.object(key);
    if (o == nullptr) {
        return t;
    }
    detail::fields g(*o, std::string(key) + ".");
    t.iommu_strict = g.boolean("IommuStrict");
    objects(g, "Nodes", topology_limits::nodes, [&](detail::fields& n) {
        t.nodes.push_back(
            {.id = u32(n, "Id"), .cpus = n.string("Cpus"), .memory_mib = n.u64("MemoryMib")});
    });
    if (const auto* c = g.array("Cores")) {
        if (c->size() > topology_limits::cores) {
            g.fault("Cores", "has too many entries");
        }
        for (const auto& v : *c) {
            if (!v.is_string()) {
                g.fault("Cores", "has an entry that is not a string");
                break;
            }
            t.cores.emplace_back(v.as_string());
        }
    }
    if (const auto* d = g.object("DriveNodes")) {
        if (d->size() > topology_limits::drives) {
            g.fault("DriveNodes", "has too many entries");
        }
        for (const auto& kv : *d) {
            const auto& v = kv.value();
            const bool non_negative = v.is_uint64() || (v.is_int64() && v.as_int64() >= 0);
            if (!non_negative) {
                g.fault("DriveNodes", "has a node that is not a non-negative integer");
                break;
            }
            const auto n = v.is_uint64() ? v.as_uint64() : static_cast<std::uint64_t>(v.as_int64());
            if (n > std::numeric_limits<std::uint32_t>::max()) {
                g.fault("DriveNodes", "has a node past 2^32");
                break;
            }
            t.drive_nodes[std::string(kv.key())] = static_cast<std::uint32_t>(n);
        }
    }
    if (auto e = g.finish(); !e.empty()) {
        f.fault(key, "is malformed: " + e);
    }
    return t;
}

template<typename T> struct pkey_deleter {
    void operator()(T* p) const noexcept;
};
template<> inline void pkey_deleter<EVP_PKEY>::operator()(EVP_PKEY* p) const noexcept {
    EVP_PKEY_free(p);
}
template<> inline void pkey_deleter<X509>::operator()(X509* p) const noexcept {
    X509_free(p);
}
template<> inline void pkey_deleter<X509_STORE>::operator()(X509_STORE* p) const noexcept {
    X509_STORE_free(p);
}
template<> inline void pkey_deleter<X509_STORE_CTX>::operator()(X509_STORE_CTX* p) const noexcept {
    X509_STORE_CTX_free(p);
}
template<> inline void pkey_deleter<EVP_MD_CTX>::operator()(EVP_MD_CTX* p) const noexcept {
    EVP_MD_CTX_free(p);
}
template<> inline void pkey_deleter<BIO>::operator()(BIO* p) const noexcept {
    BIO_free(p);
}
template<typename T> using owned = std::unique_ptr<T, pkey_deleter<T>>;

inline auto read_certificate(std::string_view pem) -> owned<X509> {
    if (pem.empty() || pem.size() > max_checks_certificate) {
        return nullptr;
    }
    owned<BIO> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        return nullptr;
    }
    return owned<X509>(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}

inline auto common_name(X509* cert) -> std::optional<std::string> {
    const X509_NAME* name = X509_get_subject_name(cert);
    if (name == nullptr || X509_NAME_entry_count(name) != 1) {
        return std::nullopt;  // exactly CN=..., as the issuer makes it
    }
    const int at = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (at < 0) {
        return std::nullopt;
    }
    const ASN1_STRING* s = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at));
    if (s == nullptr) {
        return std::nullopt;
    }
    return std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                       static_cast<std::size_t>(ASN1_STRING_length(s)));
}

}  // namespace checks_detail

// ---- the report ---------------------------------------------------------------------

[[nodiscard]] inline auto encode_checks_json(const checks_submission& s) -> std::string {
    namespace json = boost::json;
    json::array drives;
    for (const auto& d : s.report.drives) {
        drives.push_back(json::object{{"Serial", d.serial},
                                      {"Healthy", d.healthy},
                                      {"IommuGroup", d.iommu_group},
                                      {"Alone", d.alone}});
    }
    json::array links;
    for (const auto& l : s.report.links) {
        links.push_back(json::object{{"Name", l.name}, {"Mbps", l.mbps}, {"Storage", l.storage}});
    }
    json::object o{{"HostId", s.host_id},
                   {"Seq", s.seq},
                   {"MemoryBytes", s.report.memory_bytes},
                   {"Cpus", s.report.cpus},
                   {"Iommu", s.report.iommu},
                   {"SecureBoot", s.report.secure_boot},
                   {"Drives", std::move(drives)},
                   {"Links", std::move(links)}};
    if (s.report.topology) {
        o["Topology"] = checks_detail::topology_json(*s.report.topology);
    }
    return json::serialize(o);
}

/// The report, or why it is not one (its fields, then `check_report_fault`).
[[nodiscard]] inline auto decode_checks_json(std::string_view body)
    -> tpm2::decoded<checks_submission> {
    namespace cd = checks_detail;
    using result = tpm2::decoded<checks_submission>;
    auto o = cd::parse(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    checks_submission s;
    s.host_id = f.u64("HostId");
    s.seq = f.u64("Seq");
    auto& r = s.report;
    r.memory_bytes = f.u64("MemoryBytes");
    r.cpus = cd::u32(f, "Cpus");
    r.iommu = f.boolean("Iommu");
    r.secure_boot = f.boolean("SecureBoot");
    cd::objects(f, "Drives", check_limits::drives, [&](detail::fields& d) {
        r.drives.push_back({.serial = d.string("Serial"),
                            .healthy = d.boolean("Healthy"),
                            .iommu_group = cd::u32(d, "IommuGroup"),
                            .alone = d.boolean("Alone")});
    });
    cd::objects(f, "Links", check_limits::links, [&](detail::fields& l) {
        r.links.push_back({.name = l.string("Name"),
                           .mbps = cd::u32(l, "Mbps"),
                           .storage = l.boolean("Storage")});
    });
    if (f.has("Topology")) {
        r.topology = cd::get_topology(f, "Topology");
    }
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (s.host_id == 0) {
        return result::fail("HostId is 0");
    }
    if (auto e = check_report_fault(r)) {
        return result::fail(*e);
    }
    return s;
}

// ---- the signed envelope ------------------------------------------------------------

[[nodiscard]] inline auto encode_signed_checks(const signed_checks& s) -> std::string {
    return boost::json::serialize(boost::json::object{
        {"Report", base64_encode(tpm2::byte_view(
                       reinterpret_cast<const std::uint8_t*>(s.report.data()), s.report.size()))},
        {"Certificate", s.certificate_pem},
        {"Signature", base64_encode(s.signature)}});
}

[[nodiscard]] inline auto decode_signed_checks(std::string_view body)
    -> tpm2::decoded<signed_checks> {
    using result = tpm2::decoded<signed_checks>;
    auto o = checks_detail::parse(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    const auto report = f.b64("Report");
    signed_checks s;
    s.report.assign(report.begin(), report.end());
    s.certificate_pem = f.string("Certificate");
    s.signature = f.b64("Signature");
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (s.certificate_pem.size() > max_checks_certificate) {
        return result::fail("Certificate is larger than 16 KiB");
    }
    if (s.signature.empty() || s.signature.size() > 1024) {
        return result::fail("Signature is empty or longer than 1024 bytes");
    }
    return s;
}

}  // namespace kythira::metal
