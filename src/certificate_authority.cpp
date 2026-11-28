// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include <raft/certificate_authority_impl.hpp>
#include <raft/certificate_provider.hpp>
#include <raft/private_file.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace raft::testing {

certificate_authority::certificate_authority(ca_options options)
    : _impl(std::make_unique<impl>(options)) {}

certificate_authority::certificate_authority(std::unique_ptr<impl> existing_impl)
    : _impl(std::move(existing_impl)) {}

certificate_authority::~certificate_authority() = default;
certificate_authority::certificate_authority(certificate_authority&&) noexcept = default;
certificate_authority& certificate_authority::operator=(certificate_authority&&) noexcept = default;

auto certificate_authority::from_existing(std::string ca_cert_pem, std::string ca_key_pem)
    -> certificate_authority {
    return certificate_authority(
        std::make_unique<impl>(std::move(ca_cert_pem), std::move(ca_key_pem)));
}

auto certificate_authority::from_existing(std::string ca_cert_pem, std::string ca_key_pem,
                                          std::string issuer_chain_pem) -> certificate_authority {
    auto state = std::make_unique<impl>(std::move(ca_cert_pem), std::move(ca_key_pem));
    state->set_issuer_chain(issuer_chain_pem);
    return certificate_authority(std::move(state));
}

auto certificate_authority::from_external(std::string ca_cert_pem, external_ca_key key)
    -> certificate_authority {
    certificate_authority ca(std::make_unique<impl>(ca_cert_pem, std::move(key)));
    // A first signature, checked against the certificate: a key that is not
    // the certificate's fails here rather than at the first issuance.
    (void)ca.crl_pem();
    return ca;
}

auto certificate_authority::from_external(std::string ca_cert_pem, external_ca_key key,
                                          std::string issuer_chain_pem) -> certificate_authority {
    auto ca = from_external(std::move(ca_cert_pem), std::move(key));
    ca._impl->set_issuer_chain(issuer_chain_pem);
    return ca;
}

auto certificate_authority::make_external_root(const ca_options& options,
                                               const std::string& public_key_pem,
                                               const external_ca_key& key) -> std::string {
    if (!key.sign) {
        throw std::invalid_argument("certificate_authority::make_external_root: no signer");
    }
    auto bio = detail::make_bio();
    BIO_write(bio.get(), public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    detail::evp_pkey_ptr pub(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (!pub) {
        throw std::invalid_argument(
            "certificate_authority::make_external_root: unparseable public key PEM");
    }
    auto cert = detail::build_unsigned_root(options, pub.get(),
                                            certificate_serial::from_u64(detail::random_serial()));
    const auto placeholder = detail::placeholder_key_for(pub.get());
    detail::sign_cert_externally(cert.get(), pub.get(), placeholder.get(), key);
    return detail::serialize_cert(cert.get());
}

auto certificate_authority::root_certificate_pem() const -> const std::string& {
    return _impl->root_pem;
}

auto certificate_authority::ca_chain_pem() const -> std::string {
    return _impl->chain_suffix();
}

auto certificate_authority::issue_intermediate(intermediate_options options) -> pem_material {
    return _impl->issue_intermediate(options);
}

auto certificate_authority::sign_intermediate_csr(std::string csr_pem, intermediate_options options)
    -> pem_material {
    return _impl->sign_intermediate_csr(csr_pem, options);
}

auto certificate_authority::issue(leaf_certificate_options options) -> pem_material {
    auto not_before = options.not_before;
    auto not_after = not_before + options.validity;
    return _impl->issue_with_window(std::move(options), not_before, not_after);
}

auto certificate_authority::issue_expired(leaf_certificate_options options) -> pem_material {
    auto now = std::chrono::system_clock::now();
    auto not_before = now - std::chrono::hours(24 * 2);
    auto not_after = now - std::chrono::hours(24);
    return _impl->issue_with_window(std::move(options), not_before, not_after);
}

auto certificate_authority::issue_not_yet_valid(leaf_certificate_options options) -> pem_material {
    auto now = std::chrono::system_clock::now();
    auto not_before = now + std::chrono::hours(24);
    auto not_after = not_before + options.validity;
    return _impl->issue_with_window(std::move(options), not_before, not_after);
}

auto certificate_authority::revoke(const pem_material& cert) -> void {
    _impl->revoke(cert);
}

auto certificate_authority::mark_revoked_externally(
    const certificate_serial& serial, std::chrono::system_clock::time_point revoked_at) -> void {
    _impl->mark_revoked_externally(serial, revoked_at);
}

auto certificate_authority::crl_pem() const -> std::string {
    return _impl->crl_pem();
}

auto certificate_authority::export_root_material() const -> pem_material {
    if (_impl->external) {
        throw std::logic_error(
            "certificate_authority::export_root_material: the CA key signs externally and is "
            "not here to export");
    }
    pem_material out;
    out.certificate_pem = _impl->root_pem;
    out.private_key_pem = detail::serialize_key(_impl->ca_key.get());
    return out;
}

auto certificate_authority::sign_csr(std::string csr_pem, csr_signing_options options)
    -> pem_material {
    return _impl->sign_csr(csr_pem, options);
}

namespace {

[[nodiscard]] auto parse_one_certificate(const std::string& cert_pem, const char* who)
    -> detail::x509_ptr {
    auto bio = detail::make_bio();
    BIO_write(bio.get(), cert_pem.data(), static_cast<int>(cert_pem.size()));
    detail::x509_ptr cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
    if (!cert) {
        ERR_clear_error();
        throw std::invalid_argument(std::string(who) + ": unparseable certificate PEM");
    }
    return cert;
}

}  // namespace

auto certificate_policy_oids(const std::string& cert_pem) -> std::vector<std::string> {
    auto cert = parse_one_certificate(cert_pem, "certificate_policy_oids");
    return detail::certificate_policies_of(cert.get());
}

auto read_certificate_validity(const std::string& cert_pem) -> certificate_validity {
    auto cert = parse_one_certificate(cert_pem, "read_certificate_validity");
    return {.not_before = std::chrono::system_clock::from_time_t(
                detail::asn1_time_to_time_t(X509_get0_notBefore(cert.get()))),
            .not_after = std::chrono::system_clock::from_time_t(
                detail::asn1_time_to_time_t(X509_get0_notAfter(cert.get())))};
}

namespace detail_testing {
auto unsafe_extract_ca_private_key_pem(const certificate_authority& ca) -> std::string {
    return detail::serialize_key(ca._impl->ca_key.get());
}
}  // namespace detail_testing

// ---------------------------------------------------------------------------
// generate_key_and_csr (certificate_provider.hpp)
// ---------------------------------------------------------------------------

auto generate_key_and_csr(leaf_certificate_options options) -> csr_material {
    auto key = detail::generate_key(options.algorithm);
    auto subject_name = detail::build_name(options.subject);

    detail::x509_req_ptr req{X509_REQ_new()};
    if (!req) {
        detail::throw_openssl_error("X509_REQ_new failed");
    }
    if (X509_REQ_set_version(req.get(), 0) != 1) {
        detail::throw_openssl_error("X509_REQ_set_version failed");
    }
    if (X509_REQ_set_subject_name(req.get(), subject_name.get()) != 1) {
        detail::throw_openssl_error("X509_REQ_set_subject_name failed");
    }
    if (X509_REQ_set_pubkey(req.get(), key.get()) != 1) {
        detail::throw_openssl_error("X509_REQ_set_pubkey failed");
    }

    X509_EXTENSION* san_ext =
        detail::build_san_extension(options.dns_names, options.ip_addresses, options.uri_names)
            .release();

    STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();
    sk_X509_EXTENSION_push(exts, san_ext);
    bool added = X509_REQ_add_extensions(req.get(), exts) == 1;
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    if (!added) {
        detail::throw_openssl_error("X509_REQ_add_extensions failed");
    }

    if (X509_REQ_sign(req.get(), key.get(), EVP_sha256()) == 0) {
        detail::throw_openssl_error("X509_REQ_sign failed");
    }

    auto bio = detail::make_bio();
    if (PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
        detail::throw_openssl_error("PEM_write_bio_X509_REQ failed");
    }

    csr_material out;
    out.private_key_pem = detail::serialize_key(key.get());
    out.csr_pem = detail::bio_to_string(bio.get());
    return out;
}

// ---------------------------------------------------------------------------
// temp_cert_files
// ---------------------------------------------------------------------------

namespace {

auto write_file(const std::filesystem::path& path, const std::string& content, bool restrict_perms)
    -> std::string {
    raft::write_file_atomically(
        path, content,
        restrict_perms ? raft::file_visibility::owner_only : raft::file_visibility::standard);
    return path.string();
}

}  // namespace

temp_cert_files::temp_cert_files(const pem_material& material) {
    // mkdtemp: a fresh 0700 directory with an unpredictable name, so another
    // user on the host can neither pre-create it nor read what lands in it.
    std::filesystem::path dir = raft::make_private_temp_directory(
        std::filesystem::temp_directory_path(), "kythira_ca_" + material.serial.to_hex() + "_");
    _dir = dir.string();

    _cert_path = write_file(dir / "cert.pem", material.certificate_pem, /*restrict_perms=*/false);
    _key_path = write_file(dir / "key.pem", material.private_key_pem, /*restrict_perms=*/true);
    if (!material.chain_pem.empty()) {
        _chain_path = write_file(dir / "chain.pem", material.chain_pem, /*restrict_perms=*/false);
    }
}

temp_cert_files::~temp_cert_files() {
    std::error_code ec;
    std::filesystem::remove_all(_dir, ec);  // best-effort; ec deliberately ignored
}

auto temp_cert_files::cert_path() const -> const std::string& {
    return _cert_path;
}
auto temp_cert_files::key_path() const -> const std::string& {
    return _key_path;
}
auto temp_cert_files::chain_path() const -> const std::string& {
    return _chain_path;
}

auto temp_cert_files::replace_atomically(const pem_material& material) -> void {
    std::filesystem::path dir(_dir);
    write_file(_cert_path.empty() ? dir / "cert.pem" : std::filesystem::path(_cert_path),
               material.certificate_pem, /*restrict_perms=*/false);
    write_file(_key_path.empty() ? dir / "key.pem" : std::filesystem::path(_key_path),
               material.private_key_pem, /*restrict_perms=*/true);
    if (!material.chain_pem.empty()) {
        auto chain_target =
            _chain_path.empty() ? dir / "chain.pem" : std::filesystem::path(_chain_path);
        write_file(chain_target, material.chain_pem, /*restrict_perms=*/false);
        _chain_path = chain_target.string();
    }
    if (_cert_path.empty()) {
        _cert_path = (dir / "cert.pem").string();
    }
    if (_key_path.empty()) {
        _key_path = (dir / "key.pem").string();
    }
}

}  // namespace raft::testing
