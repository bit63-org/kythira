// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7b-2a (.kiro/specs/metal-host-lifecycle/, Requirements 4.4 and 6.1):
// the TPM key provider a host image's node binary signs TLS through.
//
// - The key file and configuration the init writes, without the module:
//   the codec round-trips, refuses every malformed file, and the
//   configuration names the module and the TPM; the init's state
//   directory and the service's environment point a node at them.
// - The swtpm suite (registered where swtpm and the module are built)
//   loads `kythira-metal-tpm.so` into a library context from that
//   configuration, pointed at swtpm's raw port, and checks what a node
//   binary does with its key: `PEM_read_bio_PrivateKey` and
//   `SSL_CTX_use_PrivateKey_file` read the key file, the certificate
//   check matches it to the certificate of the TPM's public key (and not
//   to another key's), its signatures verify under SHA-256 and SHA-384,
//   TLS 1.3 and TLS 1.2 handshakes succeed with it on both ends of an
//   mTLS connection, a server reads its identity from the init's state
//   directory as a node does, and an ordinary PEM key still loads beside
//   it.

#define BOOST_TEST_MODULE metal_tpm_provider_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/tpm_key_provider.hpp>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <random>
#include <string>

#if defined(KYTHIRA_METAL_TPM_PROVIDER_MODULE)
#include "metal_swtpm.hpp"
#endif

namespace tk = kythira::metal::tpm_key;
namespace fs = std::filesystem;

namespace {

auto unique_of(std::uint8_t seed) -> tk::bytes {
    tk::bytes u(32);
    for (std::size_t i = 0; i < u.size(); ++i) {
        u[i] = static_cast<std::uint8_t>(seed + i * 7U);
    }
    return u;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_key_file_round_trips) {
    const auto u = unique_of(3);
    const auto file = tk::key_file(u);
    BOOST_TEST(file.starts_with("-----BEGIN KYTHIRA METAL TPM KEY-----\n"));
    BOOST_TEST(file.ends_with("-----END KYTHIRA METAL TPM KEY-----\n"));
    BOOST_TEST(tk::is_key_file(file));
    auto back = tk::parse_key_file(file);
    BOOST_TEST_REQUIRE(back.ok(), (back.ok() ? "" : back.error()));
    BOOST_TEST(*back == u);
    // White space around the block and inside the body is allowed.
    auto spaced = tk::parse_key_file("\n  " + file + "\n\n");
    BOOST_TEST(spaced.ok());
}

BOOST_AUTO_TEST_CASE(a_malformed_key_file_is_refused) {
    const auto good = tk::key_file(unique_of(9));
    const auto begin = good.substr(0, good.find('\n') + 1);
    const auto end = std::string("-----END KYTHIRA METAL TPM KEY-----\n");
    for (const std::string& bad : {
             std::string("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
             "text before\n" + good,
             good + "text after\n",
             begin + "AAAA\n" + end,
             begin + std::string(44, 'A') + "\n" + end,      // 33 bytes, no padding
             begin + std::string(43, '!') + "=\n" + end,     // not base64
             begin + std::string(40, 'A') + "AA==\n" + end,  // 31 bytes
             begin + good.substr(begin.size(), 44) + "\n",   // no end line
         }) {
        BOOST_TEST(!tk::parse_key_file(bad).ok(), bad);
    }
    BOOST_TEST(!tk::is_key_file("-----BEGIN EC PRIVATE KEY-----\n"));
}

BOOST_AUTO_TEST_CASE(the_configuration_names_the_module_and_the_tpm) {
    const auto c = tk::openssl_config("/x/kythira-metal-tpm.so", "tcp:127.0.0.1:2321");
    BOOST_TEST(c.find("openssl_conf = openssl_init\n") != std::string::npos);
    BOOST_TEST(c.find("default = default_sect\n") != std::string::npos);
    BOOST_TEST(c.find("kythira_metal_tpm = tpm_sect\n") != std::string::npos);
    BOOST_TEST(c.find("module = /x/kythira-metal-tpm.so\n") != std::string::npos);
    BOOST_TEST(c.find("tpm = tcp:127.0.0.1:2321\n") != std::string::npos);
    const auto image = tk::openssl_config();
    BOOST_TEST(image.find("module = /usr/lib/kythira/kythira-metal-tpm.so\n") != std::string::npos);
    BOOST_TEST(image.find("tpm = /dev/tpmrm0\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_state_directory_and_environment_point_a_node_at_the_tpm_key) {
    namespace init = kythira::metal::image_init;
    init::enrolled e;
    e.certificate_pem = "-----BEGIN CERTIFICATE-----\nHOST\n-----END CERTIFICATE-----";
    e.chain_pem = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n";
    e.not_after = "2027-01-03T00:00:00Z";
    e.ak_unique = unique_of(1);
    e.tls_unique = unique_of(2);
    const auto files = init::state_files(e, "kythira-metal-provisioning 1\n",
                                         {.module = "/m.so", .tpm = "/dev/tpmrm0"});
    std::map<std::string, init::state_file> by_name;
    for (const auto& f : files) {
        BOOST_TEST(by_name.emplace(f.name, f).second, f.name);
    }
    BOOST_TEST(by_name.at("node.pem").text == e.certificate_pem + "\n" + e.chain_pem);
    BOOST_TEST(by_name.at("chain.pem").text == e.chain_pem);
    BOOST_TEST(by_name.at("provisioning").text == "kythira-metal-provisioning 1\n");
    auto key = tk::parse_key_file(by_name.at("tls.key").text);
    BOOST_TEST_REQUIRE(key.ok());
    BOOST_TEST(*key == e.tls_unique);
    BOOST_TEST(by_name.at("tls.key").mode == 0600U);
    BOOST_TEST(by_name.at("tls.unique").mode == 0600U);
    BOOST_TEST(by_name.at("ak.unique").mode == 0600U);
    BOOST_TEST(by_name.at("openssl.cnf").text == tk::openssl_config("/m.so", "/dev/tpmrm0"));
    const auto env = init::service_environment("/run/kythira", 42);
    const std::map<std::string, std::string> vars(env.begin(), env.end());
    BOOST_TEST(vars.at("KYTHIRA_METAL_HOST_ID") == "42");
    BOOST_TEST(vars.at("KYTHIRA_METAL_HOST_STATE") == "/run/kythira");
    BOOST_TEST(vars.at("OPENSSL_CONF") == "/run/kythira/openssl.cnf");
    BOOST_TEST(vars.at("KYTHIRA_NODE_TLS_CERT") == "/run/kythira/node.pem");
    BOOST_TEST(vars.at("KYTHIRA_NODE_TLS_KEY") == "/run/kythira/tls.key");
    BOOST_TEST(vars.at("KYTHIRA_NODE_TLS_CA") == "/run/kythira/chain.pem");
}

#if defined(KYTHIRA_METAL_TPM_PROVIDER_MODULE)

namespace {

template<typename T, void (*F)(T*)> struct deleter {
    void operator()(T* p) const { F(p); }
};
using pkey_ptr = std::unique_ptr<EVP_PKEY, deleter<EVP_PKEY, EVP_PKEY_free>>;
using x509_ptr = std::unique_ptr<X509, deleter<X509, X509_free>>;
using ssl_ctx_ptr = std::unique_ptr<SSL_CTX, deleter<SSL_CTX, SSL_CTX_free>>;
using ssl_ptr = std::unique_ptr<SSL, deleter<SSL, SSL_free>>;

auto openssl_errors() -> std::string {
    std::string out;
    while (const auto e = ERR_get_error()) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof buf);
        out += std::string(buf) + "; ";
    }
    return out;
}

void write(const fs::path& p, const std::string& text) {
    std::ofstream(p, std::ios::binary | std::ios::trunc) << text;
}

/// swtpm, a library context with the module loaded and pointed at it, a
/// CA, and files under a temporary directory.
struct provider_fixture {
    kythira::metal::testing::swtpm tpm;
    fs::path dir;
    OSSL_LIB_CTX* lib = nullptr;
    pkey_ptr ca_key;
    x509_ptr ca;

    provider_fixture()
        : dir(fs::temp_directory_path() /
              ("kythira-metal-tpm-provider-" + std::to_string(std::random_device{}()))),
          lib(OSSL_LIB_CTX_new()) {
        fs::create_directories(dir);
        tpm.disconnect();  // the module is swtpm's one client from here
        write(dir / "openssl.cnf",
              tk::openssl_config(KYTHIRA_METAL_TPM_PROVIDER_MODULE,
                                 "tcp:127.0.0.1:" + std::to_string(tpm.port())));
        BOOST_TEST_REQUIRE(lib != nullptr);
        BOOST_TEST_REQUIRE(OSSL_LIB_CTX_load_config(lib, (dir / "openssl.cnf").c_str()) == 1,
                           openssl_errors());
        BOOST_TEST_REQUIRE(OSSL_PROVIDER_available(lib, "kythira_metal_tpm") == 1);
        ca_key.reset(EVP_EC_gen("P-256"));
        BOOST_TEST_REQUIRE(ca_key != nullptr);
        ca = certificate("Kythira test host CA", ca_key.get(), nullptr, true);
    }
    ~provider_fixture() {
        // The keys and the module go before swtpm does.
        OSSL_LIB_CTX_free(lib);
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    provider_fixture(const provider_fixture&) = delete;
    auto operator=(const provider_fixture&) -> provider_fixture& = delete;
    provider_fixture(provider_fixture&&) = delete;
    auto operator=(provider_fixture&&) -> provider_fixture& = delete;

    /// A certificate for `subject_key`, signed by the CA (self-signed when
    /// `issuer` is null).
    auto certificate(const std::string& cn, EVP_PKEY* subject_key, X509* issuer, bool is_ca)
        -> x509_ptr {
        x509_ptr c(X509_new());
        X509_set_version(c.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(c.get()), static_cast<long>(std::random_device{}()));
        X509_gmtime_adj(X509_getm_notBefore(c.get()), -60);
        X509_gmtime_adj(X509_getm_notAfter(c.get()), 3600);
        X509_NAME* name = X509_get_subject_name(c.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
        X509_set_issuer_name(c.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name);
        X509_set_pubkey(c.get(), subject_key);
        if (is_ca) {
            X509V3_CTX v3;
            X509V3_set_ctx_nodb(&v3);
            X509V3_set_ctx(&v3, c.get(), c.get(), nullptr, nullptr, 0);
            X509_EXTENSION* ext =
                X509V3_EXT_conf_nid(nullptr, &v3, NID_basic_constraints, "critical,CA:TRUE");
            X509_add_ext(c.get(), ext, -1);
            X509_EXTENSION_free(ext);
        }
        BOOST_TEST_REQUIRE(X509_sign(c.get(), ca_key.get(), EVP_sha256()) > 0, openssl_errors());
        return c;
    }

    /// The TPM key file for `unique`, read the way a node reads its key.
    auto load(const tk::bytes& unique) -> pkey_ptr {
        const auto path = dir / ("key-" + std::to_string(unique[0]) + ".pem");
        write(path, tk::key_file(unique));
        BIO* bio = BIO_new_file(path.c_str(), "r");
        BOOST_TEST_REQUIRE(bio != nullptr);
        pkey_ptr k(PEM_read_bio_PrivateKey_ex(bio, nullptr, nullptr, nullptr, lib, nullptr));
        BIO_free(bio);
        BOOST_TEST_REQUIRE(k != nullptr, openssl_errors());
        return k;
    }

    /// The same public key in the default provider, as a certificate
    /// carries it.
    static auto public_copy(EVP_PKEY* k) -> pkey_ptr {
        unsigned char point[65];
        size_t n = 0;
        BOOST_TEST_REQUIRE(EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, point,
                                                           sizeof point, &n) == 1);
        BOOST_TEST_REQUIRE(n == 65U);
        OSSL_PARAM_BLD* b = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, point, n);
        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(b);
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* out = nullptr;
        BOOST_TEST_REQUIRE(EVP_PKEY_fromdata_init(ctx) == 1);
        BOOST_TEST_REQUIRE(EVP_PKEY_fromdata(ctx, &out, EVP_PKEY_PUBLIC_KEY, params) == 1);
        EVP_PKEY_CTX_free(ctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(b);
        return pkey_ptr(out);
    }

    /// A TLS context in the module's library context that presents
    /// `cert` with the key from the key file of `unique` and checks its
    /// peer against the CA.
    auto tls_context(bool server, const tk::bytes& unique, X509* cert) -> ssl_ctx_ptr {
        const auto key_path = dir / "node.key";
        write(key_path, tk::key_file(unique));
        ssl_ctx_ptr ctx(
            SSL_CTX_new_ex(lib, nullptr, server ? TLS_server_method() : TLS_client_method()));
        BOOST_TEST_REQUIRE(ctx != nullptr);
        BOOST_TEST_REQUIRE(SSL_CTX_use_certificate(ctx.get(), cert) == 1, openssl_errors());
        // The call every Kythira node makes with KYTHIRA_NODE_TLS_KEY.
        BOOST_TEST_REQUIRE(
            SSL_CTX_use_PrivateKey_file(ctx.get(), key_path.c_str(), SSL_FILETYPE_PEM) == 1,
            openssl_errors());
        BOOST_TEST_REQUIRE(SSL_CTX_check_private_key(ctx.get()) == 1, openssl_errors());
        X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx.get()), ca.get());
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        return ctx;
    }
};

/// Runs a handshake between `client` and `server` over a BIO pair.
auto handshake(SSL_CTX* client, SSL_CTX* server) -> std::pair<bool, std::string> {
    ssl_ptr c(SSL_new(client));
    ssl_ptr s(SSL_new(server));
    BIO* cb = nullptr;
    BIO* sb = nullptr;
    BIO_new_bio_pair(&cb, 0, &sb, 0);
    SSL_set_bio(c.get(), cb, cb);
    SSL_set_bio(s.get(), sb, sb);
    SSL_set_connect_state(c.get());
    SSL_set_accept_state(s.get());
    bool c_done = false;
    bool s_done = false;
    for (int i = 0; i < 100 && !(c_done && s_done); ++i) {
        if (!c_done) {
            const int r = SSL_do_handshake(c.get());
            if (r == 1) {
                c_done = true;
            } else if (SSL_get_error(c.get(), r) != SSL_ERROR_WANT_READ) {
                return {false, "client: " + openssl_errors()};
            }
        }
        if (!s_done) {
            const int r = SSL_do_handshake(s.get());
            if (r == 1) {
                s_done = true;
            } else if (SSL_get_error(s.get(), r) != SSL_ERROR_WANT_READ) {
                return {false, "server: " + openssl_errors()};
            }
        }
    }
    if (!(c_done && s_done)) {
        return {false, "the handshake did not finish"};
    }
    x509_ptr seen(SSL_get1_peer_certificate(c.get()));
    x509_ptr client_seen(SSL_get1_peer_certificate(s.get()));
    if (seen == nullptr || client_seen == nullptr) {
        return {false, "a side presented no certificate"};
    }
    return {true, SSL_get_version(c.get())};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(swtpm_suite, *boost::unit_test::disabled())

BOOST_FIXTURE_TEST_CASE(the_key_file_loads_as_the_tpms_ec_key, provider_fixture) {
    auto k = load(unique_of(1));
    BOOST_TEST(EVP_PKEY_is_a(k.get(), "EC") == 1);
    BOOST_TEST(EVP_PKEY_get_bits(k.get()) == 256);
    char group[32] = {};
    size_t n = 0;
    BOOST_TEST(EVP_PKEY_get_group_name(k.get(), group, sizeof group, &n) == 1);
    BOOST_TEST(std::string(group) == "prime256v1");
    // It is the key the TPM makes from that unique value, whoever asks.
    auto again = load(unique_of(1));
    BOOST_TEST(EVP_PKEY_eq(k.get(), again.get()) == 1);
    auto other = load(unique_of(2));
    BOOST_TEST(EVP_PKEY_eq(k.get(), other.get()) != 1);
}

BOOST_FIXTURE_TEST_CASE(its_certificate_matches_it_and_no_other_key, provider_fixture) {
    auto k = load(unique_of(1));
    auto cert = certificate("kythira-metal-host-7", public_copy(k.get()).get(), ca.get(), false);
    BOOST_TEST(X509_check_private_key(cert.get(), k.get()) == 1, openssl_errors());
    auto other = load(unique_of(2));
    BOOST_TEST(X509_check_private_key(cert.get(), other.get()) != 1);
    ERR_clear_error();
}

BOOST_FIXTURE_TEST_CASE(its_signatures_verify_under_sha256_and_sha384, provider_fixture) {
    auto k = load(unique_of(1));
    auto pub = public_copy(k.get());
    const std::string message = "the boot node asked for this";
    for (const char* md : {"SHA256", "SHA384"}) {
        EVP_MD_CTX* sctx = EVP_MD_CTX_new();
        BOOST_TEST_REQUIRE(
            EVP_DigestSignInit_ex(sctx, nullptr, md, lib, nullptr, k.get(), nullptr) == 1,
            openssl_errors());
        size_t len = 0;
        BOOST_TEST_REQUIRE(EVP_DigestSign(sctx, nullptr, &len,
                                          reinterpret_cast<const unsigned char*>(message.data()),
                                          message.size()) == 1);
        std::vector<unsigned char> sig(len);
        BOOST_TEST_REQUIRE(EVP_DigestSign(sctx, sig.data(), &len,
                                          reinterpret_cast<const unsigned char*>(message.data()),
                                          message.size()) == 1,
                           openssl_errors());
        sig.resize(len);
        EVP_MD_CTX_free(sctx);
        EVP_MD_CTX* vctx = EVP_MD_CTX_new();
        BOOST_TEST_REQUIRE(
            EVP_DigestVerifyInit_ex(vctx, nullptr, md, nullptr, nullptr, pub.get(), nullptr) == 1);
        BOOST_TEST(EVP_DigestVerify(vctx, sig.data(), sig.size(),
                                    reinterpret_cast<const unsigned char*>(message.data()),
                                    message.size()) == 1,
                   md);
        EVP_MD_CTX_free(vctx);
    }
}

BOOST_FIXTURE_TEST_CASE(mtls_handshakes_succeed_with_the_tpm_key_on_both_ends, provider_fixture) {
    const auto server_unique = unique_of(1);
    const auto client_unique = unique_of(2);
    auto server_cert = certificate("kythira-metal-host-1",
                                   public_copy(load(server_unique).get()).get(), ca.get(), false);
    auto client_cert = certificate("kythira-metal-host-2",
                                   public_copy(load(client_unique).get()).get(), ca.get(), false);
    for (const int version : {TLS1_3_VERSION, TLS1_2_VERSION}) {
        auto server = tls_context(true, server_unique, server_cert.get());
        auto client = tls_context(false, client_unique, client_cert.get());
        SSL_CTX_set_max_proto_version(client.get(), version);
        const auto [ok, detail] = handshake(client.get(), server.get());
        BOOST_TEST(ok, detail);
        BOOST_TEST(detail == (version == TLS1_3_VERSION ? "TLSv1.3" : "TLSv1.2"));
    }
}

BOOST_FIXTURE_TEST_CASE(a_server_reads_its_identity_from_the_inits_state_directory,
                        provider_fixture) {
    namespace init = kythira::metal::image_init;
    const auto u = unique_of(1);
    auto cert =
        certificate("kythira-metal-host-1", public_copy(load(u).get()).get(), ca.get(), false);
    const auto pem = [](X509* c) {
        BIO* b = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(b, c);
        char* data = nullptr;
        const long n = BIO_get_mem_data(b, &data);
        std::string out(data, static_cast<std::size_t>(n));
        BIO_free(b);
        return out;
    };
    init::enrolled e;
    e.certificate_pem = pem(cert.get());
    e.chain_pem = pem(ca.get());
    e.ak_unique = unique_of(9);
    e.tls_unique = u;
    const auto state = dir / "state";
    fs::create_directories(state);
    for (const auto& f : init::state_files(e, "x\n")) {
        write(state / f.name, f.text);
    }
    const auto env = init::service_environment(state.string(), 1);
    const std::map<std::string, std::string> vars(env.begin(), env.end());
    // What a Kythira node does with KYTHIRA_NODE_TLS_CERT, _KEY and _CA.
    ssl_ctx_ptr server(SSL_CTX_new_ex(lib, nullptr, TLS_server_method()));
    BOOST_TEST_REQUIRE(SSL_CTX_use_certificate_chain_file(
                           server.get(), vars.at("KYTHIRA_NODE_TLS_CERT").c_str()) == 1,
                       openssl_errors());
    BOOST_TEST_REQUIRE(
        SSL_CTX_use_PrivateKey_file(server.get(), vars.at("KYTHIRA_NODE_TLS_KEY").c_str(),
                                    SSL_FILETYPE_PEM) == 1,
        openssl_errors());
    BOOST_TEST_REQUIRE(SSL_CTX_load_verify_locations(
                           server.get(), vars.at("KYTHIRA_NODE_TLS_CA").c_str(), nullptr) == 1);
    SSL_CTX_set_verify(server.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    const auto peer_unique = unique_of(2);
    auto peer_cert = certificate("kythira-metal-host-2", public_copy(load(peer_unique).get()).get(),
                                 ca.get(), false);
    auto client = tls_context(false, peer_unique, peer_cert.get());
    const auto [ok, detail] = handshake(client.get(), server.get());
    BOOST_TEST(ok, detail);
}

BOOST_FIXTURE_TEST_CASE(a_key_file_of_another_key_does_not_match_the_certificate,
                        provider_fixture) {
    auto cert = certificate("kythira-metal-host-1", public_copy(load(unique_of(1)).get()).get(),
                            ca.get(), false);
    write(dir / "wrong.key", tk::key_file(unique_of(2)));
    ssl_ctx_ptr ctx(SSL_CTX_new_ex(lib, nullptr, TLS_server_method()));
    BOOST_TEST_REQUIRE(SSL_CTX_use_certificate(ctx.get(), cert.get()) == 1);
    // OpenSSL refuses a key that does not match the certificate it holds.
    BOOST_TEST(
        SSL_CTX_use_PrivateKey_file(ctx.get(), (dir / "wrong.key").c_str(), SSL_FILETYPE_PEM) != 1);
    ERR_clear_error();
}

BOOST_FIXTURE_TEST_CASE(an_ordinary_pem_key_still_loads_beside_it, provider_fixture) {
    pkey_ptr soft(EVP_EC_gen("P-256"));
    const auto path = dir / "soft.pem";
    BIO* out = BIO_new_file(path.c_str(), "w");
    PEM_write_bio_PrivateKey(out, soft.get(), nullptr, nullptr, 0, nullptr, nullptr);
    BIO_free(out);
    BIO* in = BIO_new_file(path.c_str(), "r");
    pkey_ptr back(PEM_read_bio_PrivateKey_ex(in, nullptr, nullptr, nullptr, lib, nullptr));
    BIO_free(in);
    BOOST_TEST_REQUIRE(back != nullptr, openssl_errors());
    BOOST_TEST(EVP_PKEY_eq(soft.get(), back.get()) == 1);
}

BOOST_AUTO_TEST_SUITE_END()

#endif
