// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_gateway_integration_test.cpp
/// @brief Three in-process `multi_raft` hosts, each with a `redis_gateway` on
///        a real TCP port, driven by a hand-rolled RESP client
///        (.kiro/specs/redis-compatible-kv/ tasks 5-9 and 11).
///
/// The TLS cases mint a throwaway CA and certificates per test with OpenSSL,
/// so they need no fixtures on disk and no network beyond loopback.
///
/// The client is deliberately not a Redis library: it sends exactly the bytes
/// the test names and compares exactly the bytes that come back, so a reply
/// that redis-rs would tolerate but the spec forbids still fails. The real
/// sccache acceptance lives under services/redis/tests/docker/.
///
/// Built twice (Requirement 2.7 of .kiro/specs/disk-backed-build-cache/):
/// as `redis_gateway_integration_test` over `redis_kv_state_machine`, and
/// through redis_gateway_disk_store_integration_test.cpp, which defines
/// `KYTHIRA_GATEWAY_TEST_DISK_STORE`, as
/// `redis_gateway_disk_store_integration_test` over
/// `cache_kv_state_machine`, each host with its own chunk store under a
/// per-process temporary directory. Every case runs unchanged over both.
///
/// Built a third time through redis_gateway_engine_store_integration_test.cpp,
/// which defines `KYTHIRA_GATEWAY_TEST_ENGINE_STORE`, over the persistent
/// `persistent_kv_state_machine` with one `memory_kv_engine` per host
/// (.kiro/specs/persistent-state-machine/ task 7, Requirement 9.1).

#define BOOST_TEST_MODULE redis_gateway_integration_test
#include <boost/test/unit_test.hpp>

#include "multi_raft_test_fabric.hpp"
#include "redis_golden_bytes.hpp"
#include "scratch_dir.hpp"
#include "test_ports.hpp"

#include <raft/bounded_resolver.hpp>
#include <raft/console_logger.hpp>
#include <raft/credential_verifier.hpp>
#include <raft/future_default.hpp>
#include <raft/metrics.hpp>
#include <raft/multi_raft_impl.hpp>
#include <raft/persistence.hpp>
#include <kythira/redis/redis_call_wire.hpp>
#include <kythira/redis/redis_gateway_impl.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_migrate_tool.hpp>
#include <kythira/redis/redis_remote_data_access.hpp>
#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
#include <kythira/redis/cache_chunk_fetcher.hpp>
#include <kythira/redis/cache_kv_state_machine.hpp>
#endif
#if defined(KYTHIRA_GATEWAY_TEST_ENGINE_STORE)
#include <raft/memory_kv_engine.hpp>
#include <kythira/redis/persistent_kv_state_machine.hpp>
#endif
#if !defined(KYTHIRA_GATEWAY_TEST_DISK_STORE) && !defined(KYTHIRA_GATEWAY_TEST_ENGINE_STORE)
// The default build's host is the shared fabric_redis_kv bundle, compiled
// once in kythira_redis_test_raft_instantiations; the disk- and
// engine-store builds of this file keep their own state machines.
#include "support/redis_raft_bundles.hpp"
#endif

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fstream>
#include <sstream>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("redis_gateway_integration_test"), nullptr};
        char** argv = argv_data;
        _init = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> _init;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

using kythira::hibernation_mode;
using kythira::k_redis_base_format_level;
using kythira::k_redis_format_level;
using kythira::k_redis_typed_values_level;
using kythira::multi_raft;
using kythira::multi_raft_config;
using kythira::redis_acl;
using kythira::redis_gateway;
using kythira::redis_gateway_config;
using kythira::redis_read_consistency;
using kythira::resp_reply_length;
using kythira::shard_descriptor;
using kythira::shard_epoch;
using kythira::shard_range;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;

using key_type = std::string;
using group_id_type = std::uint64_t;
using node_id_t = std::uint64_t;

#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE) || defined(KYTHIRA_GATEWAY_TEST_ENGINE_STORE)
struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;

    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;

    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;

    using network_client_type = fabric_client;
    using network_server_type = fabric_server;

    using persistence_engine_type =
        kythira::memory_persistence_engine<node_id_type, term_id_type, log_index_type>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
    using state_machine_type = kythira::cache_kv_state_machine<log_index_type>;
#else
    using state_machine_type =
        kythira::persistent_kv_state_machine<kythira::memory_kv_engine, log_index_type>;
#endif

    using configuration_type = kythira::raft_configuration;

    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;

    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};
#else
using host_types = kythira::test_bundles::fabric_redis_kv;
#endif

using host_type = multi_raft<host_types, key_type, group_id_type>;
using config_type = multi_raft_config<host_types, key_type, group_id_type>;
using descriptor_type = shard_descriptor<group_id_type, key_type, node_id_t>;
using gateway_type = redis_gateway<host_type, kythira::console_logger, kythira::noop_metrics>;

#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
/// Every chunk store this process makes lives under one directory, removed
/// when the process exits.
auto disk_store_root() -> const std::filesystem::path& {
    struct root {
        std::filesystem::path _path = kythira::testing::fast_scratch_root() /
                                      ("kythira-gw-disk-" + std::to_string(::getpid()));
        root() {
            std::filesystem::remove_all(_path);
            std::filesystem::create_directories(_path);
        }
        ~root() {
            std::error_code ec;
            std::filesystem::remove_all(_path, ec);
        }
    };
    static const root r;
    return r._path;
}
#endif

/// Give a host its state machines. The in-memory machine needs nothing; the
/// disk-backed one gets one chunk store per host, shared by its groups, as
/// a real node has.
auto with_state_machines(config_type& cfg) -> void {
#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
    static std::atomic<std::uint64_t> next{0};
    auto dir = disk_store_root() / ("host-" + std::to_string(next.fetch_add(1)));
    kythira::cache_chunk_store_options opts;
    opts._data_dir = dir;
    // A node owns its store and the counts over it; the aliasing pointer
    // keeps both alive for as long as any replica holds the counts.
    struct node_store {
        explicit node_store(kythira::cache_chunk_store_options o)
            : _store(std::move(o)), _refs(_store) {}
        kythira::cache_chunk_store _store;
        kythira::chunk_refcounts _refs;
    };
    auto owner = std::make_shared<node_store>(std::move(opts));
    std::shared_ptr<kythira::chunk_refcounts> refs(owner, &owner->_refs);
    cfg.state_machine_factory = [refs](const group_id_type&) {
        return host_types::state_machine_type(refs);
    };
#elif defined(KYTHIRA_GATEWAY_TEST_ENGINE_STORE)
    // One engine per host, shared by its groups, as a real node has.
    cfg.state_engine = std::make_shared<kythira::memory_kv_engine>();
#else
    (void)cfg;
#endif
}

constexpr std::size_t k_node_count = 3;
constexpr std::size_t k_shard_count = 2;
constexpr std::uint32_t k_kdf_iters = 1000;
/// Every `sccache/...` key sorts above the "m" cut, so it lives in shard 2.
/// Tests that inspect a shard's node directly must look there, not in shard 1.
constexpr group_id_type k_sccache_group = 2;

auto range_of(std::optional<key_type> start, std::optional<key_type> end) -> shard_range<key_type> {
    return shard_range<key_type>{._start = std::move(start), ._end = std::move(end)};
}

/// Two shards split at "m", every one replicated on all three nodes.
auto static_shards() -> std::vector<descriptor_type> {
    const std::vector<node_id_t> voters{1, 2, 3};
    return {
        descriptor_type{._group_id = 1,
                        ._range = range_of(std::nullopt, key_type{"m"}),
                        ._epoch = shard_epoch{},
                        ._voters = voters},
        descriptor_type{._group_id = 2,
                        ._range = range_of(key_type{"m"}, std::nullopt),
                        ._epoch = shard_epoch{},
                        ._voters = voters},
    };
}

auto acl_text() -> std::string {
    return "user farm " + redis_acl::hash_secret("farm-secret", k_kdf_iters) +
           " read_write sccache/\n" + "user reader " +
           redis_acl::hash_secret("reader-secret", k_kdf_iters) + " read_only sccache/\n" +
           "user ops " + redis_acl::hash_secret("ops-secret", k_kdf_iters) + " admin *\n" +
           "user kythira-internal " + redis_acl::hash_secret("internal-secret", k_kdf_iters) +
           " read_write *\n" +
           // Task 9: client certificates map to users by subject.
           "user certfarm " + redis_acl::hash_secret("certfarm-secret", k_kdf_iters) +
           " read_write sccache/ cert=CN=farm\n" +
           "user gone disabled read_write sccache/ cert=CN=gone\n" +
           // IAM task 21: an IAM-only user (no password, still enabled) and
           // one that takes either.
           "user iamfarm disabled read_write sccache/ auth=iam\n" + "user bothfarm " +
           redis_acl::hash_secret("both-secret", k_kdf_iters) + " read_write sccache/ auth=both\n" +
           // redis-general-data-types task 5: a user whose counters may change.
           "user counter " + redis_acl::hash_secret("counter-secret", k_kdf_iters) +
           " read_write sccache/ mutable~sccache/counters/*\n";
}

// ── a throwaway PKI for the TLS cases ────────────────────────────────────────

using pkey_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using x509_ptr = std::unique_ptr<X509, decltype(&X509_free)>;

auto make_key() -> pkey_ptr {
    pkey_ptr key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    if (!key) {
        throw std::runtime_error("EVP_EC_gen failed");
    }
    return key;
}

/// A certificate for `cn` signed by `issuer` (self-signed when null). A CA
/// gets the CA basic constraint; a leaf gets server and client key usage and
/// `san` (an OpenSSL subjectAltName value, e.g. "IP:127.0.0.1") if non-empty.
/// `uris` adds URI SANs (layer identities, whose role lists hold commas the
/// OpenSSL value syntax would split); with them `san` may only be
/// "IP:127.0.0.1" or empty.
auto make_cert(const std::string& cn, EVP_PKEY* key, X509* issuer, EVP_PKEY* issuer_key, bool ca,
               const std::string& san, const std::vector<std::string>& uris = {}) -> x509_ptr {
    static std::atomic<long> serial{1};
    x509_ptr cert(X509_new(), &X509_free);
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial++);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400);
    X509_set_pubkey(cert.get(), key);
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name);
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer != nullptr ? issuer : cert.get(), cert.get(), nullptr, nullptr, 0);
    auto add = [&](int nid, const std::string& value) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
        if (ext == nullptr) {
            throw std::runtime_error("bad certificate extension " + value);
        }
        X509_add_ext(cert.get(), ext, -1);
        X509_EXTENSION_free(ext);
    };
    if (ca) {
        add(NID_basic_constraints, "critical,CA:TRUE");
        add(NID_key_usage, "critical,keyCertSign,cRLSign");
    } else {
        add(NID_basic_constraints, "critical,CA:FALSE");
        add(NID_ext_key_usage, "serverAuth,clientAuth");
        if (!uris.empty()) {
            GENERAL_NAMES* names = sk_GENERAL_NAME_new_null();
            if (san == "IP:127.0.0.1") {
                GENERAL_NAME* ip = GENERAL_NAME_new();
                GENERAL_NAME_set0_value(ip, GEN_IPADD, a2i_IPADDRESS("127.0.0.1"));
                sk_GENERAL_NAME_push(names, ip);
            } else if (!san.empty()) {
                throw std::runtime_error("make_cert: uris go with IP:127.0.0.1 only");
            }
            for (const auto& uri : uris) {
                GENERAL_NAME* g = GENERAL_NAME_new();
                ASN1_IA5STRING* text = ASN1_IA5STRING_new();
                ASN1_STRING_set(text, uri.data(), static_cast<int>(uri.size()));
                GENERAL_NAME_set0_value(g, GEN_URI, text);
                sk_GENERAL_NAME_push(names, g);
            }
            X509_add1_ext_i2d(cert.get(), NID_subject_alt_name, names, 0, X509V3_ADD_DEFAULT);
            GENERAL_NAMES_free(names);
        } else if (!san.empty()) {
            add(NID_subject_alt_name, san);
        }
    }
    if (X509_sign(cert.get(), issuer_key != nullptr ? issuer_key : key, EVP_sha256()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }
    return cert;
}

/// PEM files under a private temporary directory, removed on destruction:
/// `ca` and `rogue-ca`, and leaves signed by `ca` — `node` (SAN IP 127.0.0.1,
/// what every gateway presents), `wrong-host` (SAN DNS kv.invalid only), and
/// client certificates `farm`, `gone` and `stranger`.
class test_pki {
public:
    test_pki() : _ca_key(make_key()), _ca(nullptr, &X509_free) {
        static std::atomic<int> counter{0};
        _dir =
            std::filesystem::temp_directory_path() /
            ("kythira-redis-tls-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
        std::filesystem::create_directories(_dir);
        _ca = make_cert("kythira test CA", _ca_key.get(), nullptr, nullptr, true, "");
        auto& ca = _ca;
        auto& ca_key = _ca_key;
        write("ca", ca.get(), ca_key.get());
        auto rogue_key = make_key();
        auto rogue = make_cert("rogue CA", rogue_key.get(), nullptr, nullptr, true, "");
        write("rogue-ca", rogue.get(), rogue_key.get());
        auto leaf = [&](const std::string& file, const std::string& cn, const std::string& san) {
            auto key = make_key();
            auto cert = make_cert(cn, key.get(), ca.get(), ca_key.get(), false, san);
            write(file, cert.get(), key.get());
        };
        leaf("node", "kythira-redis-node", "IP:127.0.0.1");
        leaf("wrong-host", "kythira-redis-node", "DNS:kv.invalid");
        leaf("farm", "farm", "");
        leaf("gone", "gone", "");
        leaf("stranger", "stranger", "");
    }
    ~test_pki() {
        std::error_code ec;
        std::filesystem::remove_all(_dir, ec);
    }
    test_pki(const test_pki&) = delete;
    auto operator=(const test_pki&) -> test_pki& = delete;

    [[nodiscard]] auto cert(const std::string& name) const -> std::string {
        return (_dir / (name + ".crt")).string();
    }
    [[nodiscard]] auto key(const std::string& name) const -> std::string {
        return (_dir / (name + ".key")).string();
    }

    /// A leaf for 127.0.0.1 carrying the layer identity
    /// `kythira://redis/<cluster>/<node>?roles=<roles>` (task 17), written
    /// as `file` (overwriting it: a rotation).
    auto layer_leaf(const std::string& file, const std::string& node, const std::string& roles,
                    const std::string& cluster = "test") -> void {
        auto key = make_key();
        auto cert = make_cert("kythira-redis-" + node, key.get(), _ca.get(), _ca_key.get(), false,
                              "IP:127.0.0.1",
                              {"kythira://redis/" + cluster + "/" + node + "?roles=" + roles});
        write(file, cert.get(), key.get());
    }

private:
    auto write(const std::string& name, X509* cert, EVP_PKEY* key) -> void {
        BIO* c = BIO_new_file(this->cert(name).c_str(), "w");
        BIO* k = BIO_new_file(this->key(name).c_str(), "w");
        bool ok = c != nullptr && k != nullptr && PEM_write_bio_X509(c, cert) == 1 &&
                  PEM_write_bio_PrivateKey(k, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
        BIO_free(c);
        BIO_free(k);
        if (!ok) {
            throw std::runtime_error("cannot write PEM files for " + name);
        }
    }

    std::filesystem::path _dir;
    pkey_ptr _ca_key;
    x509_ptr _ca;
};

/// Gateways with an mTLS listener presenting `leaf`, forwarding over TLS.
auto tls_config(const test_pki& pki, const std::string& leaf = "node") -> redis_gateway_config {
    redis_gateway_config cfg;
    cfg._tls_listen = "127.0.0.1:0";
    cfg._tls_cert_path = pki.cert(leaf);
    cfg._tls_key_path = pki.key(leaf);
    cfg._tls_ca_path = pki.cert("ca");
    cfg._require_client_cert = true;
    cfg._forward_tls = true;
    return cfg;
}

/// A TLS client context trusting the test CA, presenting `leaf` if given.
auto client_tls(const test_pki& pki, const std::string& leaf = "")
    -> std::shared_ptr<boost::asio::ssl::context> {
    namespace ssl = boost::asio::ssl;
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
    ctx->load_verify_file(pki.cert("ca"));
    ctx->set_verify_mode(ssl::verify_peer);
    if (!leaf.empty()) {
        ctx->use_certificate_chain_file(pki.cert(leaf));
        ctx->use_private_key_file(pki.key(leaf), ssl::context::pem);
    }
    return ctx;
}

// ── a minimal RESP client ────────────────────────────────────────────────────

class resp_client {
public:
    /// Plaintext, or TLS when `tls` is given; a TLS client checks that the
    /// server certificate names 127.0.0.1.
    explicit resp_client(std::uint16_t port,
                         std::shared_ptr<boost::asio::ssl::context> tls = nullptr)
        : _tls_ctx(std::move(tls)) {
        boost::asio::ip::tcp::endpoint ep(boost::asio::ip::make_address("127.0.0.1"), port);
        if (_tls_ctx) {
            _tls.emplace(_io, *_tls_ctx);
            _tls->next_layer().connect(ep);
            _tls->next_layer().set_option(boost::asio::ip::tcp::no_delay(true));
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(_tls->native_handle()), "127.0.0.1");
            _tls->handshake(boost::asio::ssl::stream_base::client);
        } else {
            _plain.emplace(_io);
            _plain->connect(ep);
            _plain->set_option(boost::asio::ip::tcp::no_delay(true));
        }
    }

    static auto encode(const std::vector<std::string>& argv) -> std::string {
        std::string out = "*" + std::to_string(argv.size()) + "\r\n";
        for (const auto& a : argv) {
            out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
        }
        return out;
    }

    auto send_raw(const std::string& bytes) -> void {
        if (_tls) {
            boost::asio::write(*_tls, boost::asio::buffer(bytes));
        } else {
            boost::asio::write(*_plain, boost::asio::buffer(bytes));
        }
    }

    /// Send one command and return its raw reply.
    auto call(const std::vector<std::string>& argv) -> std::string {
        send_raw(encode(argv));
        return read_reply();
    }

    auto read_reply() -> std::string {
        std::size_t len = 0;
        while ((len = resp_reply_length(_buffer)) == 0) {
            std::array<char, 65536> chunk{};
            boost::system::error_code ec;
            auto n = read_some(boost::asio::buffer(chunk), ec);
            if (ec) {
                throw std::runtime_error("connection closed: " + ec.message());
            }
            _buffer.append(chunk.data(), n);
        }
        auto reply = _buffer.substr(0, len);
        _buffer.erase(0, len);
        return reply;
    }

    /// True once the peer has closed the connection (EOF on read); false
    /// if it is still open after `within`. Bounded so that a server that
    /// never closes fails the check rather than holding the case until its
    /// Boost timeout, which leaves by longjmp with the case's threads and
    /// servers still running and crashes the next case.
    auto wait_closed(std::chrono::milliseconds within = std::chrono::seconds{30}) -> bool {
        std::array<char, 16> chunk{};
        boost::system::error_code ec;
        const auto deadline = std::chrono::steady_clock::now() + within;
        while (true) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            const bool tls_pending = _tls && SSL_pending(_tls->native_handle()) > 0;
            pollfd pfd{lowest().native_handle(), POLLIN, 0};
            const auto wait_ms = static_cast<int>(std::max<std::int64_t>(0, left.count()));
            if (!tls_pending && ::poll(&pfd, 1, wait_ms) == 0) {
                return false;
            }
            auto n = read_some(boost::asio::buffer(chunk), ec);
            if (ec == boost::asio::error::eof) {
                return true;
            }
            if (ec) {
                return true;
            }
            _buffer.append(chunk.data(), n);
        }
    }

    auto auth(const std::string& user, const std::string& secret) -> std::string {
        return call({"AUTH", user, secret});
    }

    /// The serial number of the certificate the TLS server presented.
    auto peer_serial() -> long {
        X509* cert = SSL_get1_peer_certificate(_tls->native_handle());
        const long serial = cert != nullptr ? ASN1_INTEGER_get(X509_get_serialNumber(cert)) : -1;
        X509_free(cert);
        return serial;
    }

private:
    auto lowest() -> boost::asio::ip::tcp::socket& { return _tls ? _tls->next_layer() : *_plain; }

    auto read_some(boost::asio::mutable_buffer into, boost::system::error_code& ec) -> std::size_t {
        return _tls ? _tls->read_some(into, ec) : _plain->read_some(into, ec);
    }

    boost::asio::io_context _io;
    std::shared_ptr<boost::asio::ssl::context> _tls_ctx;
    std::optional<boost::asio::ip::tcp::socket> _plain;
    std::optional<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> _tls;
    std::string _buffer;
};

/// Every reply the gateway gives when a shard's leader cannot be reached.
auto is_retry_error(const std::string& reply) -> bool {
    return reply.rfind("-ERR ", 0) == 0 && reply.find("retry") != std::string::npos;
}

auto bulk(const std::string& s) -> std::string {
    return "$" + std::to_string(s.size()) + "\r\n" + s + "\r\n";
}

// ── a three-node cluster with a gateway per node ─────────────────────────────

class cluster {
public:
    /// `plaintext_forwarding` opts the gateways into forwarding over
    /// plaintext loopback, which every case not about forwarding security
    /// relies on; it has no effect once `base._forward_tls` is set.
    /// Runs on each gateway after it is built and before it starts: where
    /// a case installs cache hooks.
    using gateway_setup = std::function<void(node_id_t, gateway_type&)>;

    /// Adjusts one node's gateway configuration before it is built: where a
    /// case makes one node differ from the others.
    using config_tweak = std::function<void(node_id_t, redis_gateway_config&)>;

    explicit cluster(redis_gateway_config base = {}, bool plaintext_forwarding = true,
                     const gateway_setup& setup = {}, const config_tweak& tweak = {}) {
        _acl.reload(acl_text());
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            _hosts.push_back(std::make_unique<host_type>(make_config(id)));
            for (const auto& shard : static_shards()) {
                _hosts.back()->create_group(shard);
            }
        }
        for (auto& h : _hosts) {
            h->start();
        }
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            auto cfg = base;
            cfg._listen = "127.0.0.1:0";
            cfg._internal_secret = "internal-secret";
            cfg._io_threads = 1;
            cfg._worker_threads = 4;
            cfg._command_timeout = std::chrono::milliseconds{3000};
            cfg._allow_plaintext_forwarding =
                base._allow_plaintext_forwarding || plaintext_forwarding;
            const node_id_t from = static_cast<node_id_t>(i + 1);
            if (tweak) {
                tweak(from, cfg);
            }
            auto resolver = [this, from](const node_id_t& to) -> std::optional<std::string> {
                if (auto endpoint = endpoint_override(from, to)) {
                    return endpoint;
                }
                auto target = route(from, to);
                if (target < 1 || target > _gateways.size() || !_gateways[target - 1]) {
                    return std::nullopt;
                }
                const auto& gw = *_gateways[target - 1];
                return "127.0.0.1:" +
                       std::to_string(gw.config()._forward_tls ? gw.tls_port() : gw.port());
            };
            _gateways.push_back(
                std::make_unique<gateway_type>(*_hosts[i], _acl, _logger, _metrics, cfg, resolver));
            if (setup) {
                setup(from, *_gateways.back());
            }
        }
        for (auto& g : _gateways) {
            g->start();
        }
        _running = true;
        for (std::size_t i = 0; i < _hosts.size(); ++i) {
            _drivers.emplace_back([this, i] { drive(i); });
        }
    }

    ~cluster() {
        _running = false;
        for (auto& g : _front_ends) {
            g->stop();
        }
        for (auto& h : _front_end_hosts) {
            h->stop();
        }
        for (auto& t : _drivers) {
            if (t.joinable()) {
                t.join();
            }
        }
        for (auto& g : _gateways) {
            g->stop();
        }
        for (auto& h : _hosts) {
            h->stop();
        }
    }

    cluster(const cluster&) = delete;
    auto operator=(const cluster&) -> cluster& = delete;

    [[nodiscard]] auto host(node_id_t id) -> host_type& { return *_hosts.at(id - 1); }
    [[nodiscard]] auto gateway(node_id_t id) -> gateway_type& { return *_gateways.at(id - 1); }
    [[nodiscard]] auto port(node_id_t id) -> std::uint16_t { return _gateways.at(id - 1)->port(); }
    [[nodiscard]] auto tls_port(node_id_t id) -> std::uint16_t {
        return _gateways.at(id - 1)->tls_port();
    }

    /// Make node `from`'s gateway resolve node `to` to node `target`'s
    /// gateway: a stale or poisoned routing map.
    auto poison_route(node_id_t from, node_id_t to, node_id_t target) -> void {
        std::lock_guard<std::mutex> lock(_routes_mutex);
        _routes[{from, to}] = target;
    }
    /// Make node `from`'s gateway resolve node `to` to an arbitrary endpoint.
    auto override_endpoint(node_id_t from, node_id_t to, std::string endpoint) -> void {
        std::lock_guard<std::mutex> lock(_routes_mutex);
        _endpoint_overrides[{from, to}] = std::move(endpoint);
    }
    auto heal_routes() -> void {
        std::lock_guard<std::mutex> lock(_routes_mutex);
        _routes.clear();
        _endpoint_overrides.clear();
    }

    /// Crash node `id`: its Raft traffic is dropped, its host stops ticking
    /// and its gateway closes its listeners and connections.
    auto kill(node_id_t id) -> void {
        _alive[id - 1] = false;
        _fabric.kill(id);
        if (_drivers[id - 1].joinable()) {
            _drivers[id - 1].join();
        }
        _gateways[id - 1]->stop();
    }

    /// Cut every Raft link between the nodes, both ways: no group can
    /// commit until `heal_partitions()`. The gateways stay up.
    auto partition_all() -> void {
        for (node_id_t a = 1; a <= k_node_count; ++a) {
            for (node_id_t b = 1; b <= k_node_count; ++b) {
                if (a != b) {
                    _fabric.partition(a, b);
                }
            }
        }
    }
    auto heal_partitions() -> void {
        for (node_id_t a = 1; a <= k_node_count; ++a) {
            for (node_id_t b = 1; b <= k_node_count; ++b) {
                _fabric.heal(a, b);
            }
        }
    }

    [[nodiscard]] auto leader_of(group_id_type group) -> node_id_t {
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            if (!_alive[id - 1]) {
                continue;  // a crashed node still believes it leads
            }
            auto* n = _hosts[id - 1]->group_node(group);
            if (n != nullptr && n->is_leader()) {
                return id;
            }
        }
        return 0;
    }

    [[nodiscard]] auto a_follower_of(group_id_type group) -> node_id_t {
        auto leader = leader_of(group);
        for (node_id_t id = 1; id <= k_node_count; ++id) {
            if (id != leader && _alive[id - 1]) {
                return id;
            }
        }
        return 0;
    }

    auto await_all_leaders(std::chrono::milliseconds budget) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (std::chrono::steady_clock::now() < deadline) {
            bool all = true;
            for (group_id_type g = 1; g <= k_shard_count; ++g) {
                if (leader_of(g) == 0) {
                    all = false;
                    break;
                }
            }
            if (all) {
                // Let the leaders' no-op entries commit so the first write does
                // not race the term's first heartbeat.
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return false;
    }

    /// A node without the data layer (.kiro/specs/redis-general-data-types/
    /// task 16): its host is in no group, and its gateway reaches the data
    /// layer over `KYTHIRA.DATA` at every cluster node's gateway. It knows
    /// no peer endpoint of its own, so every address comes from the routes.
    auto add_front_end(redis_gateway_config cfg = {}) -> gateway_type& {
        const auto id = static_cast<node_id_t>(k_node_count + 1 + _front_end_hosts.size());
        _front_end_hosts.push_back(std::make_unique<host_type>(make_config(id)));
        _front_end_hosts.back()->start();
        cfg._listen = "127.0.0.1:0";
        if (cfg._internal_secret.empty()) {
            cfg._internal_secret = "internal-secret";
        }
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = std::chrono::milliseconds{3000};
        cfg._allow_plaintext_forwarding = true;
        // No layer identities in these cases: the secret stands in.
        cfg._insecure_plaintext = true;
        cfg._layer_roles = {kythira::layers::role::gateway, kythira::layers::role::front_end};
        if (cfg._data_nodes.empty()) {
            for (node_id_t n = 1; n <= k_node_count; ++n) {
                cfg._data_nodes.push_back("127.0.0.1:" + std::to_string(port(n)));
            }
        }
        _front_ends.push_back(std::make_unique<gateway_type>(
            *_front_end_hosts.back(), _acl, _logger, _metrics, cfg,
            [](const node_id_t&) -> std::optional<std::string> { return std::nullopt; }));
        _front_ends.back()->start();
        return *_front_ends.back();
    }

    /// A gateway without the front end (task 17): its host is in no group,
    /// and every command goes to one of the cluster nodes' front ends as
    /// `KYTHIRA.CALL`. By default it calls all three, on their TLS
    /// listeners when `cfg._forward_tls` is set; the case brings the
    /// credentials (a layer identity, or insecure plaintext and the secret).
    auto add_gateway(redis_gateway_config cfg) -> gateway_type& {
        const auto id = static_cast<node_id_t>(k_node_count + 1 + _front_end_hosts.size());
        _front_end_hosts.push_back(std::make_unique<host_type>(make_config(id)));
        _front_end_hosts.back()->start();
        cfg._listen = "127.0.0.1:0";
        cfg._io_threads = 1;
        cfg._worker_threads = 4;
        cfg._command_timeout = std::chrono::milliseconds{3000};
        cfg._layer_roles = {kythira::layers::role::gateway};
        if (cfg._front_ends.empty() && cfg._front_ends_dns.empty() &&
            cfg._membership_voters.empty() && !cfg._membership_local) {
            for (node_id_t n = 1; n <= k_node_count; ++n) {
                cfg._front_ends.push_back("127.0.0.1:" +
                                          std::to_string(cfg._forward_tls ? tls_port(n) : port(n)));
            }
        }
        _front_ends.push_back(std::make_unique<gateway_type>(
            *_front_end_hosts.back(), _acl, _logger, _metrics, cfg,
            [](const node_id_t&) -> std::optional<std::string> { return std::nullopt; }));
        _front_ends.back()->start();
        return *_front_ends.back();
    }

    /// Split `group` at `at` from its leader; the child's id, or nothing.
    /// On a loaded runner the split can commit after the call has given
    /// up, or the leader's routes can learn the child a moment after the
    /// call returns, so the child is looked for a while either way. A
    /// child missed here leaves the case unable to merge it back.
    auto split(group_id_type group, const std::string& at) -> std::optional<group_id_type> {
        const auto leader = leader_of(group);
        if (leader == 0) {
            return std::nullopt;
        }
        const bool done = settle(host(leader).split_shard(group, {at}, std::chrono::seconds{5}));
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{done ? 5 : 2};
        for (;;) {
            const auto d = host(leader).resolve(at);
            if (d && d->_group_id != group) {
                return d->_group_id;
            }
            if (std::chrono::steady_clock::now() >= until) {
                return std::nullopt;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    }
    /// Merge `source` into `target` from the source's leader. As with a
    /// split, the merge can land after the call has given up (a leader
    /// move racing the merge's last step), so a source that has left every
    /// node counts as merged; retrying it would only find no leader.
    auto merge(group_id_type source, group_id_type target) -> bool {
        const auto leader = leader_of(source);
        if (leader != 0 &&
            settle(host(leader).merge_shards(source, target, std::chrono::seconds{5}))) {
            return true;
        }
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        for (;;) {
            if (gone(source)) {
                return true;
            }
            if (std::chrono::steady_clock::now() >= until) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    }
    /// Whether no node hosts `group` any more.
    auto gone(group_id_type group) -> bool {
        for (node_id_t n = 1; n <= k_node_count; ++n) {
            if (host(n).group_node(group) != nullptr) {
                return false;
            }
        }
        return true;
    }
    /// Hand `group`'s leadership to another live node.
    auto move_leader(group_id_type group) -> bool {
        const auto from = leader_of(group);
        const auto to = a_follower_of(group);
        return from != 0 && to != 0 &&
               settle(host(from).transfer_leadership(group, to, std::chrono::seconds{3}));
    }

    /// Run the gateway's maintenance on the leader of `group` right now.
    auto maintain(group_id_type group) -> std::size_t {
        auto leader = leader_of(group);
        if (leader == 0) {
            return 0;
        }
        return _gateways[leader - 1]->run_maintenance();
    }

private:
    template<typename Future> static auto settle(Future&& f) -> bool {
        if (!f.wait(std::chrono::seconds{8})) {
            return false;
        }
        try {
            std::ignore = std::forward<Future>(f).get();
            return true;
        } catch (const std::exception& e) {
            BOOST_TEST_MESSAGE("refused: " << e.what());
            return false;
        }
    }

    auto make_config(node_id_t id) -> config_type {
        config_type cfg{
            .node_id = id,
            .network_client = fabric_client{_fabric, id},
            .network_server = fabric_server{_fabric, id},
            .store_factory =
                [](const group_id_type&) { return host_types::persistence_engine_type{}; },
        };
        cfg.config._election_timeout_min = std::chrono::milliseconds{500};
        cfg.config._election_timeout_max = std::chrono::milliseconds{1000};
        cfg.config._heartbeat_interval = std::chrono::milliseconds{50};
        cfg.hibernation = hibernation_mode::off;
        cfg.executor_stripes = 2;
        cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
        // Split children take ids from one authority shared by every node.
        cfg.allocate_group_ids = [this](std::size_t n) {
            std::lock_guard<std::mutex> lock(_ids_mutex);
            std::vector<group_id_type> out;
            for (std::size_t i = 0; i < n; ++i) {
                out.push_back(_next_group_id++);
            }
            return out;
        };
        with_state_machines(cfg);
        return cfg;
    }

    auto endpoint_override(node_id_t from, node_id_t to) -> std::optional<std::string> {
        std::lock_guard<std::mutex> lock(_routes_mutex);
        auto it = _endpoint_overrides.find({from, to});
        if (it == _endpoint_overrides.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    auto route(node_id_t from, node_id_t to) -> node_id_t {
        std::lock_guard<std::mutex> lock(_routes_mutex);
        auto it = _routes.find({from, to});
        return it == _routes.end() ? to : it->second;
    }

    auto drive(std::size_t index) -> void {
        while (_running.load() && _alive[index].load()) {
            _hosts[index]->tick();
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    }

    message_fabric _fabric{8};
    redis_acl _acl;
    kythira::console_logger _logger{kythira::log_level::warning};
    kythira::noop_metrics _metrics;
    std::vector<std::unique_ptr<host_type>> _hosts;
    std::vector<std::unique_ptr<gateway_type>> _gateways;
    std::vector<std::unique_ptr<host_type>> _front_end_hosts;
    std::vector<std::unique_ptr<gateway_type>> _front_ends;
    std::vector<std::thread> _drivers;
    std::atomic<bool> _running{false};
    std::array<std::atomic<bool>, k_node_count> _alive{true, true, true};
    std::mutex _routes_mutex;
    std::map<std::pair<node_id_t, node_id_t>, node_id_t> _routes;
    std::map<std::pair<node_id_t, node_id_t>, std::string> _endpoint_overrides;
    std::mutex _ids_mutex;
    group_id_type _next_group_id{100};
};

/// Accepts connections on loopback and never answers: a peer gateway that
/// hung after accept().
class silent_peer {
public:
    silent_peer() : _acceptor(_io, {boost::asio::ip::make_address("127.0.0.1"), 0}) {
        _thread = std::thread([this] {
            while (!_stopping.load()) {
                boost::system::error_code ec;
                auto sock = _acceptor.accept(ec);
                if (ec) {
                    return;
                }
                ++_accepted;
                _held.push_back(std::move(sock));
            }
        });
    }
    ~silent_peer() {
        _stopping = true;
        boost::system::error_code ec;
        (void)_acceptor.cancel(ec);
        // accept() may not wake on cancel; a connection does wake it.
        boost::asio::ip::tcp::socket wake(_io);
        (void)wake.connect(_acceptor.local_endpoint(), ec);
        (void)_acceptor.close(ec);
        _thread.join();
    }
    silent_peer(const silent_peer&) = delete;
    auto operator=(const silent_peer&) -> silent_peer& = delete;

    [[nodiscard]] auto endpoint() const -> std::string {
        return "127.0.0.1:" + std::to_string(_acceptor.local_endpoint().port());
    }
    [[nodiscard]] auto accepted() const -> int { return _accepted.load(); }

private:
    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    std::vector<boost::asio::ip::tcp::socket> _held;
    std::atomic<bool> _stopping{false};
    std::atomic<int> _accepted{0};
    std::thread _thread;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(redis_gateway)

BOOST_AUTO_TEST_CASE(sccache_handshake_pipeline_and_round_trip, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto leader = c.leader_of(2);
    resp_client client(c.port(leader));

    // redis-rs opens with this exact pipeline; the replies must come back in
    // order as one stream (Requirement 1.2, 1.5).
    client.send_raw(resp_client::encode({"AUTH", "farm", "farm-secret"}) +
                    resp_client::encode({"SELECT", "0"}) +
                    resp_client::encode({"CLIENT", "SETINFO", "LIB-NAME", "redis-rs"}) +
                    resp_client::encode({"CLIENT", "SETINFO", "LIB-VER", "0.25.0"}));
    BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");

    BOOST_CHECK_EQUAL(client.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/missing"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/obj1", "object-bytes"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/obj1"}), bulk("object-bytes"));
    BOOST_CHECK_EQUAL(client.call({"EXISTS", "sccache/obj1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(client.call({"STRLEN", "sccache/obj1"}), ":12\r\n");
    BOOST_CHECK_EQUAL(client.call({"GETRANGE", "sccache/obj1", "0", "5"}), bulk("object"));
    BOOST_CHECK_EQUAL(client.call({"GETRANGE", "sccache/obj1", "-5", "-1"}), bulk("bytes"));
    BOOST_CHECK_EQUAL(client.call({"TTL", "sccache/obj1"}), ":-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/obj1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/obj1"}), ":0\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/obj1"}), "$-1\r\n");

    // Binary-safe: values may contain CRLF and NULs (Requirement 1.3).
    std::string binary("a\r\n\0b\xff", 6);
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/bin", binary}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/bin"}), bulk(binary));

    BOOST_CHECK_EQUAL(client.call({"SELECT", "1"}), "-ERR DB index is out of range\r\n");
    BOOST_CHECK_EQUAL(client.call({"ECHO", "hi"}), bulk("hi"));
    BOOST_CHECK_EQUAL(client.call({"GET"}), "-ERR wrong number of arguments for 'get' command\r\n");
    auto unknown = client.call({"KYTHIRA.NOSUCH"});
    BOOST_CHECK(unknown.rfind("-ERR unknown command 'KYTHIRA.NOSUCH'", 0) == 0);
    // ...and the connection is still usable afterwards (Requirement 1.8).
    BOOST_CHECK_EQUAL(client.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK_EQUAL(client.call({"QUIT"}), "+OK\r\n");
    BOOST_CHECK(client.wait_closed());
}

BOOST_AUTO_TEST_CASE(hello_3_switches_the_reply_encoding, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(1)));

    BOOST_CHECK_EQUAL(client.call({"HELLO", "4"}), "-NOPROTO unsupported protocol version\r\n");
    auto hello = client.call({"HELLO", "3", "AUTH", "farm", "farm-secret", "SETNAME", "t"});
    BOOST_CHECK(hello.rfind('%', 0) == 0);
    BOOST_CHECK(hello.find("$6\r\nserver\r\n$7\r\nkythira\r\n") != std::string::npos);
    BOOST_CHECK(hello.find("$5\r\nproto\r\n:3\r\n") != std::string::npos);
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/none"}), "_\r\n");
    BOOST_CHECK_EQUAL(client.call({"CLIENT", "GETNAME"}), bulk("t"));
    // CLIENT ID is positive and differs between connections, as Redis's
    // does: clients key client-side caching and redirection on it.
    const auto id = client.call({"CLIENT", "ID"});
    BOOST_CHECK(id.starts_with(":") && id != ":0\r\n");
    resp_client other(c.port(c.leader_of(1)));
    BOOST_REQUIRE_EQUAL(other.auth("farm", "farm-secret"), "+OK\r\n");
    const auto other_id = other.call({"CLIENT", "ID"});
    BOOST_CHECK(other_id.starts_with(":") && other_id != ":0\r\n");
    BOOST_CHECK_NE(id, other_id);

    BOOST_CHECK_EQUAL(client.call({"RESET"}), "+RESET\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/none"}), "-NOAUTH Authentication required.\r\n");
    auto hello2 = client.call({"HELLO", "2", "AUTH", "farm", "farm-secret"});
    BOOST_CHECK(hello2.rfind('*', 0) == 0);
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/none"}), "$-1\r\n");
}

BOOST_AUTO_TEST_CASE(authentication_and_authorization, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._auth_failure_limit = 3;
    // Short enough to wait out below, long enough that the four failures and
    // the reconnect check comfortably land inside one window.
    cfg._auth_failure_window = std::chrono::seconds{3};
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto port = c.port(c.leader_of(1));

    {
        resp_client client(port);
        BOOST_CHECK_EQUAL(client.call({"GET", "sccache/x"}),
                          "-NOAUTH Authentication required.\r\n");
        BOOST_CHECK_EQUAL(client.call({"PING"}), "-NOAUTH Authentication required.\r\n");
        const std::string wrongpass =
            "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
        BOOST_CHECK_EQUAL(client.auth("farm", "nope"), wrongpass);
        BOOST_CHECK_EQUAL(client.auth("ghost", "nope"), wrongpass);
        BOOST_CHECK_EQUAL(client.call({"AUTH", "nope"}), wrongpass);  // "default" user
        // Fourth failure from this source inside the window is refused
        // without running the KDF.
        auto limited = client.auth("farm", "farm-secret");
        BOOST_CHECK(limited.rfind("-ERR too many authentication failures", 0) == 0);
        BOOST_CHECK_GE(c.gateway(c.leader_of(1)).stats()._auth_failures.load(), 4u);
    }
    {
        // The limit is per source ADDRESS, not per connection: reconnecting
        // (a fresh source port) must not reset it, or a password guesser just
        // opens one connection per attempt.
        resp_client reconnect(port);
        auto limited = reconnect.auth("farm", "farm-secret");
        BOOST_CHECK(limited.rfind("-ERR too many authentication failures", 0) == 0);
    }
    // Once the window lapses the address may authenticate again.
    std::this_thread::sleep_for(cfg._auth_failure_window + std::chrono::milliseconds{500});
    {
        resp_client reader(port);
        BOOST_CHECK_EQUAL(reader.auth("reader", "reader-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(reader.call({"GET", "sccache/x"}), "$-1\r\n");
        BOOST_CHECK_EQUAL(reader.call({"SET", "sccache/x", "v"}),
                          "-NOPERM User reader has no permissions to run the 'SET' command\r\n");
        BOOST_CHECK_EQUAL(reader.call({"DEL", "sccache/x"}),
                          "-NOPERM User reader has no permissions to run the 'DEL' command\r\n");
        BOOST_CHECK_EQUAL(reader.call({"INFO"}),
                          "-NOPERM User reader has no permissions to run the 'INFO' command\r\n");
        BOOST_CHECK_EQUAL(reader.call({"GET", "other/x"}),
                          "-NOPERM No permissions to access a key\r\n");

        resp_client farm(port);
        BOOST_CHECK_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(farm.call({"SET", "other/x", "v"}),
                          "-NOPERM No permissions to access a key\r\n");
        BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/x", "v"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(farm.call({"INFO"}),
                          "-NOPERM User farm has no permissions to run the 'INFO' command\r\n");

        // DBSIZE counts this node's replicas, so ask the node that led the
        // SET rather than one that may not have applied it yet.
        resp_client ops(c.port(c.leader_of(k_sccache_group)));
        BOOST_CHECK_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
        auto info = ops.call({"INFO"});
        BOOST_CHECK(info.find("kythira_gateway:1") != std::string::npos);
        // redis-general-data-types Requirement 16.7: a node that sets no
        // roles reports all three.
        BOOST_CHECK(info.find("kythira_roles:gateway,front_end,data\r\n") != std::string::npos);
        BOOST_CHECK(info.find("kythira_authz_denials:") != std::string::npos);
        BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":1\r\n");
        // COMMAND answers from the registry: its shipped commands, less the
        // transaction commands this cluster (transactions off) refuses and
        // the JSON and probabilistic commands it is not configured for.
        const auto shipped = std::ranges::count_if(kythira::k_redis_commands, [](const auto& cmd) {
            return cmd.status == kythira::redis_command_status::shipped && cmd.group != "json" &&
                   !kythira::redis_probabilistic_group(cmd.group) && cmd.name != "MULTI" &&
                   cmd.name != "EXEC" && cmd.name != "DISCARD" && cmd.name != "WATCH" &&
                   cmd.name != "UNWATCH" && cmd.name != "KYTHIRA.ISOLATION" &&
                   cmd.name != "KYTHIRA.TXN";
        });
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "COUNT"}), ":" + std::to_string(shipped) + "\r\n");
        // COMMAND LIST FILTERBY, parsed as Redis parses it.
        BOOST_CHECK(
            ops.call({"COMMAND", "LIST"}).starts_with("*" + std::to_string(shipped) + "\r\n"));
        const auto getters = ops.call({"COMMAND", "LIST", "FILTERBY", "PATTERN", "*GETRANGE"});
        BOOST_CHECK_EQUAL(getters, "*1\r\n$8\r\ngetrange\r\n");
        const auto admin = ops.call({"COMMAND", "LIST", "FILTERBY", "ACLCAT", "admin"});
        BOOST_CHECK(admin.find("$6\r\nconfig\r\n") != std::string::npos);
        BOOST_CHECK(admin.find("$3\r\nget\r\n") == std::string::npos);
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "LIST", "FILTERBY", "ACLCAT", "nope"}), "*0\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "LIST", "FILTERBY", "MODULE", "m"}), "*0\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "LIST", "FILTERBY", "ACLCAT"}),
                          "-ERR syntax error\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "LIST", "FILTERBY", "NAME", "x"}),
                          "-ERR syntax error\r\n");
        BOOST_CHECK(ops.call({"COMMAND", "INFO", "incr", "nosuch"})
                        .starts_with("*2\r\n*10\r\n$4\r\nincr\r\n:2\r\n"));
        // Redis 7.2's tips, bulk strings as Redis sends them: go-redis
        // routes and aggregates by them.
        BOOST_CHECK(ops.call({"COMMAND", "INFO", "touch"})
                        .find("*2\r\n$26\r\nrequest_policy:multi_shard\r\n"
                              "$23\r\nresponse_policy:agg_sum\r\n") != std::string::npos);
        // COMMAND GETKEYS: the key triple, and numkeys for a movable command
        // (cluster clients ask it before EVAL_RO and FCALL).
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYS", "MSET", "a", "1", "b", "2"}),
                          "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYS", "LMPOP", "2", "l1", "l2", "LEFT"}),
                          "*2\r\n$2\r\nl1\r\n$2\r\nl2\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYSANDFLAGS", "GET", "k"}),
                          "*1\r\n*2\r\n$1\r\nk\r\n*2\r\n+RO\r\n+ACCESS\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYS", "PING"}),
                          "-ERR The command has no key arguments\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYS", "GET"}),
                          "-ERR Invalid number of arguments specified for command\r\n");
        BOOST_CHECK_EQUAL(ops.call({"COMMAND", "GETKEYS", "NOSUCH", "x"}),
                          "-ERR Invalid command specified\r\n");
    }
}

BOOST_AUTO_TEST_CASE(any_node_answers_any_key_by_forwarding, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    // Talk only to a follower of shard 2 and write a shard-2 key: the write
    // must be forwarded to the leader's gateway and the read served the same
    // way (Requirements 9.1-9.3).
    auto follower = c.a_follower_of(2);
    BOOST_REQUIRE_NE(follower, 0u);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/zzz", "far away"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/zzz"}), bulk("far away"));
    BOOST_CHECK_EQUAL(client.call({"EXISTS", "sccache/zzz"}), ":1\r\n");
    BOOST_CHECK_EQUAL(client.call({"TTL", "sccache/zzz"}), ":-1\r\n");
    BOOST_CHECK_GE(c.gateway(follower).stats()._forwards.load(), 4u);
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forward_failures.load(), 0u);

    // The leader's own view agrees.
    resp_client direct(c.port(c.leader_of(2)));
    BOOST_REQUIRE_EQUAL(direct.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(direct.call({"GET", "sccache/zzz"}), bulk("far away"));
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/zzz"}), ":1\r\n");
    BOOST_CHECK_EQUAL(direct.call({"GET", "sccache/zzz"}), "$-1\r\n");

    // A RESP3 client forwarding through a RESP2 internal hop still gets `_`.
    resp_client v3(c.port(follower));
    auto hello = v3.call({"HELLO", "3", "AUTH", "farm", "farm-secret"});
    BOOST_REQUIRE(hello.rfind('%', 0) == 0);
    BOOST_CHECK_EQUAL(v3.call({"GET", "sccache/zzz"}), "_\r\n");
}

BOOST_AUTO_TEST_CASE(forwarding_off_answers_with_a_retry_error, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._forwarding = false;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto follower = c.a_follower_of(k_sccache_group);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/aaa", "v"}),
                      "-ERR shard has no reachable leader, retry\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/aaa"}),
                      "-ERR shard has no reachable leader, retry\r\n");
}

BOOST_AUTO_TEST_CASE(any_replica_reads_serve_locally, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._read_consistency = redis_read_consistency::any_replica;
    cfg._forwarding = false;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client leader(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(leader.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/aaa", "replicated"}), "+OK\r\n");

    resp_client follower(c.port(c.a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    // Replication is asynchronous from the client's point of view; poll.
    std::string got;
    for (int i = 0; i < 100 && got != bulk("replicated"); ++i) {
        got = follower.call({"GET", "sccache/aaa"});
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_EQUAL(got, bulk("replicated"));
    BOOST_CHECK_EQUAL(c.gateway(c.a_follower_of(k_sccache_group)).stats()._forwards.load(), 0u);
}

#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
// Design Component 3, "Missing chunks on read": a replica whose `has_all`
// bit is clear (the fetcher has not brought every chunk yet) does not serve
// the value. A follower hands the read to the leader; a leader answers a
// miss rather than wait.
BOOST_AUTO_TEST_CASE(a_value_whose_chunks_are_not_here_is_not_served_here,
                     *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._read_consistency = redis_read_consistency::any_replica;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader_id = c.leader_of(k_sccache_group);
    const auto follower_id = c.a_follower_of(k_sccache_group);
    BOOST_REQUIRE_NE(follower_id, 0u);
    resp_client leader(c.port(leader_id));
    BOOST_REQUIRE_EQUAL(leader.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/far", "fetched elsewhere"}), "+OK\r\n");

    // Mark the entry unservable on one node, as a restore that named chunks
    // the store lacks would. Returns whether the node held the key.
    auto clear_has_all = [&](node_id_t id) {
        return c.host(id).group_node(k_sccache_group)->with_state_machine([](auto& sm) {
            auto m = sm.lookup("sccache/far");
            if (m) {
                m->set_has_all(false);
            }
            return static_cast<bool>(m);
        });
    };
    bool held = false;
    for (int i = 0; i < 100 && !(held = clear_has_all(follower_id)); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_REQUIRE(held);

    resp_client follower(c.port(follower_id));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    const auto forwards_before = c.gateway(follower_id).stats()._forwards.load();
    BOOST_CHECK_EQUAL(follower.call({"GET", "sccache/far"}), bulk("fetched elsewhere"));
    BOOST_CHECK_EQUAL(follower.call({"STRLEN", "sccache/far"}), ":17\r\n");
    BOOST_CHECK_GE(c.gateway(follower_id).stats()._forwards.load(), forwards_before + 2);

    // The leader itself still fetching: a miss, consistently across reads.
    BOOST_REQUIRE(clear_has_all(leader_id));
    BOOST_CHECK_EQUAL(leader.call({"GET", "sccache/far"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(leader.call({"EXISTS", "sccache/far"}), ":0\r\n");
    BOOST_CHECK_EQUAL(leader.call({"TTL", "sccache/far"}), ":-2\r\n");
}

// Task 5's acceptance at the gateway: a follower that lost a chunk forwards
// reads of its key to the leader until the fetcher brings the chunk back
// from a peer, then serves them itself (Requirements 4.3 and 4.4).
BOOST_AUTO_TEST_CASE(a_fetch_moves_reads_from_forwarded_to_local, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._read_consistency = redis_read_consistency::any_replica;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader_id = c.leader_of(k_sccache_group);
    const auto follower_id = c.a_follower_of(k_sccache_group);
    BOOST_REQUIRE_NE(follower_id, 0u);
    resp_client leader(c.port(leader_id));
    BOOST_REQUIRE_EQUAL(leader.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/fetch", "from a peer"}), "+OK\r\n");

    auto* follower_node = c.host(follower_id).group_node(k_sccache_group);
    auto* leader_node = c.host(leader_id).group_node(k_sccache_group);
    auto look = [](auto* node) {
        return node->with_state_machine(
            [](auto& sm) { return std::pair{sm.lookup("sccache/fetch"), sm.refcounts()}; });
    };
    for (int i = 0; i < 100 && !look(follower_node).first; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    auto [manifest, refs] = look(follower_node);
    BOOST_REQUIRE(manifest);
    const auto sha = manifest->chunks().front();
    // Lose the chunk on the follower, as a disk swap or a restore would.
    BOOST_REQUIRE(refs->store().remove(sha));
    follower_node->with_state_machine([](auto& sm) { return sm.refresh_has_all(); });
    BOOST_REQUIRE(!manifest->has_all());

    resp_client follower(c.port(follower_id));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    // A follower that does not know a leader has nowhere to forward and
    // answers a miss. On a loaded CI runner a heartbeat can be late enough
    // for the follower to start a pre-vote and forget its leader, so wait
    // until it knows one again. A miss with no forward is what CI run
    // 41350889106 saw; the log was too long to keep the election lines,
    // and this is the only path that answers that way on a follower.
    auto knows_leader = [&] {
        return !follower_node->is_leader() && follower_node->known_leader();
    };
    for (int i = 0; i < 500 && !knows_leader(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_REQUIRE(knows_leader());
    auto forwards = c.gateway(follower_id).stats()._forwards.load();
    std::string reply;
    for (int i = 0; i < 50; ++i) {
        reply = follower.call({"GET", "sccache/fetch"});
        if (reply == bulk("from a peer")) {
            break;
        }
        // The follower lost its leader again between the check and the
        // read: try again once it has had a moment to hear from one.
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_CHECK_EQUAL(reply, bulk("from a peer"));
    BOOST_CHECK_GE(c.gateway(follower_id).stats()._forwards.load(), forwards + 1);

    auto leader_refs = look(leader_node).second;
    kythira::cache_chunk_fetcher<node_id_t> fetcher(
        refs, [leader_id](const group_id_type&) { return std::vector<node_id_t>{leader_id}; },
        [leader_refs](const node_id_t&, const kythira::chunk_sha& want) {
            return leader_refs->store().read(want);
        },
        [follower_node](const group_id_type&) {
            follower_node->with_state_machine([](auto& sm) { return sm.refresh_has_all(); });
        });
    fetcher.want(k_sccache_group, {sha});
    BOOST_REQUIRE(fetcher.run_once());
    BOOST_CHECK_EQUAL(fetcher.stats()._fetched.load(), 1u);
    BOOST_CHECK(manifest->has_all());

    forwards = c.gateway(follower_id).stats()._forwards.load();
    BOOST_CHECK_EQUAL(follower.call({"GET", "sccache/fetch"}), bulk("from a peer"));
    BOOST_CHECK_EQUAL(c.gateway(follower_id).stats()._forwards.load(), forwards);
}
#endif

BOOST_AUTO_TEST_CASE(linearizable_reads_go_through_the_log, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._read_consistency = redis_read_consistency::linearizable;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/aaa", "v1"}), "+OK\r\n");
    auto before =
        c.host(c.leader_of(k_sccache_group)).group_node(k_sccache_group)->last_applied_index();
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/aaa"}), bulk("v1"));
    BOOST_CHECK_GT(
        c.host(c.leader_of(k_sccache_group)).group_node(k_sccache_group)->last_applied_index(),
        before);
}

BOOST_AUTO_TEST_CASE(setex_expires_and_the_sweep_removes_it, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");

    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/ttl", "0", "v"}),
                      "-ERR invalid expire time in 'setex' command\r\n");
    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/ttl", "-5", "v"}),
                      "-ERR invalid expire time in 'setex' command\r\n");
    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/ttl", "abc", "v"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/ttl", "1", "v"}), "+OK\r\n");
    auto ttl = client.call({"TTL", "sccache/ttl"});
    BOOST_CHECK(ttl == ":1\r\n" || ttl == ":0\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/ttl"}), bulk("v"));
    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/keep", "1000", "k"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/forever", "f"}), "+OK\r\n");

    std::this_thread::sleep_for(std::chrono::milliseconds{1200});
    // Expired for readers immediately, before any sweep (Requirement 6.2).
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/ttl"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(client.call({"EXISTS", "sccache/ttl"}), ":0\r\n");
    BOOST_CHECK_EQUAL(client.call({"TTL", "sccache/ttl"}), ":-2\r\n");
    // Rewriting an expired key is not a conflict.
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/ttl", "v2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/ttl"}), ":1\r\n");
    BOOST_CHECK_EQUAL(client.call({"SETEX", "sccache/ttl", "1", "v3"}), "+OK\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds{1200});

    // The sweep removes it from the store on every replica.
    auto proposals = c.maintain(k_sccache_group);
    BOOST_CHECK_GE(proposals, 1u);
    auto count_on = [&](node_id_t id) {
        return c.host(id).group_node(k_sccache_group)->with_state_machine([](auto& sm) {
            return sm.approximate_key_count();
        });
    };
    for (int i = 0; i < 100 && (count_on(1) != 2 || count_on(2) != 2 || count_on(3) != 2); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_EQUAL(count_on(1), 2u);
    BOOST_CHECK_EQUAL(count_on(2), 2u);
    BOOST_CHECK_EQUAL(count_on(3), 2u);
    BOOST_CHECK_GE(c.gateway(c.leader_of(k_sccache_group)).stats()._expirations.load(), 1u);
    // Nothing to sweep now: the maintenance pass is a no-op.
    BOOST_CHECK_EQUAL(c.maintain(k_sccache_group), 0u);
}

BOOST_AUTO_TEST_CASE(immutable_values_and_size_limit, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._max_value_bytes = 64;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");

    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/k", "one"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/k", "one"}), "+OK\r\n");  // identical: no-op
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/k", "two"}),
                      "-ERR value conflict for an existing key\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/k"}), bulk("one"));
    BOOST_CHECK_EQUAL(c.gateway(c.leader_of(k_sccache_group)).stats()._value_conflicts.load(), 1u);

    std::string big(65, 'x');
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/big", big}),
                      "-ERR value exceeds the configured maximum of 64 bytes\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/big"}), "$-1\r\n");
    std::string fits(64, 'x');
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/big", fits}), "+OK\r\n");
}

BOOST_AUTO_TEST_CASE(eviction_when_a_shard_is_over_budget, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._max_shard_bytes = 400;
    cfg._sweep_batch = 2;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");

    // Ten 50-byte values: well past 400 bytes. Writes are never refused.
    for (int i = 0; i < 10; ++i) {
        BOOST_CHECK_EQUAL(
            client.call({"SET", "sccache/e" + std::to_string(i), std::string(50, 'v')}), "+OK\r\n");
    }
    // Reads keep e9 hot so it survives; the LRU tail goes first.
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/e0"}), bulk(std::string(50, 'v')));

    auto bytes_on_leader = [&] {
        return c.host(c.leader_of(k_sccache_group))
            .group_node(k_sccache_group)
            ->with_state_machine([](auto& sm) { return sm.approximate_size_bytes(); });
    };
    std::size_t passes = 0;
    while (bytes_on_leader() > 400 && passes < 20) {
        BOOST_CHECK_GE(c.maintain(k_sccache_group), 1u);
        ++passes;
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_CHECK_LE(bytes_on_leader(), 400u);
    BOOST_CHECK_GE(c.gateway(c.leader_of(k_sccache_group)).stats()._evictions.load(), 1u);
    BOOST_CHECK_GE(c.gateway(c.leader_of(k_sccache_group)).stats()._over_budget_ticks.load(), 1u);
    // The most recently read key survived.
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/e0"}), bulk(std::string(50, 'v')));
    BOOST_CHECK_EQUAL(client.call({"EXISTS", "sccache/e1"}), ":0\r\n");
}

BOOST_AUTO_TEST_CASE(protocol_errors_close_and_limits_hold, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._max_clients = 2;
    cfg._parser_limits._max_bulk_len = 1024;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto port = c.port(c.leader_of(1));

    {
        resp_client bad(port);
        bad.send_raw("*1\r\n$2000\r\n");
        auto reply = bad.read_reply();
        BOOST_CHECK(reply.rfind("-ERR Protocol error:", 0) == 0);
        BOOST_CHECK(bad.wait_closed());
    }
    {
        resp_client bad(port);
        bad.send_raw("*1\r\n$abc\r\n");
        BOOST_CHECK(bad.read_reply().rfind("-ERR Protocol error:", 0) == 0);
        BOOST_CHECK(bad.wait_closed());
    }
    {
        resp_client first(port);
        resp_client second(port);
        BOOST_CHECK_EQUAL(first.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(second.auth("farm", "farm-secret"), "+OK\r\n");
        resp_client third(port);
        BOOST_CHECK_EQUAL(third.read_reply(), "-ERR max number of clients reached\r\n");
        BOOST_CHECK(third.wait_closed());
        BOOST_CHECK_GE(c.gateway(c.leader_of(1)).stats()._connections_rejected.load(), 1u);
    }
    // Slots are released on close.
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    resp_client again(port);
    BOOST_CHECK_EQUAL(again.auth("farm", "farm-secret"), "+OK\r\n");

    // Inline commands work too (redis-cli style).
    again.send_raw("PING\r\n");
    BOOST_CHECK_EQUAL(again.read_reply(), "+PONG\r\n");
}

// Vulnerability audit 2026-10-02 H3: before AUTH the parser runs under
// Redis's unauthenticated limits, one command at a time, so a stranger cannot
// park a 32 MiB argument per connection, yet a client that pipelines AUTH and
// a large SET in one write still gets both executed.
BOOST_AUTO_TEST_CASE(pre_auth_limits_and_pipelined_auth, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto port = c.port(c.leader_of(k_sccache_group));
    {
        resp_client bad(port);
        bad.send_raw("*2\r\n$4\r\nAUTH\r\n$20000\r\n");
        BOOST_CHECK_EQUAL(bad.read_reply(), "-ERR Protocol error: invalid bulk length\r\n");
        BOOST_CHECK(bad.wait_closed());
    }
    {
        resp_client bad(port);
        bad.send_raw("*11\r\n");
        BOOST_CHECK_EQUAL(bad.read_reply(), "-ERR Protocol error: invalid multibulk length\r\n");
        BOOST_CHECK(bad.wait_closed());
    }
    {
        const std::string value(100000, 'p');
        resp_client client(port);
        client.send_raw(resp_client::encode({"AUTH", "farm", "farm-secret"}) +
                        resp_client::encode({"SET", "sccache/pipelined", value}) +
                        resp_client::encode({"GET", "sccache/pipelined"}));
        BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
        BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
        BOOST_CHECK(client.read_reply() == bulk(value));
    }
}

// Audit M8: a client that stops reading its replies stalls its own commands
// once its output buffer is full, instead of growing it without bound, and
// gets every reply, in order, once it reads again.
BOOST_AUTO_TEST_CASE(slow_reader_stalls_instead_of_buffering, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._max_output_buffer_bytes = 1024u * 1024u;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto leader = c.leader_of(k_sccache_group);
    resp_client client(c.port(leader));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    const std::string value(512u * 1024u, 'r');
    BOOST_REQUIRE_EQUAL(client.call({"SET", "sccache/slow", value}), "+OK\r\n");

    // ~50 MiB of replies, far beyond the socket buffers and the 1 MiB cap.
    constexpr int k_gets = 100;
    std::string batch;
    for (int i = 0; i < k_gets; ++i) {
        batch += resp_client::encode({"GET", "sccache/slow"});
    }
    client.send_raw(batch);
    const auto& stats = c.gateway(leader).stats();
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    while (stats._output_stalls.load() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_GE(stats._output_stalls.load(), 1u);
    const auto expected = bulk(value);
    for (int i = 0; i < k_gets; ++i) {
        BOOST_REQUIRE(client.read_reply() == expected);
    }
    BOOST_CHECK_EQUAL(client.call({"PING"}), "+PONG\r\n");
}

BOOST_AUTO_TEST_CASE(pipelined_writes_keep_order, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    std::string batch;
    constexpr int n = 50;
    for (int i = 0; i < n; ++i) {
        batch += resp_client::encode({"SET", "sccache/p" + std::to_string(i), std::to_string(i)});
        batch += resp_client::encode({"GET", "sccache/p" + std::to_string(i)});
    }
    client.send_raw(batch);
    for (int i = 0; i < n; ++i) {
        BOOST_CHECK_EQUAL(client.read_reply(), "+OK\r\n");
        BOOST_CHECK_EQUAL(client.read_reply(), bulk(std::to_string(i)));
    }
}

BOOST_AUTO_TEST_CASE(empty_acl_refuses_to_start_unless_anonymous, *boost::unit_test::timeout(60)) {
    // No cluster needed: this is a start()-time check. A dummy host is
    // enough because start() never touches it.
    message_fabric fabric{2};
    config_type cfg{
        .node_id = 1,
        .network_client = fabric_client{fabric, 1},
        .network_server = fabric_server{fabric, 1},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
    with_state_machines(cfg);
    host_type host(std::move(cfg));
    redis_acl acl;
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    redis_gateway_config gcfg;
    gcfg._listen = "127.0.0.1:0";
    {
        gateway_type gw(host, acl, logger, metrics, gcfg, nullptr);
        BOOST_CHECK_THROW(gw.start(), std::runtime_error);
        BOOST_CHECK(!gw.is_running());
    }
    gcfg._allow_anonymous = true;
    gateway_type gw(host, acl, logger, metrics, gcfg, nullptr);
    BOOST_CHECK_NO_THROW(gw.start());
    BOOST_CHECK(gw.is_running());
    BOOST_CHECK_NE(gw.port(), 0);
    resp_client client(gw.port());
    // Anonymous connections are admin; the host is not running, so a key
    // command reports LOADING rather than NOAUTH.
    BOOST_CHECK_EQUAL(client.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "x"}),
                      "-LOADING Kythira is loading the dataset in memory\r\n");
    gw.stop();
    BOOST_CHECK(!gw.is_running());
}

// ── task 8: forwarding failure modes ─────────────────────────────────────────

BOOST_AUTO_TEST_CASE(killing_a_shard_leader_gives_a_retry_error_then_recovers,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto old_leader = c.leader_of(k_sccache_group);
    const auto survivor = c.a_follower_of(k_sccache_group);
    BOOST_REQUIRE_NE(survivor, 0u);
    resp_client client(c.port(survivor));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(client.call({"SET", "sccache/survives", "v"}), "+OK\r\n");

    c.kill(old_leader);

    // The survivor still names the dead node as leader (or no leader at all)
    // until an election completes; either way the client is told to retry,
    // promptly, rather than left hanging on a gateway that is gone.
    const auto started = std::chrono::steady_clock::now();
    const auto first = client.call({"GET", "sccache/survives"});
    BOOST_CHECK_MESSAGE(is_retry_error(first), "first reply after the kill: " << first);
    BOOST_CHECK_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds{5});

    // Then the shard elects a new leader among the survivors and the same
    // single endpoint answers again, with the committed value intact.
    bool recovered = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
    while (!recovered && std::chrono::steady_clock::now() < deadline) {
        auto reply = client.call({"GET", "sccache/survives"});
        if (reply == bulk("v")) {
            recovered = true;
            break;
        }
        BOOST_REQUIRE_MESSAGE(is_retry_error(reply), "unexpected reply during failover: " << reply);
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_REQUIRE(recovered);
    const auto new_leader = c.leader_of(k_sccache_group);
    BOOST_CHECK_NE(new_leader, 0u);
    BOOST_CHECK_NE(new_leader, old_leader);
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/after", "w"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/after"}), bulk("w"));
}

BOOST_AUTO_TEST_CASE(a_poisoned_routing_map_does_not_loop, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    node_id_t f = 0;
    node_id_t g = 0;
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        if (id != leader) {
            (f == 0 ? f : g) = id;
        }
    }
    BOOST_REQUIRE(f != 0 && g != 0);
    // Both followers believe the other one is the leader's gateway, the
    // shape that would bounce a command between them forever without the
    // one-hop rule (Requirement 13.3).
    c.poison_route(f, leader, g);
    c.poison_route(g, leader, f);

    resp_client client(c.port(f));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    const auto f_before = c.gateway(f).stats()._forwards.load();
    const auto g_before = c.gateway(g).stats()._forwards.load();
    BOOST_CHECK(is_retry_error(client.call({"SET", "sccache/poison", "v"})));
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/poison"})));
    // Exactly one hop per command: f forwarded each once, and g, which got
    // them on an internal connection, forwarded nothing.
    BOOST_CHECK_EQUAL(c.gateway(f).stats()._forwards.load() - f_before, 2u);
    BOOST_CHECK_EQUAL(c.gateway(g).stats()._forwards.load() - g_before, 0u);

    // A map that points a gateway at itself is the degenerate loop.
    c.heal_routes();
    c.poison_route(f, leader, f);
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/poison"})));
    BOOST_CHECK_EQUAL(c.gateway(f).stats()._forwards.load() - f_before, 3u);

    c.heal_routes();
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/poison", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/poison"}), bulk("v"));
}

// Requirement 13.4. The old SO_RCVTIMEO deadline never fired, because Asio
// answers the EAGAIN it causes by polling with no timeout, so this case hung
// a worker forever.
BOOST_AUTO_TEST_CASE(a_peer_that_never_answers_costs_one_command_timeout,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    silent_peer peer;
    c.override_endpoint(follower, leader, peer.endpoint());

    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    const auto failures_before = c.gateway(follower).stats()._forward_failures.load();
    const auto started = std::chrono::steady_clock::now();
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/hung"})));
    const auto took = std::chrono::steady_clock::now() - started;
    BOOST_CHECK_GE(peer.accepted(), 1);
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forward_failures.load() - failures_before, 1u);
    // The fixture's command timeout is 3 s.
    BOOST_CHECK_GE(took, std::chrono::milliseconds{2500});
    BOOST_CHECK_LT(took, std::chrono::seconds{10});

    c.heal_routes();
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/hung"}), "$-1\r\n");
}

BOOST_AUTO_TEST_CASE(a_forward_dials_the_address_the_peer_was_last_seen_at,
                     *boost::unit_test::timeout(120)) {
    // Under rootless Podman a restarted gateway sits at an address its name
    // does not give for a while (bounded_resolver.hpp). The forward link
    // must then dial where the peer's Raft traffic was last seen from, as
    // redis_gateway_node learns it: a name DNS has never answered for, with
    // the leader's gateway port learned against it, still forwards.
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    const std::string name = "kythira-gateway-" + std::to_string(c.port(leader)) + ".invalid";
    const auto port = c.port(leader);
    c.override_endpoint(follower, leader, name + ":" + std::to_string(port));

    sockaddr_storage seen_from{};
    auto& in4 = reinterpret_cast<sockaddr_in&>(seen_from);
    in4.sin_family = AF_INET;
    in4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    in4.sin_port = htons(40000);  // the ephemeral port an RPC came from
    auto hint =
        kythira::net_resolve::address_from(seen_from, sizeof(sockaddr_in), port, SOCK_STREAM);
    BOOST_REQUIRE(hint.has_value());
    kythira::net_resolve::learn(name, std::to_string(port), SOCK_STREAM, *hint);

    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    const auto failures_before = c.gateway(follower).stats()._forward_failures.load();
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/seen", "there"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/seen"}), bulk("there"));
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forward_failures.load(), failures_before);
    c.heal_routes();
}

BOOST_AUTO_TEST_CASE(a_burst_of_forwards_dials_the_leader_a_few_links_at_a_time,
                     *boost::unit_test::timeout(120)) {
    // When a shard's leader moves, every caller on a follower that finds no
    // idle link to the new leader's gateway used to dial it at once, and
    // each dial's AUTH ran the leader's KDF. Past the leader's AUTH
    // admission limit the excess was refused ("too many concurrent
    // authentication attempts"), the refused forwards failed and dialled
    // again on their next round, and the storm held every admission slot so
    // that clients' own AUTH was refused too (layer_paths_chaos_test, after
    // lp-2 was killed). Now at most two dials to one peer run at a time and
    // the other callers wait for those links.
    redis_gateway_config base;
    base._max_concurrent_auth = 2;
    cluster c(base, true, {}, [](node_id_t, redis_gateway_config& cfg) {
        // Enough workers that the whole burst forwards at once.
        cfg._worker_threads = 32;
    });
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    BOOST_REQUIRE_NE(follower, 0u);

    constexpr int k_clients = 24;
    std::vector<std::unique_ptr<resp_client>> clients;
    for (int i = 0; i < k_clients; ++i) {
        clients.push_back(std::make_unique<resp_client>(c.port(follower)));
        BOOST_REQUIRE_EQUAL(clients.back()->auth("farm", "farm-secret"), "+OK\r\n");
    }
    const auto busy_before = c.gateway(leader).stats()._auth_busy.load();
    const auto failures_before = c.gateway(follower).stats()._forward_failures.load();

    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::string> replies(k_clients);
    std::vector<std::thread> threads;
    for (int i = 0; i < k_clients; ++i) {
        threads.emplace_back([&, i] {
            ++ready;
            while (!go.load()) {
                std::this_thread::yield();
            }
            replies[static_cast<std::size_t>(i)] = clients[static_cast<std::size_t>(i)]->call(
                {"SET", "sccache/burst-" + std::to_string(i), "v"});
        });
    }
    while (ready.load() < k_clients) {
        std::this_thread::yield();
    }
    go = true;
    for (auto& t : threads) {
        t.join();
    }
    for (int i = 0; i < k_clients; ++i) {
        BOOST_CHECK_MESSAGE(replies[static_cast<std::size_t>(i)] == "+OK\r\n",
                            "client " << i << ": " << replies[static_cast<std::size_t>(i)]);
    }
    BOOST_CHECK_EQUAL(c.gateway(leader).stats()._auth_busy.load() - busy_before, 0u);
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forward_failures.load() - failures_before, 0u);
}

// ── Requirement 12.5 / task 9: forwarding and listener security ─────────────

BOOST_AUTO_TEST_CASE(forwarding_without_tls_or_the_plaintext_opt_in_sends_nothing,
                     *boost::unit_test::timeout(120)) {
    cluster c({}, false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto follower = c.a_follower_of(k_sccache_group);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(is_retry_error(client.call({"SET", "sccache/clear", "v"})));
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/clear"})));
    // No forward was even attempted, so the internal secret never left.
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forwards.load(), 0u);
}

BOOST_AUTO_TEST_CASE(forwarding_crosses_mutual_tls, *boost::unit_test::timeout(120)) {
    test_pki pki;
    cluster c(tls_config(pki), false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    BOOST_REQUIRE_NE(c.tls_port(1), 0);
    // The client speaks plaintext to a follower; the follower forwards to
    // the leader's mTLS listener, the only endpoint the resolver hands out.
    // That listener refuses a connection without a client certificate, so a
    // reply proves the hop was TLS with the node certificate presented.
    const auto follower = c.a_follower_of(k_sccache_group);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/tls", "sealed"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", "sccache/tls"}), bulk("sealed"));
    BOOST_CHECK_GE(c.gateway(follower).stats()._forwards.load(), 2u);
    BOOST_CHECK_EQUAL(c.gateway(follower).stats()._forward_failures.load(), 0u);
}

BOOST_AUTO_TEST_CASE(forwarding_refuses_a_peer_the_ca_does_not_vouch_for,
                     *boost::unit_test::timeout(120)) {
    test_pki pki;
    auto cfg = tls_config(pki);
    cfg._forward_tls_ca_path = pki.cert("rogue-ca");
    cluster c(cfg, false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto follower = c.a_follower_of(k_sccache_group);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/tls"})));
    BOOST_CHECK_GE(c.gateway(follower).stats()._forward_failures.load(), 1u);
}

BOOST_AUTO_TEST_CASE(forwarding_refuses_a_certificate_for_another_host,
                     *boost::unit_test::timeout(120)) {
    test_pki pki;
    // Every gateway presents a certificate the CA signed, but for
    // kv.invalid, while the resolver dials 127.0.0.1.
    cluster c(tls_config(pki, "wrong-host"), false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto follower = c.a_follower_of(k_sccache_group);
    resp_client client(c.port(follower));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(is_retry_error(client.call({"GET", "sccache/tls"})));
    BOOST_CHECK_GE(c.gateway(follower).stats()._forward_failures.load(), 1u);
}

BOOST_AUTO_TEST_CASE(mtls_listener_maps_client_certificates_to_users,
                     *boost::unit_test::timeout(120)) {
    test_pki pki;
    cluster c(tls_config(pki), false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto port = c.tls_port(c.leader_of(k_sccache_group));

    // No certificate: the handshake, or the first exchange after it under
    // TLS 1.3, fails.
    bool refused = false;
    try {
        resp_client anonymous(port, client_tls(pki));
        anonymous.call({"PING"});
    } catch (const std::exception&) {
        refused = true;
    }
    BOOST_CHECK(refused);

    // A certificate whose subject maps to a user authenticates without
    // AUTH, and is held to that user's key prefixes.
    resp_client farm(port, client_tls(pki, "farm"));
    BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/mtls", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"GET", "sccache/mtls"}), bulk("v"));
    BOOST_CHECK(farm.call({"SET", "other/mtls", "v"}).rfind("-NOPERM", 0) == 0);

    // A certificate for a disabled user establishes nobody.
    resp_client gone(port, client_tls(pki, "gone"));
    BOOST_CHECK_EQUAL(gone.call({"GET", "sccache/mtls"}), "-NOAUTH Authentication required.\r\n");

    // A valid certificate no user claims gets the same, and AUTH still works.
    resp_client stranger(port, client_tls(pki, "stranger"));
    BOOST_CHECK_EQUAL(stranger.call({"GET", "sccache/mtls"}),
                      "-NOAUTH Authentication required.\r\n");
    BOOST_REQUIRE_EQUAL(stranger.auth("reader", "reader-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(stranger.call({"GET", "sccache/mtls"}), bulk("v"));
}

BOOST_AUTO_TEST_CASE(multi_key_commands_keep_todays_behaviour_without_transactions,
                     *boost::unit_test::timeout(120)) {
    // multi-raft-transactions Requirement 11.2: with transactions off, the
    // multi-key surface is exactly what it was before task 9.
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("ops", "ops-secret"), "+OK\r\n");
    for (const auto& name : {"MSET", "MGET", "MULTI", "EXEC", "DISCARD", "WATCH",
                             "KYTHIRA.ISOLATION", "KYTHIRA.TXN"}) {
        auto reply = client.call({name, "sccache/a", "1"});
        BOOST_CHECK_MESSAGE(reply.rfind(std::string("-ERR unknown command '") + name, 0) == 0,
                            name << ": " << reply);
    }
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/a", "sccache/b"}),
                      "-ERR wrong number of arguments for 'del' command\r\n");
    // ...and the single-key commands still work.
    BOOST_CHECK_EQUAL(client.call({"SET", "sccache/a", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"DEL", "sccache/a"}), ":1\r\n");
}

BOOST_AUTO_TEST_CASE(transactions_need_a_transactional_host, *boost::unit_test::timeout(60)) {
    // Requirement 11.1: an unwrapped KV state machine has no lock table, so
    // `--transactions on` is refused at start rather than half-working.
    static_assert(!gateway_type::k_transactional);
    redis_acl acl;
    acl.reload(acl_text());
    message_fabric fabric{1};
    config_type cfg{
        .node_id = 1,
        .network_client = fabric_client{fabric, 1},
        .network_server = fabric_server{fabric, 1},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    host_type host(std::move(cfg));
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    redis_gateway_config gw_cfg;
    gw_cfg._listen = "127.0.0.1:0";
    gw_cfg._transactions = true;
    gateway_type gateway(host, acl, logger, metrics, gw_cfg, nullptr);
    BOOST_CHECK_EXCEPTION(gateway.start(), std::runtime_error, [](const std::runtime_error& e) {
        return std::string(e.what()).find("transaction adapter") != std::string::npos;
    });
    BOOST_CHECK(!gateway.is_running());
}

BOOST_AUTO_TEST_CASE(tls_forwarding_without_a_ca_refuses_to_start, *boost::unit_test::timeout(60)) {
    message_fabric fabric{2};
    config_type cfg{
        .node_id = 1,
        .network_client = fabric_client{fabric, 1},
        .network_server = fabric_server{fabric, 1},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
    with_state_machines(cfg);
    host_type host(std::move(cfg));
    redis_acl acl;
    acl.reload(acl_text());
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    redis_gateway_config gcfg;
    gcfg._listen = "127.0.0.1:0";
    gcfg._internal_secret = "internal-secret";
    gcfg._forward_tls = true;
    gateway_type gw(host, acl, logger, metrics, gcfg, nullptr);
    BOOST_CHECK_THROW(gw.start(), std::runtime_error);
    BOOST_CHECK(!gw.is_running());
}

// ── cache hooks (.kiro/specs/disk-backed-build-cache/ task 7) ──────────────

/// What the hooks below saw, shared by the three gateways.
struct hook_log {
    std::mutex _mu;
    std::vector<std::string> _payloads;
    std::atomic<bool> _refuse{false};
    std::atomic<std::uint64_t> _excess{0};

    auto payloads() -> std::vector<std::string> {
        const std::lock_guard lock(_mu);
        return _payloads;
    }
};

auto hooks_into(const std::shared_ptr<hook_log>& log) -> cluster::gateway_setup {
    return [log](node_id_t id, gateway_type& gw) {
        gateway_type::cache_hooks h;
        h._advisory = [id] { return "node-" + std::to_string(id); };
        h._on_advisory = [log](std::string_view payload) {
            const std::lock_guard lock(log->_mu);
            log->_payloads.emplace_back(payload);
        };
        h._write_refusal = [log](const group_id_type&,
                                 const std::vector<node_id_t>&) -> std::optional<std::string> {
            if (log->_refuse.load()) {
                return std::string("node 3 has 0 bytes free, below the floor of 1");
            }
            return std::nullopt;
        };
        h._excess_bytes = [log](const group_id_type&, const std::vector<node_id_t>&) {
            return log->_excess.load();
        };
        gw.set_cache_hooks(std::move(h));
    };
}

// Requirement 6.2: a read a follower serves moves the key to the front of
// the leader's LRU, so the disk budget evicts what nobody reads.
BOOST_AUTO_TEST_CASE(follower_reads_reach_the_leaders_lru, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._read_consistency = redis_read_consistency::any_replica;
    auto log = std::make_shared<hook_log>();
    cluster c(cfg, true, hooks_into(log));
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader_id = c.leader_of(k_sccache_group);
    const auto follower_id = c.a_follower_of(k_sccache_group);
    resp_client leader(c.port(leader_id));
    BOOST_REQUIRE_EQUAL(leader.auth("farm", "farm-secret"), "+OK\r\n");
    // Written oldest first: "old" is the LRU's tail.
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/old", "o"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/new", "n"}), "+OK\r\n");

    resp_client follower(c.port(follower_id));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    std::string got;
    for (int i = 0; i < 100 && got != bulk("o"); ++i) {
        got = follower.call({"GET", "sccache/old"});
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_REQUIRE_EQUAL(got, bulk("o"));

    // The follower's maintenance sends the read and its payload.
    const auto received = c.gateway(leader_id).stats()._advisories_received.load();
    (void)c.gateway(follower_id).run_maintenance();
    BOOST_CHECK_GE(c.gateway(follower_id).stats()._advisories_sent.load(), 1U);
    BOOST_CHECK_GT(c.gateway(leader_id).stats()._advisories_received.load(), received);
    const auto payloads = log->payloads();
    BOOST_CHECK(std::find(payloads.begin(), payloads.end(),
                          "node-" + std::to_string(follower_id)) != payloads.end());

    // One byte over the budget evicts one key: the tail, now "new".
    log->_excess = 1;
    BOOST_CHECK_GE(c.maintain(k_sccache_group), 1U);
    log->_excess = 0;
    BOOST_CHECK_EQUAL(leader.call({"GET", "sccache/new"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(leader.call({"GET", "sccache/old"}), bulk("o"));
    BOOST_CHECK_EQUAL(c.gateway(leader_id).stats()._evictions.load(), 1U);
}

// Requirement 6.6: below a floor anywhere in the shard, SET is refused with
// a retryable error, on the leader and through a follower's forward; DEL
// still frees space and reads still work.
BOOST_AUTO_TEST_CASE(a_space_refusal_stops_set_but_not_del, *boost::unit_test::timeout(120)) {
    auto log = std::make_shared<hook_log>();
    cluster c({}, true, hooks_into(log));
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader_id = c.leader_of(k_sccache_group);
    resp_client leader(c.port(leader_id));
    BOOST_REQUIRE_EQUAL(leader.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/kept", "k"}), "+OK\r\n");

    log->_refuse = true;
    const auto refused = leader.call({"SET", "sccache/more", "m"});
    BOOST_CHECK(is_retry_error(refused));
    BOOST_CHECK(refused.find("bytes free") != std::string::npos);
    resp_client follower(c.port(c.a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(is_retry_error(follower.call({"SET", "sccache/more", "m"})));
    BOOST_CHECK_GE(c.gateway(leader_id).stats()._space_refusals.load(), 2U);
    BOOST_CHECK_EQUAL(leader.call({"GET", "sccache/kept"}), bulk("k"));
    BOOST_CHECK_EQUAL(leader.call({"DEL", "sccache/kept"}), ":1\r\n");

    log->_refuse = false;
    BOOST_CHECK_EQUAL(leader.call({"SET", "sccache/more", "m"}), "+OK\r\n");
    resp_client ops(c.port(leader_id));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    const auto info = ops.call({"INFO"});
    BOOST_CHECK(info.find("kythira_space_refusals:") != std::string::npos);
}

// Kythira names itself as Kythira and reports a plain Redis compatibility
// level that clients can parse (redis-general-data-types Requirement
// 1.5-1.6): `server`/`server_name` kythira, `kythira_version` the build's,
// `version`/`redis_version` a bare major.minor.patch, and `standalone`
// unless the Cluster compatibility mode is on.
BOOST_AUTO_TEST_CASE(hello_and_info_identify_kythira, *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._kythira_version = "9.8.7+gabc1234";
    cfg._redis_compat_version = "7.2.4";
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    resp_client ops(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    const auto hello = ops.call({"HELLO", "2"});
    BOOST_CHECK(hello.find("$6\r\nserver\r\n$7\r\nkythira\r\n") != std::string::npos);
    BOOST_CHECK(hello.find("$7\r\nversion\r\n$5\r\n7.2.4\r\n") != std::string::npos);
    BOOST_CHECK(hello.find("$15\r\nkythira_version\r\n$14\r\n9.8.7+gabc1234\r\n") !=
                std::string::npos);
    BOOST_CHECK(hello.find("$4\r\nmode\r\n$10\r\nstandalone\r\n") != std::string::npos);
    BOOST_CHECK(hello.find("cluster") == std::string::npos);

    const auto info = ops.call({"INFO"});
    BOOST_CHECK(info.find("\r\nredis_version:7.2.4\r\n") != std::string::npos);
    BOOST_CHECK(info.find("\r\nserver_name:kythira\r\n") != std::string::npos);
    BOOST_CHECK(info.find("\r\nkythira_version:9.8.7+gabc1234\r\n") != std::string::npos);
    BOOST_CHECK(info.find("\r\nredis_mode:standalone\r\n") != std::string::npos);
    BOOST_CHECK(info.find("-kythira") == std::string::npos);
    // Read unconditionally by client test suites (redis-py's conftest).
    BOOST_CHECK(info.find("\r\narch_bits:" + std::to_string(sizeof(void*) * 8) + "\r\n") !=
                std::string::npos);
    BOOST_CHECK(info.find("\r\n# Cluster\r\ncluster_enabled:0\r\n") != std::string::npos);
}

// The Cluster compatibility mode (phase 2) is the only thing that makes the
// gateway report `cluster`; the flag is wired now so the mode string has one
// source.
BOOST_AUTO_TEST_CASE(cluster_mode_only_with_the_compatibility_mode,
                     *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._cluster_compat_mode = true;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client ops(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(ops.call({"HELLO", "2"}).find("$4\r\nmode\r\n$7\r\ncluster\r\n") !=
                std::string::npos);
    const auto info = ops.call({"INFO"});
    BOOST_CHECK(info.find("\r\nredis_mode:cluster\r\n") != std::string::npos);
    BOOST_CHECK(info.find("\r\ncluster_enabled:1\r\n") != std::string::npos);
}

// CONFIG_REDIS_GATEWAY_DATA_TYPES=n (redis-general-data-types Requirement
// 37.1): the phase 1 commands answer unknown command, the earlier ones work
// as before with KYTHIRA.FORMAT, COMMAND lists only those, and the node
// reports format level 2, so the typed-values gate cannot pass.
BOOST_AUTO_TEST_CASE(without_data_types_only_the_earlier_commands_are_served,
                     *boost::unit_test::timeout(120)) {
    redis_gateway_config cfg;
    cfg._data_types = false;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client ops(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SET", "sccache/dt", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"GET", "sccache/dt"}), "$1\r\nv\r\n");
    for (const std::vector<std::string>& argv :
         {std::vector<std::string>{"HSET", "sccache/h", "f", "v"},
          std::vector<std::string>{"SADD", "sccache/s", "m"}, std::vector<std::string>{"SCAN", "0"},
          std::vector<std::string>{"APPEND", "sccache/dt", "x"}}) {
        BOOST_CHECK_MESSAGE(ops.call(argv).rfind("-ERR unknown command '" + argv[0], 0) == 0,
                            argv[0]);
    }
    // Transactions are off by default, and COMMAND leaves their seven
    // commands out then.
    const std::set<std::string_view> txn{
        "MULTI", "EXEC", "DISCARD", "WATCH", "UNWATCH", "KYTHIRA.ISOLATION", "KYTHIRA.TXN"};
    std::size_t earlier = 0;
    for (const auto& info : kythira::k_redis_commands) {
        earlier += info.status == kythira::redis_command_status::shipped &&
                           info.task <= kythira::k_redis_format_gate_task &&
                           !txn.contains(info.name)
                       ? 1
                       : 0;
    }
    BOOST_CHECK_EQUAL(ops.call({"COMMAND", "COUNT"}), ":" + std::to_string(earlier) + "\r\n");
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.FORMAT", "LEVEL"}), ":2\r\n");
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}).starts_with("-"));
}

// A compatibility level with a vendor suffix, or not three numbers, would
// break clients' version parsers, so the gateway refuses to start with one.
BOOST_AUTO_TEST_CASE(a_suffixed_compat_version_is_refused_at_start,
                     *boost::unit_test::timeout(60)) {
    BOOST_CHECK(kythira::is_plain_redis_version("7.0.0"));
    BOOST_CHECK(kythira::is_plain_redis_version("10.12.345"));
    for (const char* bad : {"7.0.0-kythira", "7.0", "7..0", ".7.0.0", "7.0.0.", "7.0.0.1", "v7.0.0",
                            "7.0.x", "", " 7.0.0"}) {
        BOOST_CHECK_MESSAGE(!kythira::is_plain_redis_version(bad), bad);
    }

    message_fabric fabric{2};
    config_type cfg{
        .node_id = 1,
        .network_client = fabric_client{fabric, 1},
        .network_server = fabric_server{fabric, 1},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    cfg.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
    with_state_machines(cfg);
    host_type host(std::move(cfg));
    redis_acl acl;
    acl.reload(acl_text());
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    redis_gateway_config gcfg;
    gcfg._listen = "127.0.0.1:0";
    gcfg._redis_compat_version = "7.0.0-kythira";
    gateway_type gw(host, acl, logger, metrics, gcfg, nullptr);
    BOOST_CHECK_EXCEPTION(gw.start(), std::runtime_error, [](const std::runtime_error& e) {
        return std::string(e.what()).find("major.minor.patch") != std::string::npos;
    });
    BOOST_CHECK(!gw.is_running());
}

// The reply bytes of every command the default build supports, including its
// errors, pinned before the gateway moves into services/redis/
// (.kiro/specs/redis-gateway-module/ task 1). The script avoids replies that
// depend on the clock or the cluster's history (TTL of an expiring key, INFO,
// DBSIZE after writes). The disk-store variant runs the same script against
// the same file: the store must not change a single reply byte.
// Regenerate with KYTHIRA_UPDATE_GOLDENS=1; a change is a wire change.
BOOST_AUTO_TEST_CASE(resp_replies_match_the_golden_file, *boost::unit_test::timeout(120)) {
    // HELLO carries kythira_version, which is the build's git describe by
    // default; pin it so the file does not change with every commit.
    redis_gateway_config pinned;
    pinned._kythira_version = "0.1.0+golden";
    cluster c(pinned);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto port = c.port(c.leader_of(k_sccache_group));
    using kythira::testing::golden::escape;

    std::string out =
        "# RESP replies of redis_gateway_node, default build (redis-gateway-module\n"
        "# task 1). One `>` line per command sent, one `<` line per reply, escaped.\n"
        "# Regenerate with KYTHIRA_UPDATE_GOLDENS=1; a change here is a wire change.\n";
    auto record = [&](resp_client& client, const std::string& who,
                      const std::vector<std::string>& argv) {
        std::string line = "> " + who;
        for (const auto& a : argv) {
            line += " " + escape(a);
        }
        out += line + "\n< " + escape(client.call(argv)) + "\n";
    };

    resp_client farm(port);
    out += "## before AUTH\n";
    record(farm, "farm", {"GET", "sccache/x"});
    record(farm, "farm", {"PING"});
    record(farm, "farm", {"AUTH"});
    record(farm, "farm", {"AUTH", "farm", "wrong-secret"});
    record(farm, "farm", {"AUTH", "nobody", "farm-secret"});
    record(farm, "farm", {"AUTH", "gone", "anything"});
    record(farm, "farm", {"HELLO", "4"});
    record(farm, "farm", {"HELLO", "x"});
    record(farm, "farm", {"AUTH", "farm", "farm-secret"});

    out += "## connection commands\n";
    record(farm, "farm", {"PING"});
    record(farm, "farm", {"PING", "hello"});
    record(farm, "farm", {"PING", "a", "b"});
    record(farm, "farm", {"ping"});
    record(farm, "farm", {"ECHO", "hi"});
    record(farm, "farm", {"ECHO"});
    record(farm, "farm", {"SELECT", "0"});
    record(farm, "farm", {"SELECT", "1"});
    record(farm, "farm", {"SELECT"});
    record(farm, "farm", {"CLIENT", "GETNAME"});
    record(farm, "farm", {"CLIENT", "SETNAME", "golden"});
    record(farm, "farm", {"CLIENT", "GETNAME"});
    record(farm, "farm", {"CLIENT", "SETINFO", "LIB-NAME", "redis-rs"});
    record(farm, "farm", {"CLIENT", "SETINFO", "LIB-VER", "0.25.0"});
    record(farm, "farm", {"CLIENT", "SETINFO", "BOGUS", "1"});
    record(farm, "farm", {"CLIENT", "NOSUCH"});
    record(farm, "farm", {"CLIENT"});
    record(farm, "farm", {"COMMAND", "COUNT"});
    record(farm, "farm", {"COMMAND", "LIST"});
    record(farm, "farm", {"COMMAND", "DOCS"});
    record(farm, "farm", {"COMMAND", "INFO", "get"});
    record(farm, "farm", {"COMMAND"});
    record(farm, "farm", {"FLUSHALL"});
    record(farm, "farm", {"FLUSHALL", "ASYNC"});
    record(farm, "farm", {"KYTHIRA.ADVISE", "node-9;0,0,0"});
    record(farm, "farm", {"INFO"});
    record(farm, "farm", {"DBSIZE"});

    out += "## data commands\n";
    record(farm, "farm", {"GET", "sccache/missing"});
    record(farm, "farm", {"GET"});
    record(farm, "farm", {"GET", "a", "b"});
    record(farm, "farm", {"SET", "sccache/obj1", "object-bytes"});
    record(farm, "farm", {"SET", "sccache/obj1", "other-bytes"});
    record(farm, "farm", {"SET", "sccache/obj1"});
    record(farm, "farm", {"SET", "sccache/obj1", "v", "EX", "10"});
    record(farm, "farm", {"GET", "sccache/obj1"});
    record(farm, "farm", {"get", "sccache/obj1"});
    record(farm, "farm", {"EXISTS", "sccache/obj1"});
    record(farm, "farm", {"EXISTS", "sccache/missing"});
    record(farm, "farm", {"EXISTS"});
    record(farm, "farm", {"STRLEN", "sccache/obj1"});
    record(farm, "farm", {"STRLEN", "sccache/missing"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "0", "5"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "-5", "-1"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "5", "1"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "0", "1000"});
    record(farm, "farm", {"GETRANGE", "sccache/missing", "0", "1"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "a", "b"});
    record(farm, "farm", {"GETRANGE", "sccache/obj1", "0"});
    record(farm, "farm", {"TTL", "sccache/obj1"});
    record(farm, "farm", {"TTL", "sccache/missing"});
    record(farm, "farm", {"TTL"});
    record(farm, "farm", {"SETEX", "sccache/exp", "100", "v"});
    record(farm, "farm", {"SETEX", "sccache/exp2", "0", "v"});
    record(farm, "farm", {"SETEX", "sccache/exp2", "-1", "v"});
    record(farm, "farm", {"SETEX", "sccache/exp2", "abc", "v"});
    record(farm, "farm", {"SETEX", "sccache/exp2", "100"});
    record(farm, "farm", {"GET", "sccache/exp"});
    record(farm, "farm", {"SET", "sccache/bin", std::string("a\r\n\0b\xff", 6)});
    record(farm, "farm", {"GET", "sccache/bin"});
    record(farm, "farm", {"SET", "sccache/empty", ""});
    record(farm, "farm", {"GET", "sccache/empty"});
    record(farm, "farm", {"STRLEN", "sccache/empty"});
    record(farm, "farm", {"DEL", "sccache/obj1"});
    record(farm, "farm", {"DEL", "sccache/obj1"});
    record(farm, "farm", {"DEL"});
    record(farm, "farm", {"GET", "sccache/obj1"});
    record(farm, "farm", {"GET", "other/key"});
    record(farm, "farm", {"SET", "other/key", "v"});
    record(farm, "farm", {"DEL", "other/key"});
    record(farm, "farm", {"MSET", "sccache/a", "1", "sccache/b", "2"});
    record(farm, "farm", {"MGET", "sccache/a", "sccache/b"});
    record(farm, "farm", {"MULTI"});
    record(farm, "farm", {"EXEC"});
    record(farm, "farm", {"DISCARD"});
    record(farm, "farm", {"WATCH", "sccache/a"});
    record(farm, "farm", {"UNWATCH"});

    out += "## roles\n";
    resp_client reader(port);
    record(reader, "reader", {"AUTH", "reader", "reader-secret"});
    record(reader, "reader", {"GET", "sccache/bin"});
    record(reader, "reader", {"SET", "sccache/r", "v"});
    record(reader, "reader", {"SETEX", "sccache/r", "10", "v"});
    record(reader, "reader", {"DEL", "sccache/bin"});
    record(reader, "reader", {"DBSIZE"});
    resp_client ops(port);
    record(ops, "ops", {"AUTH", "ops", "ops-secret"});
    record(ops, "ops", {"GET", "anything/at/all"});
    record(ops, "ops", {"SET", "ops/key", "v"});
    record(ops, "ops", {"DEL", "ops/key"});

    out += "## RESP3 and RESET\n";
    resp_client v3(port);
    record(v3, "v3", {"HELLO", "3", "AUTH", "farm", "farm-secret", "SETNAME", "three"});
    record(v3, "v3", {"GET", "sccache/none"});
    record(v3, "v3", {"GET", "sccache/bin"});
    record(v3, "v3", {"EXISTS", "sccache/bin"});
    record(v3, "v3", {"CLIENT", "GETNAME"});
    record(v3, "v3", {"PING"});
    record(v3, "v3", {"SELECT", "1"});
    record(v3, "v3", {"COMMAND", "COUNT"});
    record(v3, "v3", {"HELLO"});
    record(v3, "v3", {"HELLO", "2"});
    record(v3, "v3", {"GET", "sccache/none"});
    record(v3, "v3", {"RESET"});
    record(v3, "v3", {"GET", "sccache/none"});
    record(v3, "v3", {"HELLO", "2", "AUTH", "farm", "wrong"});
    record(v3, "v3", {"QUIT"});
    BOOST_CHECK(v3.wait_closed());

    if constexpr (gateway_type::k_string_only_store) {
        // The file was recorded before the gate. The disk-backed cache never
        // passes it and says why instead (Requirement 13.3); every other
        // byte is the same.
        const std::string refusal = escape(std::string(kythira::k_redis_string_only_store_error));
        const std::string gate = escape(std::string(kythira::k_redis_format_gate_error));
        for (auto at = out.find(refusal); at != std::string::npos;
             at = out.find(refusal, at + gate.size())) {
            out.replace(at, refusal.size(), gate);
        }
    }
    kythira::testing::golden::check_golden("resp_replies.txt", out);
}

// ── format level and gate (redis-general-data-types task 2) ─────────────────

namespace {
/// Every local group's gate level from `KYTHIRA.FORMAT STATUS`.
auto gate_levels(resp_client& ops) -> std::vector<std::string> {
    const auto status = ops.call({"KYTHIRA.FORMAT", "STATUS"});
    std::vector<std::string> out;
    for (std::size_t at = status.find("group:"); at != std::string::npos;
         at = status.find("group:", at + 1)) {
        const auto eq = status.find(":gate=", at);
        const auto end = status.find("\r\n", eq);
        out.push_back(status.substr(eq + 6, end - eq - 6));
    }
    return out;
}
}  // namespace

// Requirement 14.3: one node still on an older binary (it reports level 2)
// blocks the gate, and the refusal names it; nothing is gated.
BOOST_AUTO_TEST_CASE(one_old_level_node_blocks_the_format_gate, *boost::unit_test::timeout(120)) {
    cluster c({}, true, {}, [](node_id_t id, redis_gateway_config& cfg) {
        if (id == 3) {
            cfg._reported_format_level = k_redis_base_format_level;
        }
    });
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client ops(c.port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    const auto refused = ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"});
    BOOST_TEST_INFO(refused);
    BOOST_CHECK(refused.rfind("-ERR KYTHIRA.FORMAT cannot reach level 3", 0) == 0);
    BOOST_CHECK(refused.find("3 (level 2)") != std::string::npos);
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.FORMAT", "LEVEL"}),
                      ":" + std::to_string(gateway_type::k_node_format_level) + "\r\n");
    for (node_id_t id = 1; id <= 3; ++id) {
        resp_client each(c.port(id));
        BOOST_REQUIRE_EQUAL(each.auth("ops", "ops-secret"), "+OK\r\n");
        for (const auto& level : gate_levels(each)) {
            BOOST_CHECK_EQUAL(level, "2");
        }
    }
    resp_client old(c.port(3));
    BOOST_REQUIRE_EQUAL(old.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(old.call({"INFO"}).find("\r\nkythira_format_level:2\r\n") != std::string::npos);
}

// With every node at the binary's level, UPGRADE gates every group on every
// replica, from whichever node it is sent to (it proposes through each
// group's leader); repeating it changes nothing. A store that does not read
// the newer formats yet reports level 2 and is always refused.
BOOST_AUTO_TEST_CASE(the_format_gate_reaches_every_group, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto follower = c.a_follower_of(k_sccache_group);
    resp_client ops(c.port(follower));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}).find("(level 2)") !=
                    std::string::npos);
        return;
    }
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    for (node_id_t id = 1; id <= 3; ++id) {
        resp_client each(c.port(id));
        BOOST_REQUIRE_EQUAL(each.auth("ops", "ops-secret"), "+OK\r\n");
        std::vector<std::string> levels;
        for (int i = 0; i < 100; ++i) {
            levels = gate_levels(each);
            if (!levels.empty() &&
                std::ranges::all_of(levels, [](const auto& l) { return l == "3"; })) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        BOOST_CHECK_EQUAL(levels.size(), 2U);
        for (const auto& level : levels) {
            BOOST_CHECK_EQUAL(level, "3");
        }
    }
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    // Plain commands keep working after the gate.
    resp_client farm(c.port(follower));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/after-gate", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"GET", "sccache/after-gate"}), bulk("v"));
}

// KYTHIRA.FORMAT is an admin command; the gate hop is for peers only, and
// levels outside what the binary knows are refused.
BOOST_AUTO_TEST_CASE(kythira_format_is_admin_only, *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client farm(c.port(1));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(farm.call({"KYTHIRA.FORMAT", "STATUS"}).rfind("-NOPERM", 0) == 0);
    BOOST_CHECK(farm.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}).rfind("-NOPERM", 0) == 0);
    resp_client ops(c.port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "GATE", "3", "a"}).rfind("-NOPERM", 0) == 0);
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "5"}).rfind("-ERR", 0) == 0);
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "2"}).rfind("-ERR", 0) == 0);
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "x"}).rfind("-ERR", 0) == 0);
    BOOST_CHECK(ops.call({"KYTHIRA.FORMAT"}).rfind("-ERR wrong number", 0) == 0);
    const auto status = ops.call({"KYTHIRA.FORMAT", "STATUS"});
    BOOST_CHECK(status.find("binary_level:" + std::to_string(k_redis_format_level)) !=
                std::string::npos);
}

// ── tier 1 strings (redis-general-data-types task 3) ────────────────────────

namespace {
/// A cluster with mutable values and the format gate passed.
auto typed_cluster(redis_gateway_config cfg = {}) -> std::unique_ptr<cluster> {
    cfg._immutable_values = false;
    auto c = std::make_unique<cluster>(cfg);
    BOOST_REQUIRE(c->await_all_leaders(std::chrono::seconds{20}));
    resp_client ops(c->port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    return c;
}

/// Raises both shards to the newest level the build has, so imports of the
/// reference files can write their sorted sets. These clusters have no
/// catalog group, which UPGRADE needs from level 4 on, so the peers' gate
/// hop raises each group through a key it owns ("a" below the "m" cut,
/// "z" above), on its leader, and waits for every replica to follow.
void raise_both_groups(cluster& c) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_zset_level) {
        return;
    }
    const auto level = std::to_string(gateway_type::k_node_format_level);
    for (const auto& [group, key] :
         {std::pair<group_id_type, std::string>{1, "a"}, {k_sccache_group, "z"}}) {
        resp_client peer(c.port(c.leader_of(group)));
        BOOST_REQUIRE_EQUAL(peer.auth("kythira-internal", "internal-secret"), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE", level, key}), "+OK\r\n");
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    for (node_id_t n = 1; n <= k_node_count; ++n) {
        resp_client r(c.port(n));
        BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
        for (const std::string key : {"a/z", "z/z"}) {
            while (r.call({"ZCARD", key}) != ":0\r\n" &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds{20});
            }
        }
    }
}
}  // namespace

// Before the gate the new commands answer the gate error; plain SET, GET
// and DEL keep working (Requirement 14.3).
BOOST_AUTO_TEST_CASE(string_commands_wait_for_the_format_gate, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._immutable_values = false;
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client farm(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"INCR", "sccache/n"}),
                      "-ERR this cluster has not enabled typed values yet (KYTHIRA.FORMAT)\r\n");
    BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/k", "v"}), "+OK\r\n");
    resp_client ops(c.port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"INCR", "sccache/n"}), ":1\r\n");
}

// The disk-backed build cache holds only strings: every command that needs
// the typed-values level answers that it needs another store, on the leader
// and through a follower alike, and plain strings keep working
// (Requirement 13.3). Its formats are pinned by state_machines.txt.
BOOST_AUTO_TEST_CASE(the_file_store_refuses_typed_commands, *boost::unit_test::timeout(120)) {
    if constexpr (!gateway_type::k_string_only_store) {
        return;
    }
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const std::string refusal =
        "-ERR this command needs KYTHIRA_CACHE_PERSISTENCE=memory or engine\r\n";
    for (const auto id : {c.leader_of(k_sccache_group), c.a_follower_of(k_sccache_group)}) {
        resp_client farm(c.port(id));
        BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(farm.call({"INCR", "sccache/n"}), refusal);
        BOOST_CHECK_EQUAL(farm.call({"APPEND", "sccache/n", "x"}), refusal);
        BOOST_CHECK_EQUAL(farm.call({"HSET", "sccache/h", "f", "v"}), refusal);
        BOOST_CHECK_EQUAL(farm.call({"SADD", "sccache/s", "m"}), refusal);
        BOOST_CHECK_EQUAL(farm.call({"LPUSH", "sccache/l", "e"}), refusal);
        BOOST_CHECK_EQUAL(farm.call({"HGET", "sccache/h", "f"}), refusal);
    }
    resp_client farm(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/k", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"GET", "sccache/k"}), bulk("v"));
}

// Replies match Redis 7.2 byte for byte, sent to a follower so each write
// is forwarded to its leader and decided in apply().
BOOST_AUTO_TEST_CASE(tier_one_string_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("farm", "farm-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    // INCR family
    BOOST_CHECK_EQUAL(call({"INCR", "sccache/n"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"INCRBY", "sccache/n", "41"}), ":42\r\n");
    BOOST_CHECK_EQUAL(call({"DECR", "sccache/n"}), ":41\r\n");
    BOOST_CHECK_EQUAL(call({"DECRBY", "sccache/n", "-9"}), ":50\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/n"}), bulk("50"));
    BOOST_CHECK_EQUAL(call({"INCRBY", "sccache/n", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/big", "9223372036854775807"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"INCR", "sccache/big"}),
                      "-ERR increment or decrement would overflow\r\n");
    BOOST_CHECK_EQUAL(call({"DECRBY", "sccache/n", "-9223372036854775808"}),
                      "-ERR decrement would overflow\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "abc"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"INCR", "sccache/s"}),
                      "-ERR value is not an integer or out of range\r\n");

    // INCRBYFLOAT in binary128 (D1)
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/f", "10.5"}), bulk("10.5"));
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/f", "0.1"}), bulk("10.6"));
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/f", "-5.0e3"}), bulk("-4989.4"));
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/f", "x"}),
                      "-ERR value is not a valid float\r\n");
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/f", "inf"}),
                      "-ERR increment would produce NaN or Infinity\r\n");
    BOOST_CHECK_EQUAL(call({"INCRBYFLOAT", "sccache/s", "1"}),
                      "-ERR value is not a valid float\r\n");

    // SET options
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "x", "NX"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "x", "XX", "GET"}), bulk("abc"));
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "y", "XX"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "y", "nx", "px", "60000"}), "+OK\r\n");
    const auto pttl = call({"TTL", "sccache/new"});
    BOOST_CHECK(pttl == ":60\r\n" || pttl == ":59\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "z", "KEEPTTL"}), "+OK\r\n");
    const auto kept = call({"TTL", "sccache/new"});
    BOOST_CHECK(kept == ":60\r\n" || kept == ":59\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "z", "NX", "XX"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "z", "EX", "0"}),
                      "-ERR invalid expire time in 'set' command\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/new", "z", "EX", "10", "KEEPTTL"}),
                      "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/gone", "z", "PXAT", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/gone"}), "$-1\r\n");

    // SETNX, GETSET, PSETEX, GETDEL, GETEX
    BOOST_CHECK_EQUAL(call({"SETNX", "sccache/nx", "1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SETNX", "sccache/nx", "2"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"GETSET", "sccache/nx", "3"}), bulk("1"));
    BOOST_CHECK_EQUAL(call({"GETSET", "sccache/fresh", "3"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"PSETEX", "sccache/ps", "100000", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PSETEX", "sccache/ps", "0", "v"}),
                      "-ERR invalid expire time in 'psetex' command\r\n");
    BOOST_CHECK_EQUAL(call({"GETEX", "sccache/ps", "PERSIST"}), bulk("v"));
    BOOST_CHECK_EQUAL(call({"TTL", "sccache/ps"}), ":-1\r\n");
    BOOST_CHECK_EQUAL(call({"GETEX", "sccache/ps", "EX", "100"}), bulk("v"));
    BOOST_CHECK_EQUAL(call({"TTL", "sccache/ps"}), ":100\r\n");
    BOOST_CHECK_EQUAL(call({"GETEX", "sccache/ps", "BOGUS"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"GETDEL", "sccache/ps"}), bulk("v"));
    BOOST_CHECK_EQUAL(call({"GETDEL", "sccache/ps"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"GETEX", "sccache/ps"}), "$-1\r\n");

    // APPEND, SETRANGE, GETRANGE (G2)
    BOOST_CHECK_EQUAL(call({"APPEND", "sccache/a", "Hello"}), ":5\r\n");
    BOOST_CHECK_EQUAL(call({"APPEND", "sccache/a", " World"}), ":11\r\n");
    BOOST_CHECK_EQUAL(call({"SETRANGE", "sccache/a", "6", "Redis"}), ":11\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/a"}), bulk("Hello Redis"));
    BOOST_CHECK_EQUAL(call({"SETRANGE", "sccache/pad", "3", "x"}), ":4\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/pad"}), bulk(std::string("\0\0\0x", 4)));
    BOOST_CHECK_EQUAL(call({"SETRANGE", "sccache/pad", "-1", "x"}),
                      "-ERR offset is out of range\r\n");
    BOOST_CHECK_EQUAL(call({"SETRANGE", "sccache/none", "5", ""}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"GETRANGE", "sccache/a", "0", "-100"}), bulk("H"));
    BOOST_CHECK_EQUAL(call({"GETRANGE", "sccache/a", "-3", "-5"}), bulk(""));
    BOOST_CHECK_EQUAL(call({"GETRANGE", "sccache/a", "-5", "-1"}), bulk("Redis"));

    // TYPE, TOUCH, OBJECT ENCODING, UNLINK
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/a"}), "+string\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/missing"}), "+none\r\n");
    BOOST_CHECK_EQUAL(call({"TOUCH", "sccache/a", "sccache/missing"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/n"}), bulk("int"));
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/a"}), bulk("embstr"));
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/missing"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"UNLINK", "sccache/a"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"UNLINK", "sccache/a"}), ":0\r\n");

    // RESP3 renders the same replies with its own null.
    BOOST_REQUIRE(call({"HELLO", "3"}).starts_with('%'));
    BOOST_CHECK_EQUAL(call({"GETDEL", "sccache/a"}), "_\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/nx", "4", "GET"}), bulk("3"));
}

// The immutable-value rule (D11) holds for the new commands: creating a key
// works, changing a live value is refused and counted.
BOOST_AUTO_TEST_CASE(immutable_values_refuse_string_mutations, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    cluster c;  // _immutable_values on, as by default
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client ops(c.port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    resp_client r(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"INCR", "sccache/n"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"INCR", "sccache/n"}), "-ERR value conflict for an existing key\r\n");
    BOOST_CHECK_EQUAL(r.call({"APPEND", "sccache/n", "x"}),
                      "-ERR value conflict for an existing key\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/n", "1", "XX", "GET"}), bulk("1"));
    // Requirement 5.2: the deadline and the key itself are protected too.
    BOOST_CHECK_EQUAL(r.call({"EXPIRE", "sccache/n", "100"}),
                      "-ERR value conflict for an existing key\r\n");
    BOOST_CHECK_EQUAL(r.call({"GETDEL", "sccache/n"}),
                      "-ERR value conflict for an existing key\r\n");
    BOOST_CHECK_EQUAL(r.call({"DEL", "sccache/n"}), ":1\r\n");
    BOOST_CHECK_GE(c.gateway(c.leader_of(k_sccache_group)).stats()._value_conflicts.load(), 2U);

    // A user's mutable prefix may change, through exec records and plain SET.
    resp_client m(c.port(c.a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(m.auth("counter", "counter-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(m.call({"INCR", "sccache/counters/a"}), ":1\r\n");
    BOOST_CHECK_EQUAL(m.call({"INCR", "sccache/counters/a"}), ":2\r\n");
    BOOST_CHECK_EQUAL(m.call({"SET", "sccache/counters/a", "7"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(m.call({"EXPIRE", "sccache/counters/a", "100"}), ":1\r\n");
    BOOST_CHECK_EQUAL(m.call({"GETDEL", "sccache/counters/a"}), bulk("7"));
    BOOST_CHECK_EQUAL(m.call({"SET", "sccache/plain", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(m.call({"SET", "sccache/plain", "2"}),
                      "-ERR value conflict for an existing key\r\n");
    // The same prefix is not mutable for a user without it.
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/counters/b", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"INCR", "sccache/counters/b"}),
                      "-ERR value conflict for an existing key\r\n");
}

// Task 6: multi-key commands. Keys in one group make one record; this
// build has no transactions, so keys in two groups answer -CROSSSLOT and
// change nothing (Requirement 6.3). Sent to a follower: the record hops.
BOOST_AUTO_TEST_CASE(multi_key_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string crossslot = "-CROSSSLOT Keys in request don't hash to the same slot\r\n";

    BOOST_CHECK_EQUAL(call({"MSETNX", "sccache/a", "1", "sccache/b", "2"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"MSETNX", "sccache/b", "x", "sccache/c", "3"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/a", "sccache/b", "sccache/c", "a/x"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/t", "v", "PX", "100000"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "sccache/t", "sccache/u"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/u"}), bulk("v"));
    BOOST_CHECK(call({"PTTL", "sccache/u"}) != ":-1\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "sccache/t", "sccache/u"}), "-ERR no such key\r\n");
    BOOST_CHECK_EQUAL(call({"RENAMENX", "sccache/u", "sccache/a"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"COPY", "sccache/u", "sccache/a"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"COPY", "sccache/u", "sccache/a", "DB", "0", "REPLACE"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"COPY", "sccache/u", "sccache/a", "DB", "1"}),
                      "-ERR DB index is out of range\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/a"}), bulk("v"));
    BOOST_CHECK_EQUAL(call({"DEL", "sccache/a", "sccache/b", "sccache/zz"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"UNLINK", "sccache/u", "sccache/a"}), ":1\r\n");

    // Across the "m" cut: refused, nothing changed.
    BOOST_CHECK_EQUAL(call({"SET", "a/x", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "a/x", "sccache/x"}), crossslot);
    BOOST_CHECK_EQUAL(call({"MSETNX", "a/y", "1", "sccache/y", "2"}), crossslot);
    BOOST_CHECK_EQUAL(call({"DEL", "a/x", "sccache/c"}), crossslot);
    BOOST_CHECK_EQUAL(call({"GET", "a/x"}), bulk("1"));
    BOOST_CHECK_EQUAL(call({"EXISTS", "a/y", "sccache/y", "sccache/x"}), ":0\r\n");
    BOOST_CHECK(call({"MSETNX", "a", "1", "b"}).starts_with("-ERR wrong number of arguments"));
}

// Task 7: hashes end to end, from a follower (writes go to the leader as
// exec records, reads are forwarded), with type errors both ways, the
// collection limits and RESP2/RESP3 shapes.
BOOST_AUTO_TEST_CASE(hash_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._max_collection_elements = 3;
    auto c = typed_cluster(cfg);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    BOOST_CHECK_EQUAL(call({"HSET", "sccache/h", "b", "2", "a", "1"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"HSETNX", "sccache/h", "a", "x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"HMSET", "sccache/h", "a", "one"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HGET", "sccache/h", "a"}), bulk("one"));
    BOOST_CHECK_EQUAL(call({"HMGET", "sccache/h", "a", "zz"}), "*2\r\n$3\r\none\r\n$-1\r\n");
    BOOST_CHECK_EQUAL(call({"HLEN", "sccache/h"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"HEXISTS", "sccache/h", "b"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"HSTRLEN", "sccache/h", "a"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"HKEYS", "sccache/h"}), "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
    BOOST_CHECK_EQUAL(call({"HVALS", "sccache/h"}), "*2\r\n$3\r\none\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"HGETALL", "sccache/h"}),
                      "*4\r\n$1\r\na\r\n$3\r\none\r\n$1\r\nb\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"HINCRBY", "sccache/h", "n", "5"}), ":5\r\n");
    BOOST_CHECK_EQUAL(call({"HINCRBY", "sccache/h", "n", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"HINCRBYFLOAT", "sccache/h", "n", "0.5"}), bulk("5.5"));
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/h"}), "+hash\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/h"}), bulk("listpack"));
    // The element limit is the record's: a fourth field is refused.
    BOOST_CHECK_EQUAL(call({"HSET", "sccache/h", "d", "4"}),
                      "-ERR collection exceeds the configured maximum of 3 elements\r\n");
    // HRANDFIELD picks on the serving node; every pick is a field.
    const auto pick = call({"HRANDFIELD", "sccache/h"});
    BOOST_CHECK(pick == bulk("a") || pick == bulk("b") || pick == bulk("n"));
    BOOST_CHECK(call({"HRANDFIELD", "sccache/h", "5"}).starts_with("*3\r\n"));
    BOOST_CHECK(call({"HRANDFIELD", "sccache/h", "-5", "withvalues"}).starts_with("*10\r\n"));
    BOOST_CHECK_EQUAL(call({"HRANDFIELD", "sccache/h", "1", "VALUES"}), "-ERR syntax error\r\n");

    // Type errors both ways change nothing.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HSET", "sccache/s", "f", "v"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"HGET", "sccache/s", "f"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"GET", "sccache/h"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"STRLEN", "sccache/h"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"INCR", "sccache/h"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"APPEND", "sccache/h", "x"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"GET", "sccache/s"}), bulk("v"));

    // Deadlines, renames and deletes keep or drop the whole hash.
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/h", "1000"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"HDEL", "sccache/h", "n"}), ":1\r\n");
    BOOST_CHECK(call({"PTTL", "sccache/h"}) != ":-1\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "sccache/h", "sccache/h2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HGET", "sccache/h2", "b"}), bulk("2"));
    BOOST_CHECK_EQUAL(call({"HDEL", "sccache/h2", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/h2"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"HGETALL", "sccache/h2"}), "*0\r\n");
    BOOST_CHECK_EQUAL(call({"HGET", "sccache/h2", "a"}), "$-1\r\n");

    // A collection does not cross groups until task 11.
    BOOST_CHECK_EQUAL(call({"HSET", "a/h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "a/h", "sccache/x"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");

    // RESP3: HGETALL is a map; HRANDFIELD WITHVALUES gives pairs.
    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"HGETALL", "a/h"}), "%1\r\n$1\r\nf\r\n$1\r\nv\r\n");
    BOOST_CHECK_EQUAL(call({"HRANDFIELD", "a/h", "1", "WITHVALUES"}),
                      "*1\r\n*2\r\n$1\r\nf\r\n$1\r\nv\r\n");
    // Task 12: a small hash comes back whole.
    BOOST_CHECK_EQUAL(call({"HSCAN", "a/h", "0"}), "*2\r\n$1\r\n0\r\n*2\r\n$1\r\nf\r\n$1\r\nv\r\n");
}

// Task 8: sets end to end from a follower: SPOP picked by the serving
// side and removed in apply(), multi-key writes in one group, the algebra
// across groups read key by key.
BOOST_AUTO_TEST_CASE(set_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string crossslot = "-CROSSSLOT Keys in request don't hash to the same slot\r\n";

    BOOST_CHECK_EQUAL(call({"SADD", "sccache/x", "b", "a", "c"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/y", "c", "d"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"SMEMBERS", "sccache/x"}), "*3\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n");
    BOOST_CHECK_EQUAL(call({"SCARD", "sccache/x"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"SISMEMBER", "sccache/x", "a"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SMISMEMBER", "sccache/x", "a", "z"}), "*2\r\n:1\r\n:0\r\n");
    BOOST_CHECK_EQUAL(call({"SINTER", "sccache/x", "sccache/y"}), "*1\r\n$1\r\nc\r\n");
    BOOST_CHECK_EQUAL(call({"SINTERCARD", "2", "sccache/x", "sccache/y", "LIMIT", "5"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SDIFF", "sccache/x", "sccache/y"}), "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
    BOOST_CHECK_EQUAL(call({"SUNIONSTORE", "sccache/u", "sccache/x", "sccache/y"}), ":4\r\n");
    BOOST_CHECK_EQUAL(call({"SMOVE", "sccache/u", "sccache/v", "d"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SMEMBERS", "sccache/v"}), "*1\r\n$1\r\nd\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/v"}), "+set\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/v"}), bulk("listpack"));

    // SPOP: every pop is a member that was there, and they run out.
    std::set<std::string> popped;
    for (int i = 0; i < 3; ++i) {
        const auto reply = call({"SPOP", "sccache/x"});
        BOOST_REQUIRE(reply.starts_with("$1\r\n"));
        popped.insert(reply.substr(4, 1));
    }
    BOOST_CHECK((popped == std::set<std::string>{"a", "b", "c"}));
    BOOST_CHECK_EQUAL(call({"SPOP", "sccache/x"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"SPOP", "sccache/y", "5"}).substr(0, 4), "*2\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/y"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"SPOP", "sccache/y", "-1"}),
                      "-ERR value is out of range, must be positive\r\n");

    // Type errors and groups.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/s", "m"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"SINTER", "sccache/u", "sccache/s"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "a/z", "c", "q"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"SINTER", "a/z", "sccache/u"}), "*1\r\n$1\r\nc\r\n");
    BOOST_CHECK_EQUAL(call({"SMOVE", "a/z", "sccache/u", "q"}), crossslot);
    BOOST_CHECK_EQUAL(call({"SUNIONSTORE", "a/w", "a/z", "sccache/u"}), crossslot);

    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"SMEMBERS", "a/z"}), "~2\r\n$1\r\nc\r\n$1\r\nq\r\n");
    BOOST_CHECK_EQUAL(call({"SMEMBERS", "sccache/v"}), "~1\r\n$1\r\nd\r\n");
    BOOST_CHECK_EQUAL(call({"SDIFF", "a/z", "sccache/u"}), "~1\r\n$1\r\nq\r\n");
}

// Task 37: sorted sets end to end from a follower, at format level 8:
// Redis 7.4's replies byte for byte in RESP2 and RESP3, its argument
// errors before the type check, and the format refusal below level 8.
BOOST_AUTO_TEST_CASE(sorted_set_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_zset_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "1", "a"}),
                      "-ERR this cluster has not enabled typed values yet (KYTHIRA.FORMAT)\r\n");
    // This cluster has no catalog group, so the gate is raised on the key's
    // group alone, as replicate_in_keeps_a_write_the_cluster_cannot_take_yet
    // does.
    resp_client peer(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(peer.auth("kythira-internal", "internal-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE",
                                   std::to_string(kythira::k_redis_zset_level), "sccache/z"}),
                        "+OK\r\n");
    // The follower's replica applies the gate a moment later.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (call({"ZCARD", "sccache/z"}) != ":0\r\n" &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";
    const std::string not_float = "-ERR value is not a valid float\r\n";

    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "1", "a", "2.5", "b", "3", "c"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "XX", "CH", "INCR", "1", "a"}), "$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "NX", "GT", "1", "a"}),
                      "-ERR GT, LT, and/or NX options at the same time are not compatible\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "NX", "XX", "1", "a"}),
                      "-ERR XX and NX options at the same time are not compatible\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "INCR", "1", "a", "2", "b"}),
                      "-ERR INCR option supports a single increment-element pair\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "1", "a", "2"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "nan", "a"}), not_float);
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/z", "FOO", "1", "a"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"ZINCRBY", "sccache/z", "x", "a"}), not_float);
    BOOST_CHECK_EQUAL(call({"ZSCORE", "sccache/z", "b"}), "$3\r\n2.5\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/z", "0", "-1", "WITHSCORES"}),
                      "*6\r\n$1\r\na\r\n$1\r\n2\r\n$1\r\nb\r\n$3\r\n2.5\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANK", "sccache/z", "b", "WITHSCORE"}), "*2\r\n:1\r\n$3\r\n2.5\r\n");
    BOOST_CHECK_EQUAL(call({"ZPOPMIN", "sccache/z"}), "*2\r\n$1\r\na\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(
        call({"ZRANGEBYSCORE", "sccache/z", "-inf", "+inf", "WITHSCORES", "LIMIT", "0", "1"}),
        "*2\r\n$1\r\nb\r\n$3\r\n2.5\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/z"}), "+zset\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/z"}), bulk("listpack"));

    // Argument errors come before the type check, as in Redis.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/s", "x", "a"}), not_float);
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/s", "1", "a"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/s", "0", "-1"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/s", "0", "-1", "BYLEX"}),
                      "-ERR min or max not valid string range item\r\n");
    BOOST_CHECK_EQUAL(call({"ZCARD", "sccache/none"}), ":0\r\n");
    BOOST_CHECK(call({"ZRANDMEMBER", "sccache/z", "-3", "WITHSCORES"}).starts_with("*6\r\n"));

    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"ZSCORE", "sccache/z", "b"}), ",2.5\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/z", "0", "-1", "WITHSCORES"}),
                      "*2\r\n*2\r\n$1\r\nb\r\n,2.5\r\n*2\r\n$1\r\nc\r\n,3\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANK", "sccache/z", "c", "WITHSCORE"}), "*2\r\n:1\r\n,3\r\n");
    BOOST_CHECK_EQUAL(call({"ZMSCORE", "sccache/z", "c", "nope"}), "*2\r\n,3\r\n_\r\n");
    BOOST_CHECK_EQUAL(call({"ZPOPMIN", "sccache/z"}), "*2\r\n$1\r\nb\r\n,2.5\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/y", "1", "a", "2", "b", "3", "c"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"ZPOPMAX", "sccache/y", "2"}),
                      "*2\r\n*2\r\n$1\r\nc\r\n,3\r\n*2\r\n$1\r\nb\r\n,2\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/y", "INCR", "2.5", "a"}), ",3.5\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/y", "NX", "INCR", "2.5", "a"}), "_\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANDMEMBER", "sccache/y", "1", "WITHSCORES"}),
                      "*1\r\n*2\r\n$1\r\na\r\n,3.5\r\n");
}

// Task 37, second part: the multi-key sorted-set commands from a follower
// with Redis 7.4's bytes. Reads cross groups key by key; stores and ZMPOP
// over two groups answer -CROSSSLOT here (no transactions in this build;
// redis_gateway_txn_test covers them with transactions).
BOOST_AUTO_TEST_CASE(sorted_set_multi_key_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_zset_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string crossslot = "-CROSSSLOT Keys in request don't hash to the same slot\r\n";

    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/a", "1", "x", "2", "y", "3", "z"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "sccache/b", "4", "y", "5", "z", "6", "w"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/s", "y", "q"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"ZUNIONSTORE", "sccache/d", "2", "sccache/a", "sccache/b"}), ":4\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/d", "0", "-1", "WITHSCORES"}),
                      "*8\r\n$1\r\nx\r\n$1\r\n1\r\n$1\r\nw\r\n$1\r\n6\r\n$1\r\ny\r\n$1\r\n6\r\n$"
                      "1\r\nz\r\n$1\r\n8\r\n");
    BOOST_CHECK_EQUAL(call({"ZINTERSTORE", "sccache/d", "3", "sccache/a", "sccache/b", "sccache/s",
                            "WEIGHTS", "1", "1", "2"}),
                      ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/d", "0", "-1", "WITHSCORES"}),
                      "*2\r\n$1\r\ny\r\n$1\r\n8\r\n");
    BOOST_CHECK_EQUAL(call({"ZDIFFSTORE", "sccache/d", "2", "sccache/a", "sccache/b"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGESTORE", "sccache/r", "sccache/b", "(4", "+inf", "BYSCORE"}),
                      ":2\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/r", "0", "-1", "WITHSCORES"}),
                      "*4\r\n$1\r\nz\r\n$1\r\n5\r\n$1\r\nw\r\n$1\r\n6\r\n");
    BOOST_CHECK_EQUAL(call({"ZADD", "a/k", "10", "x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "a/t", "q"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZUNION", "2", "sccache/a", "a/k", "WITHSCORES"}),
                      "*6\r\n$1\r\ny\r\n$1\r\n2\r\n$1\r\nz\r\n$1\r\n3\r\n$1\r\nx\r\n$2\r\n11\r\n");
    BOOST_CHECK_EQUAL(call({"ZINTER", "2", "sccache/a", "a/k"}), "*1\r\n$1\r\nx\r\n");
    BOOST_CHECK_EQUAL(call({"ZINTERCARD", "2", "sccache/a", "a/k"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZDIFF", "2", "sccache/a", "a/k", "WITHSCORES"}),
                      "*4\r\n$1\r\ny\r\n$1\r\n2\r\n$1\r\nz\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"ZUNION", "2", "sccache/s", "a/t", "WITHSCORES"}),
                      "*4\r\n$1\r\ny\r\n$1\r\n1\r\n$1\r\nq\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"ZSCAN", "sccache/b", "0"}),
                      "*2\r\n$1\r\n0\r\n*6\r\n$1\r\ny\r\n$1\r\n4\r\n$1\r\nz\r\n$1\r\n5\r\n$"
                      "1\r\nw\r\n$1\r\n6\r\n");
    BOOST_CHECK_EQUAL(call({"ZSCAN", "sccache/b", "0", "MATCH", "[yz]"}),
                      "*2\r\n$1\r\n0\r\n*4\r\n$1\r\ny\r\n$1\r\n4\r\n$1\r\nz\r\n$1\r\n5\r\n");
    BOOST_CHECK_EQUAL(call({"ZSCAN", "sccache/b", "x"}), "-ERR invalid cursor\r\n");
    BOOST_CHECK_EQUAL(
        call({"ZMPOP", "2", "sccache/none", "sccache/a", "MIN", "COUNT", "2"}),
        "*2\r\n$9\r\nsccache/a\r\n*2\r\n*2\r\n$1\r\nx\r\n$1\r\n1\r\n*2\r\n$1\r\ny\r\n$1\r\n2\r\n");
    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"ZUNION", "2", "sccache/b", "a/k", "WITHSCORES"}),
                      "*4\r\n*2\r\n$1\r\ny\r\n,4\r\n*2\r\n$1\r\nz\r\n,5\r\n*2\r\n$1\r\nw\r\n,6\r\n*"
                      "2\r\n$1\r\nx\r\n,10\r\n");
    BOOST_CHECK_EQUAL(call({"ZMPOP", "1", "sccache/b", "MAX"}),
                      "*2\r\n$9\r\nsccache/b\r\n*1\r\n*2\r\n$1\r\nw\r\n,6\r\n");
    BOOST_CHECK_EQUAL(call({"ZMPOP", "1", "sccache/none", "MIN"}), "_\r\n");
    BOOST_CHECK_EQUAL(call({"ZSCAN", "sccache/b", "0"}),
                      "*2\r\n$1\r\n0\r\n*4\r\n$1\r\ny\r\n$1\r\n4\r\n$1\r\nz\r\n$1\r\n5\r\n");
    BOOST_CHECK_EQUAL(call({"ZINTERCARD", "1", "sccache/b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGESTORE", "sccache/r2", "sccache/b", "0", "0"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZUNIONSTORE", "a/w", "2", "a/k", "sccache/b"}), crossslot);
    BOOST_CHECK_EQUAL(call({"ZMPOP", "2", "a/k", "sccache/b", "MIN"}), crossslot);
    BOOST_CHECK_EQUAL(call({"ZRANGESTORE", "a/w", "sccache/b", "0", "-1"}), crossslot);

    // A set too big for a listpack is walked in score order, a page at a
    // time, every member once.
    std::vector<std::string> zadd{"ZADD", "sccache/big"};
    for (int i = 0; i < 300; ++i) {
        zadd.push_back(std::to_string(i % 7));
        zadd.push_back("m" + std::to_string(i));
    }
    BOOST_CHECK_EQUAL(call(zadd), ":300\r\n");
    BOOST_CHECK_EQUAL(call({"HELLO", "2"}).substr(0, 1), "*");
    std::set<std::string> seen;
    std::string cursor = "0";
    for (int page = 0; page < 100; ++page) {
        auto tree =
            kythira::parse_resp2_reply(call({"ZSCAN", "sccache/big", cursor, "COUNT", "50"}));
        BOOST_REQUIRE(tree && tree->_elements.size() == 2);
        cursor = tree->_elements[0]._text;
        const auto& items = tree->_elements[1]._elements;
        for (std::size_t i = 0; i + 1 < items.size(); i += 2) {
            BOOST_CHECK(seen.insert(items[i]._text).second);
        }
        if (cursor == "0") {
            break;
        }
    }
    BOOST_CHECK_EQUAL(cursor, "0");
    BOOST_CHECK_EQUAL(seen.size(), 300U);
}

// Task 38: geo commands from a follower, with Redis 7.4's bytes. Reads
// and searches run on the front end (deviation D12); a store is proposed
// as the members it found. The source and destination may sit on
// different groups, since only the destination is written; cluster mode
// (off here) answers -CROSSSLOT for that, as Redis would.
BOOST_AUTO_TEST_CASE(geo_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_zset_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "13.361389", "38.115556", "Palermo", "15.087269",
                            "37.502669", "Catania"}),
                      ":2\r\n");
    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "13.583333", "37.316667", "Agrigento"}),
                      ":1\r\n");
    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "XX", "CH", "15.087269", "37.502669", "Catania",
                            "1", "1", "new"}),
                      ":0\r\n");
    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "200", "10", "x"}),
                      "-ERR invalid longitude,latitude pair 200.000000,10.000000\r\n");
    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "NX", "XX", "10", "10", "x"}),
                      "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"GEOADD", "sccache/g", "10", "10"}),
                      "-ERR wrong number of arguments for 'geoadd' command\r\n");
    // A geo set is a sorted set.
    BOOST_CHECK_EQUAL(call({"ZSCORE", "sccache/g", "Palermo"}), "$16\r\n3479099956230698\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/g"}), "+zset\r\n");
    BOOST_CHECK_EQUAL(call({"GEODIST", "sccache/g", "Palermo", "Catania", "km"}),
                      "$8\r\n166.2742\r\n");
    BOOST_CHECK_EQUAL(call({"GEODIST", "sccache/g", "Palermo", "Nope"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"GEOHASH", "sccache/g", "Palermo", "Nope"}),
                      "*2\r\n$11\r\nsqc8b49rny0\r\n$-1\r\n");
    BOOST_CHECK_EQUAL(call({"GEOPOS", "sccache/g", "Palermo"}),
                      "*1\r\n*2\r\n$20\r\n13.36138933897018433\r\n$20\r\n38.11555639549629859\r\n");
    BOOST_CHECK_EQUAL(call({"GEORADIUS", "sccache/g", "15", "37", "200", "km", "ASC"}),
                      "*3\r\n$7\r\nCatania\r\n$9\r\nAgrigento\r\n$7\r\nPalermo\r\n");
    BOOST_CHECK_EQUAL(
        call({"GEOSEARCH", "sccache/g", "FROMMEMBER", "Palermo", "BYRADIUS", "100", "km",
              "WITHDIST"}),
        "*2\r\n*2\r\n$9\r\nAgrigento\r\n$7\r\n90.9778\r\n*2\r\n$7\r\nPalermo\r\n$6\r\n"
        "0.0000\r\n");
    BOOST_CHECK_EQUAL(call({"GEOSEARCH", "sccache/none", "FROMMEMBER", "x", "BYRADIUS", "1", "km"}),
                      "*0\r\n");

    // Stores: on the same group and on the other one.
    BOOST_CHECK_EQUAL(call({"GEOSEARCHSTORE", "sccache/d", "sccache/g", "FROMLONLAT", "15", "37",
                            "BYBOX", "400", "400", "km", "STOREDIST"}),
                      ":3\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "sccache/d", "0", "-1", "WITHSCORES"}),
                      "*6\r\n$7\r\nCatania\r\n$16\r\n56.4412578701582\r\n$9\r\nAgrigento\r\n$18\r\n"
                      "130.42348706714702\r\n$7\r\nPalermo\r\n$18\r\n190.44242984775784\r\n");
    BOOST_CHECK_EQUAL(
        call({"GEORADIUS", "sccache/g", "15", "37", "200", "km", "COUNT", "1", "STORE", "a/d"}),
        ":1\r\n");
    BOOST_CHECK_EQUAL(call({"ZRANGE", "a/d", "0", "-1", "WITHSCORES"}),
                      "*2\r\n$7\r\nCatania\r\n$16\r\n3479447370796909\r\n");
    BOOST_CHECK_EQUAL(call({"GEOSEARCHSTORE", "sccache/d", "sccache/g", "FROMLONLAT", "0", "0",
                            "BYRADIUS", "1", "m"}),
                      ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/d"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"GEORADIUS_RO", "sccache/g", "15", "37", "200", "km", "STORE", "x"}),
                      "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"COMMAND", "GETKEYS", "GEORADIUS", "sccache/g", "15", "37", "200", "km",
                            "STORE", "a/d"}),
                      "*2\r\n$9\r\nsccache/g\r\n$3\r\na/d\r\n");

    // The type check comes before the arguments; GEODIST's unit before both.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/set", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(
        call({"GEOSEARCH", "sccache/s", "FROMLONLAT", "1", "1", "BYRADIUS", "x", "km"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"GEOPOS", "sccache/set", "v"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"GEODIST", "sccache/s", "a", "b", "xx"}),
                      "-ERR unsupported unit provided. please use M, KM, FT, MI\r\n");

    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"GEOPOS", "sccache/g", "Palermo", "Nope"}),
                      "*2\r\n*2\r\n,13.36138933897018433\r\n,38.11555639549629859\r\n_\r\n");
    BOOST_CHECK_EQUAL(call({"GEOSEARCH", "sccache/g", "FROMLONLAT", "15", "37", "BYRADIUS", "60",
                            "km", "WITHCOORD"}),
                      "*1\r\n*2\r\n$7\r\nCatania\r\n*2\r\n,15.08726745843887329\r\n,"
                      "37.50266842333162032\r\n");
}

// Task 41: the bit commands from a follower, with Redis 7.4.12's bytes.
// This cluster has no transactions, so a BITOP across both groups answers
// CROSSSLOT (redis_gateway_txn_test runs one as a transaction).
BOOST_AUTO_TEST_CASE(bit_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_bits_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    BOOST_CHECK_EQUAL(call({"SETBIT", "sccache/b", "7", "1"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"SETBIT", "sccache/b", "7", "1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"SETBIT", "sccache/b", "100", "1"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"GETBIT", "sccache/b", "100"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"GETBIT", "sccache/b", "1000"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"STRLEN", "sccache/b"}), ":13\r\n");
    BOOST_CHECK_EQUAL(call({"BITCOUNT", "sccache/b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"BITCOUNT", "sccache/b", "0", "0"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"BITCOUNT", "sccache/b", "5", "100", "BIT"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"BITPOS", "sccache/b", "1"}), ":7\r\n");
    BOOST_CHECK_EQUAL(call({"BITPOS", "sccache/b", "0", "1"}), ":8\r\n");
    BOOST_CHECK_EQUAL(call({"BITPOS", "sccache/b", "1", "8", "-1", "BIT"}), ":100\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/o", "abc"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "XOR", "sccache/x", "sccache/b", "sccache/o"}), ":13\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/x"}),
                      std::string("$13\r\n`bc") + std::string(9, '\0') + "\x08\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "not", "sccache/n", "sccache/b"}), ":13\r\n");
    BOOST_CHECK_EQUAL(call({"STRLEN", "sccache/n"}), ":13\r\n");
    BOOST_CHECK(call({"BITOP", "OR", "sccache/n", "a/o"}).starts_with("-CROSSSLOT"));
    BOOST_CHECK_EQUAL(call({"BITOP", "AND", "sccache/x", "sccache/nothing"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/x"}), ":0\r\n");

    // Arguments are checked before the key's type, in Redis's order.
    BOOST_CHECK_EQUAL(call({"SETBIT", "sccache/b", "-1", "1"}),
                      "-ERR bit offset is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"SETBIT", "sccache/b", "1", "2"}),
                      "-ERR bit is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "NOT", "sccache/x", "sccache/a", "sccache/b"}),
                      "-ERR BITOP NOT must be called with a single source key.\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "NAND", "sccache/x", "sccache/a"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/set", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"GETBIT", "sccache/set", "0"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"GETBIT", "sccache/set", "x"}),
                      "-ERR bit offset is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "OR", "sccache/x", "sccache/set"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"BITCOUNT", "sccache/b", "1"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"BITOP", "OR", "sccache/x"}),
                      "-ERR wrong number of arguments for 'bitop' command\r\n");
    BOOST_CHECK_EQUAL(call({"COMMAND", "GETKEYS", "BITOP", "OR", "sccache/x", "a/o"}),
                      "*2\r\n$9\r\nsccache/x\r\n$3\r\na/o\r\n");

    // BITFIELD and BITFIELD_RO, overflow rules included.
    BOOST_CHECK_EQUAL(
        call({"BITFIELD", "sccache/f", "SET", "u8",     "0",   "200", "INCRBY", "u8",       "0",
              "100",      "OVERFLOW",  "SAT", "INCRBY", "u8",  "0",   "100",    "OVERFLOW", "FAIL",
              "INCRBY",   "i8",        "#1",  "200",    "GET", "u16", "0"}),
        "*5\r\n:0\r\n:44\r\n:144\r\n$-1\r\n:36864\r\n");
    BOOST_CHECK_EQUAL(call({"BITFIELD_RO", "sccache/f", "GET", "u8", "0", "GET", "i4", "#3"}),
                      "*2\r\n:144\r\n:0\r\n");
    BOOST_CHECK_EQUAL(call({"BITFIELD_RO", "sccache/f", "SET", "u8", "0", "1"}),
                      "-ERR BITFIELD_RO only supports the GET subcommand\r\n");
    BOOST_CHECK_EQUAL(call({"BITFIELD", "sccache/f", "GET", "u64", "0"}),
                      "-ERR Invalid bitfield type. Use something like i16 u8. Note that u64 is "
                      "not supported but i64 is.\r\n");
    BOOST_CHECK_EQUAL(call({"BITFIELD", "sccache/none", "GET", "u8", "0"}), "*1\r\n:0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/none"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"BITFIELD", "sccache/set", "GET", "u8", "0"}), wrongtype);
    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(
        call({"BITFIELD", "sccache/f", "OVERFLOW", "FAIL", "INCRBY", "u8", "0", "200"}),
        "*1\r\n_\r\n");
}

// Task 41: HyperLogLog from a follower, with Redis 7.4's answers. PFCOUNT
// reads each key where it lives, so it spans groups; PFMERGE writes, so
// across groups it needs a transaction (CROSSSLOT here).
BOOST_AUTO_TEST_CASE(hyperloglog_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_bits_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string not_hll = "-WRONGTYPE Key is not a valid HyperLogLog string value.\r\n";

    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/h", "a", "b", "c"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/h", "a"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/h"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/h"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"STRLEN", "sccache/h"}), ":27\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/g", "c", "d", "e", "f"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/h", "sccache/g"}), ":6\r\n");
    BOOST_CHECK_EQUAL(call({"PFMERGE", "sccache/m", "sccache/h", "sccache/g"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/m"}), ":6\r\n");
    BOOST_CHECK_EQUAL(call({"STRLEN", "sccache/m"}), ":36\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/e"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/e", "sccache/none"}), ":0\r\n");
    // The other group's key is read from its own node.
    BOOST_CHECK_EQUAL(call({"PFADD", "a/h", "z"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/h", "a/h"}), ":4\r\n");
    BOOST_CHECK(call({"PFMERGE", "sccache/m", "a/h"}).starts_with("-CROSSSLOT"));

    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "plain"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD", "sccache/s", "x"}), not_hll);
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/h", "sccache/s"}), not_hll);
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/set", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/set"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"PFMERGE", "sccache/m", "sccache/set"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"PFADD"}), "-ERR wrong number of arguments for 'pfadd' command\r\n");
    // A damaged sketch: no registers, its cache stale.
    BOOST_CHECK_EQUAL(
        call({"SET", "sccache/d", std::string("HYLL\x01", 5) + std::string(10, '\0') + "\x80"}),
        "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PFCOUNT", "sccache/d"}),
                      "-INVALIDOBJ Corrupted HLL object detected\r\n");
}

// Task 42: LCS and SUBSTR from a follower, with Redis 7.4's replies; LCS
// reads each key where it is, so the two may sit on different groups.
BOOST_AUTO_TEST_CASE(lcs_and_substr, *boost::unit_test::timeout(180)) {
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    BOOST_CHECK_EQUAL(call({"SET", "sccache/l1", "ohmytext"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "a/l2", "mynewtext"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/l1", "a/l2"}), "$6\r\nmytext\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/l1", "a/l2", "LEN"}), ":6\r\n");
    BOOST_CHECK_EQUAL(
        call({"LCS", "sccache/l1", "a/l2", "IDX", "MINMATCHLEN", "4", "WITHMATCHLEN"}),
        "*4\r\n$7\r\nmatches\r\n*1\r\n*3\r\n*2\r\n:4\r\n:7\r\n*2\r\n:5\r\n:8\r\n:4\r\n"
        "$3\r\nlen\r\n:6\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/none", "a/l2"}), "$0\r\n\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/l1", "a/l2", "LEN", "IDX"}),
                      "-ERR If you want both the length and indexes, please just use IDX.\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "a/set", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/l1", "a/set"}),
                      "-ERR The specified keys must contain string values\r\n");
    BOOST_CHECK_EQUAL(call({"LCS", "sccache/l1"}),
                      "-ERR wrong number of arguments for 'lcs' command\r\n");

    BOOST_CHECK_EQUAL(call({"SUBSTR", "sccache/l1", "2", "-1"}), "$6\r\nmytext\r\n");
    BOOST_CHECK_EQUAL(call({"SUBSTR", "a/l2", "0", "1"}), "$2\r\nmy\r\n");
    BOOST_CHECK_EQUAL(call({"SUBSTR", "a/set", "0", "1"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"SUBSTR", "a/l2", "x", "1"}),
                      "-ERR value is not an integer or out of range\r\n");
}

// Task 42: SORT and SORT_RO from a follower. The weights and hashes a
// pattern names sit on the sorted key's group; a pattern that reaches the
// other group ("a/...") needs transactions, which this cluster lacks, so
// it answers CROSSSLOT (deviation D15). A STORE writes the list through
// one record, so its destination may be on either group.
BOOST_AUTO_TEST_CASE(sort_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_sort_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    BOOST_CHECK_EQUAL(call({"RPUSH", "sccache/s", "3", "1", "2"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/s"}), "*3\r\n$1\r\n1\r\n$1\r\n2\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"SORT_RO", "sccache/s", "DESC", "LIMIT", "0", "2"}),
                      "*2\r\n$1\r\n3\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/w_1", "30"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/w_2", "10"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/w_3", "20"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HSET", "sccache/h_2", "f", "two"}), ":1\r\n");
    BOOST_CHECK_EQUAL(
        call({"SORT", "sccache/s", "BY", "sccache/w_*", "GET", "#", "GET", "sccache/h_*->f"}),
        "*6\r\n$1\r\n2\r\n$3\r\ntwo\r\n$1\r\n3\r\n$-1\r\n$1\r\n1\r\n$-1\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/s", "BY", "a/w_*"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/s", "GET", "a/w_*"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    // STORE, onto either group; an empty result deletes the destination.
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/s", "DESC", "STORE", "a/dst"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"LRANGE", "a/dst", "0", "-1"}),
                      "*3\r\n$1\r\n3\r\n$1\r\n2\r\n$1\r\n1\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/s", "BY", "sccache/w_*", "STORE", "sccache/dst"}),
                      ":3\r\n");
    BOOST_CHECK_EQUAL(call({"LRANGE", "sccache/dst", "0", "-1"}),
                      "*3\r\n$1\r\n2\r\n$1\r\n3\r\n$1\r\n1\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/none", "STORE", "a/dst"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "a/dst"}), ":0\r\n");
    // Errors in Redis's order: options first, then the key's type.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/str", "x"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/str", "BOGUS"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/str"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"SORT_RO", "sccache/s", "STORE", "a/dst"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/set", "b", "a"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/set"}),
                      "-ERR One or more scores can't be converted into double\r\n");
    BOOST_CHECK_EQUAL(call({"SORT", "sccache/set", "ALPHA"}), "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
    BOOST_CHECK_EQUAL(call({"SORT"}), "-ERR wrong number of arguments for 'sort' command\r\n");
}

// Task 42: hash field expiry from a follower, on both groups. Relative
// deadlines count from the record's command time, so every replica holds
// the same one; a deadline already past deletes the field, and the key
// with its last one. RESTORE takes Redis 7.4's own DUMP of a hash with a
// field deadline (OBJECT ENCODING listpackex).
BOOST_AUTO_TEST_CASE(hash_field_expiry_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_hash_ttl_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    for (const std::string key : {"sccache/h", "a/h"}) {
        BOOST_CHECK_EQUAL(call({"HSET", key, "f", "1", "g", "2"}), ":2\r\n");
        BOOST_CHECK_EQUAL(call({"HEXPIRE", key, "1000", "FIELDS", "2", "f", "zz"}),
                          "*2\r\n:1\r\n:-2\r\n");
        BOOST_CHECK_EQUAL(call({"HEXPIRE", key, "500", "GT", "FIELDS", "1", "f"}), "*1\r\n:0\r\n");
        BOOST_CHECK_EQUAL(call({"HTTL", key, "FIELDS", "2", "f", "g"}), "*2\r\n:1000\r\n:-1\r\n");
        BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", key}), "$10\r\nlistpackex\r\n");
        BOOST_CHECK_EQUAL(call({"HPEXPIREAT", key, "4000000000000", "FIELDS", "1", "g"}),
                          "*1\r\n:1\r\n");
        BOOST_CHECK_EQUAL(call({"HPEXPIRETIME", key, "FIELDS", "1", "g"}),
                          "*1\r\n:4000000000000\r\n");
        BOOST_CHECK_EQUAL(call({"HPERSIST", key, "FIELDS", "2", "f", "f"}), "*2\r\n:1\r\n:-1\r\n");
        // HSET clears a deadline; a past one deletes, then the key goes.
        BOOST_CHECK_EQUAL(call({"HSET", key, "g", "3"}), ":0\r\n");
        BOOST_CHECK_EQUAL(call({"HTTL", key, "FIELDS", "1", "g"}), "*1\r\n:-1\r\n");
        BOOST_CHECK_EQUAL(call({"HPEXPIREAT", key, "1", "FIELDS", "1", "f"}), "*1\r\n:2\r\n");
        BOOST_CHECK_EQUAL(call({"HGETALL", key}), "*2\r\n$1\r\ng\r\n$1\r\n3\r\n");
        BOOST_CHECK_EQUAL(call({"HEXPIRE", key, "0", "FIELDS", "1", "g"}), "*1\r\n:2\r\n");
        BOOST_CHECK_EQUAL(call({"EXISTS", key}), ":0\r\n");
        BOOST_CHECK_EQUAL(call({"HTTL", key, "FIELDS", "1", "g"}), "*1\r\n:-2\r\n");
    }
    // Errors in Redis's order: the key's type, then the arguments.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/str", "x"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HEXPIRE", "sccache/str", "x", "FIELDS", "1", "f"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"HEXPIRE", "sccache/none", "10", "FIELDS", "2", "f"}),
                      "-ERR The `numfields` parameter must match the number of arguments\r\n");
    BOOST_CHECK_EQUAL(call({"HPERSIST", "sccache/none", "FIELD", "1", "f"}),
                      "-ERR Mandatory argument FIELDS is missing or not at the right position\r\n");
    BOOST_CHECK_EQUAL(call({"HTTL", "sccache/none", "FIELDS", "0", "f"}),
                      "-ERR Number of fields must be a positive integer\r\n");

    // Redis 7.4's DUMP of {f: 1, g: 2}, g expiring at 4000000000000.
    const std::string redis_dump(
        "\x19\x00\x40\x94\x52\xa3\x03\x00\x00\x1d\x1d\x00\x00\x00\x06\x00\x81\x67\x02\x02\x01\xf4"
        "\x00\x40\x94\x52\xa3\x03\x00\x00\x09\x81\x66\x02\x01\x01\x00\x01\xff\x0c\x00\x45\xd8\x10"
        "\x50\xfb\x7d\x48\x56",
        49);
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/r", "0", redis_dump}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HPEXPIRETIME", "sccache/r", "FIELDS", "2", "f", "g"}),
                      "*2\r\n:-1\r\n:4000000000000\r\n");
    // Kythira's own DUMP comes back the same way.
    const auto dumped = kythira::parse_resp2_reply(call({"DUMP", "sccache/r"}));
    BOOST_REQUIRE(dumped && dumped->_kind == kythira::redis_reply_kind::bulk);
    BOOST_CHECK_EQUAL(call({"RESTORE", "a/r", "0", dumped->_text}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HPEXPIRETIME", "a/r", "FIELDS", "2", "f", "g"}),
                      "*2\r\n:-1\r\n:4000000000000\r\n");
    BOOST_CHECK_EQUAL(call({"HGETALL", "a/r"}),
                      "*4\r\n$1\r\nf\r\n$1\r\n1\r\n$1\r\ng\r\n$1\r\n2\r\n");
    // The leader's sweep reclaims a field past its deadline: one record.
    BOOST_CHECK_EQUAL(call({"HSET", "sccache/sw", "f", "1", "g", "2"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"HPEXPIRE", "sccache/sw", "20", "FIELDS", "1", "f"}), "*1\r\n:1\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    const auto leader = c->leader_of(k_sccache_group);
    const auto before = c->gateway(leader).stats()._expirations.load();
    BOOST_CHECK_GE(c->maintain(k_sccache_group), 1U);
    BOOST_CHECK_EQUAL(c->gateway(leader).stats()._expirations.load(), before + 1);
    BOOST_CHECK_EQUAL(call({"HGETALL", "sccache/sw"}), "*2\r\n$1\r\ng\r\n$1\r\n2\r\n");
    // The leader's field sweep record is no client's to send.
    BOOST_CHECK(
        call({"KYTHIRA.HEXPIRED", "sccache/r", "1", "f"}).starts_with("-ERR unknown command"));
}

// Task 42: Redis 8's HGETDEL, HGETEX and HSETEX from a follower, on both
// groups. HSETEX reads its arguments before the key's type, as Redis does;
// a limit on collection size holds for HSETEX as for HSET.
BOOST_AUTO_TEST_CASE(hash_get_and_set_with_expiry, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_hash_ttl_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._max_collection_elements = 4;
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    for (const std::string key : {"sccache/h8", "a/h8"}) {
        BOOST_CHECK_EQUAL(
            call({"HSETEX", key, "FNX", "EX", "1000", "FIELDS", "2", "f", "1", "g", "2"}),
            ":1\r\n");
        BOOST_CHECK_EQUAL(call({"HSETEX", key, "FNX", "FIELDS", "1", "f", "9"}), ":0\r\n");
        BOOST_CHECK_EQUAL(call({"HTTL", key, "FIELDS", "2", "f", "g"}), "*2\r\n:1000\r\n:1000\r\n");
        // KEEPTTL keeps the deadline; without it HSETEX clears it.
        BOOST_CHECK_EQUAL(call({"HSETEX", key, "FXX", "KEEPTTL", "FIELDS", "1", "f", "3"}),
                          ":1\r\n");
        BOOST_CHECK_EQUAL(call({"HSETEX", key, "FIELDS", "1", "g", "4"}), ":1\r\n");
        BOOST_CHECK_EQUAL(call({"HTTL", key, "FIELDS", "2", "f", "g"}), "*2\r\n:1000\r\n:-1\r\n");
        BOOST_CHECK_EQUAL(call({"HGETEX", key, "PERSIST", "FIELDS", "2", "f", "zz"}),
                          "*2\r\n$1\r\n3\r\n$-1\r\n");
        BOOST_CHECK_EQUAL(call({"HGETEX", key, "PXAT", "4000000000000", "FIELDS", "1", "g"}),
                          "*1\r\n$1\r\n4\r\n");
        BOOST_CHECK_EQUAL(call({"HPEXPIRETIME", key, "FIELDS", "2", "f", "g"}),
                          "*2\r\n:-1\r\n:4000000000000\r\n");
        BOOST_CHECK_EQUAL(call({"HGETDEL", key, "FIELDS", "2", "f", "f"}),
                          "*2\r\n$1\r\n3\r\n$-1\r\n");
        // A past deadline deletes the field, and the key with its last.
        BOOST_CHECK_EQUAL(call({"HGETEX", key, "EX", "0", "FIELDS", "1", "g"}),
                          "*1\r\n$1\r\n4\r\n");
        BOOST_CHECK_EQUAL(call({"EXISTS", key}), ":0\r\n");
        BOOST_CHECK_EQUAL(call({"HGETDEL", key, "FIELDS", "1", "g"}), "*1\r\n$-1\r\n");
    }
    BOOST_CHECK_EQUAL(call({"SET", "sccache/str8", "x"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HSETEX", "sccache/str8", "NX", "FIELDS", "1", "f", "1"}),
                      "-ERR unknown argument: NX\r\n");
    BOOST_CHECK_EQUAL(call({"HSETEX", "sccache/str8", "FIELDS", "1", "f", "1"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"HGETDEL", "sccache/str8", "FIELD", "1", "f"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"HGETEX", "sccache/none", "EX", "-1", "FIELDS", "1", "f"}),
                      "-ERR invalid expire time, must be >= 0\r\n");
    BOOST_CHECK_EQUAL(call({"HSETEX", "sccache/none", "FIELDS", "1", "f"}),
                      "-ERR wrong number of arguments for 'hsetex' command\r\n");
    BOOST_CHECK(call({"HSETEX", "sccache/big", "FIELDS", "5", "a", "1", "b", "1", "c", "1", "d",
                      "1", "e", "1"})
                    .starts_with("-ERR collection exceeds the configured maximum of 4"));
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/big"}), ":0\r\n");
}

// Task 39: streams from a follower, with Redis 7.4's bytes. IDs given as
// `*` come from the command time (the record's `t`), so every replica
// assigns the same one; a trimmed-to-empty stream stays a key, as in
// Redis; "a/s" sits on the other group.
BOOST_AUTO_TEST_CASE(stream_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_stream_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    BOOST_CHECK_EQUAL(call({"XADD", "sccache/s", "1-1", "a", "1"}), "$3\r\n1-1\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/s", "1-*", "b", "2"}), "$3\r\n1-2\r\n");
    BOOST_CHECK_EQUAL(
        call({"XADD", "sccache/s", "1-1", "c", "3"}),
        "-ERR The ID specified in XADD is equal or smaller than the target stream top item\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/n", "0-0", "c", "3"}),
                      "-ERR The ID specified in XADD must be greater than 0-0\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/s", "MAXLEN", "2", "5-0", "c", "3"}), "$3\r\n5-0\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/s", "MAXLEN", "~", "2", "6"}),
                      "-ERR wrong number of arguments for 'xadd' command\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/s", "x-1", "a", "1"}),
                      "-ERR Invalid stream ID specified as stream command argument\r\n");
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/s"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"XRANGE", "sccache/s", "-", "+"}),
                      "*2\r\n*2\r\n$3\r\n1-2\r\n*2\r\n$1\r\nb\r\n$1\r\n2\r\n*2\r\n$3\r\n5-0\r\n*"
                      "2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"XREVRANGE", "sccache/s", "+", "-", "COUNT", "1"}),
                      "*1\r\n*2\r\n$3\r\n5-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"XRANGE", "sccache/s", "(1-2", "+"}),
                      "*1\r\n*2\r\n$3\r\n5-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"XRANGE", "sccache/s", "5", "5"}),
                      "*1\r\n*2\r\n$3\r\n5-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(
        call({"XRANGE", "sccache/s", "(18446744073709551615-18446744073709551615", "+"}),
        "-ERR invalid start ID for the interval\r\n");
    BOOST_CHECK_EQUAL(call({"XRANGE", "sccache/s", "10", "1"}), "*0\r\n");
    BOOST_CHECK_EQUAL(call({"XDEL", "sccache/s", "1-2", "9-9"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"XTRIM", "sccache/s", "MAXLEN", "0"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/s"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/s"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/s"}), "+stream\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/s"}), "$6\r\nstream\r\n");
    BOOST_CHECK_EQUAL(call({"XSETID", "sccache/s", "10-0"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(
        call({"XADD", "sccache/s", "9-0", "x", "1"}),
        "-ERR The ID specified in XADD is equal or smaller than the target stream top item\r\n");
    BOOST_CHECK_EQUAL(
        call({"XSETID", "sccache/s", "1-0"}),
        "-ERR The ID specified in XSETID is smaller than current max_deleted_entry_id\r\n");
    BOOST_CHECK_EQUAL(call({"XSETID", "sccache/none", "1-0"}), "-ERR no such key\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/none", "NOMKSTREAM", "*", "a", "1"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/none"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"XTRIM", "sccache/none", "MAXLEN", "0"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/str", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/str", "*", "a", "1"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/str"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"XADD", "a/s", "2-0", "f", "v", "g", "w"}), "$3\r\n2-0\r\n");
    BOOST_CHECK_EQUAL(
        call({"XRANGE", "a/s", "-", "+"}),
        "*1\r\n*2\r\n$3\r\n2-0\r\n*4\r\n$1\r\nf\r\n$1\r\nv\r\n$1\r\ng\r\n$1\r\nw\r\n");
    BOOST_CHECK_EQUAL(call({"XTRIM", "a/s", "MINID", "3"}), ":1\r\n");
    BOOST_CHECK_EQUAL(
        call({"XADD", "a/s", "LIMIT", "10", "3-0", "f", "v"}),
        "-ERR syntax error, LIMIT cannot be used without specifying a trimming strategy\r\n");

    // An ID from the clock: `<ms>-0`, and the next one in the same
    // millisecond (or a later one) is larger.
    const auto first = call({"XADD", "sccache/t", "*", "f", "v"});
    const auto second = call({"XADD", "sccache/t", "*", "f", "v"});
    BOOST_REQUIRE(first.starts_with('$') && second.starts_with('$'));
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/t"}), ":2\r\n");
    BOOST_CHECK(call({"XRANGE", "sccache/t", "-", "+", "COUNT", "1"}).find(first) !=
                std::string::npos);
    BOOST_CHECK(first != second);

    // RESP3: NOMKSTREAM's nil is a null.
    resp_client v3(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE(v3.call({"HELLO", "3", "AUTH", "ops", "ops-secret"}).starts_with('%'));
    BOOST_CHECK_EQUAL(v3.call({"XADD", "sccache/none", "NOMKSTREAM", "*", "a", "1"}), "_\r\n");
    BOOST_CHECK_EQUAL(v3.call({"XLEN", "a/s"}), ":0\r\n");
}

// Task 39: XREAD (without BLOCK; redis_blocking_test parks it) and XINFO
// from a follower, with Redis 7.4.12's bytes: "a/r" sits on the other
// group, so XREAD reads each stream where it lives. `+` reads the last
// entry there is, and XINFO's radix-tree counts agree with Redis's for a
// stream this small (D13).
BOOST_AUTO_TEST_CASE(stream_reads_and_info, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_stream_level) {
        return;
    }
    auto c = typed_cluster();
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    BOOST_CHECK_EQUAL(call({"XADD", "sccache/r", "1-1", "a", "1"}), "$3\r\n1-1\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/r", "2-1", "b", "2"}), "$3\r\n2-1\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "a/r", "3-0", "c", "3"}), "$3\r\n3-0\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", "a/r", "0", "0"}),
                      "*2\r\n*2\r\n$9\r\nsccache/"
                      "r\r\n*2\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n*2\r\n$3\r\n2-"
                      "1\r\n*2\r\n$1\r\nb\r\n$1\r\n2\r\n*2\r\n$3\r\na/"
                      "r\r\n*1\r\n*2\r\n$3\r\n3-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "COUNT", "1", "STREAMS", "sccache/r", "a/r", "1-1", "0-0"}),
                      "*2\r\n*2\r\n$9\r\nsccache/"
                      "r\r\n*1\r\n*2\r\n$3\r\n2-1\r\n*2\r\n$1\r\nb\r\n$1\r\n2\r\n*2\r\n$3\r\na/"
                      "r\r\n*1\r\n*2\r\n$3\r\n3-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", "$"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(
        call({"XREAD", "STREAMS", "sccache/r", "+"}),
        "*1\r\n*2\r\n$9\r\nsccache/r\r\n*1\r\n*2\r\n$3\r\n2-1\r\n*2\r\n$1\r\nb\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/none", "0"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/none", "+"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", "x"}),
                      "-ERR Invalid stream ID specified as stream command argument\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", ">"}),
                      "-ERR The > ID can be specified only when calling XREADGROUP using the GROUP "
                      "<group> <consumer> option.\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", "a/r", "0"}),
                      "-ERR Unbalanced 'xread' list of streams: for each stream key an ID or '$' "
                      "must be specified.\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "COUNT", "x", "STREAMS", "sccache/r", "0"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "BLOCK", "-1", "STREAMS", "sccache/r", "0"}),
                      "-ERR timeout is negative\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "BLOCK", "x", "STREAMS", "sccache/r", "0"}),
                      "-ERR timeout is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(
        call({"XREAD", "GROUP", "g", "c", "STREAMS", "sccache/r", "0"}),
        "-ERR The GROUP option is only supported by XREADGROUP. You called XREAD instead.\r\n");
    BOOST_CHECK_EQUAL(
        call({"XREAD", "NOACK", "STREAMS", "sccache/r", "0"}),
        "-ERR The NOACK option is only supported by XREADGROUP. You called XREAD instead.\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "FOO", "STREAMS", "sccache/r", "0"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "COUNT", "1", "sccache/r", "0"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/str", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/str", "sccache/r", "x", "0"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"XREAD", "STREAMS", "sccache/r", "sccache/str", "x", "0"}),
                      "-ERR Invalid stream ID specified as stream command argument\r\n");
    BOOST_CHECK_EQUAL(call({"XDEL", "sccache/r", "2-1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(
        call({"XREAD", "STREAMS", "sccache/r", "+"}),
        "*1\r\n*2\r\n$9\r\nsccache/r\r\n*1\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n");
    BOOST_CHECK_EQUAL(
        call({"XREAD", "STREAMS", "sccache/r", "18446744073709551615-18446744073709551615"}),
        "*-1\r\n");
    BOOST_CHECK_EQUAL(
        call({"XINFO", "STREAM", "sccache/r"}),
        "*20\r\n$6\r\nlength\r\n:1\r\n$15\r\nradix-tree-keys\r\n:1\r\n$16\r\nradix-tree-nodes\r\n:"
        "2\r\n$17\r\nlast-generated-id\r\n$3\r\n2-1\r\n$20\r\nmax-deleted-entry-id\r\n$3\r\n2-"
        "1\r\n$13\r\nentries-added\r\n:2\r\n$23\r\nrecorded-first-entry-id\r\n$3\r\n1-1\r\n$"
        "6\r\ngroups\r\n:0\r\n$11\r\nfirst-entry\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$"
        "1\r\n1\r\n$10\r\nlast-entry\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "STREAM", "sccache/r", "FULL", "COUNT", "1"}),
                      "*18\r\n$6\r\nlength\r\n:1\r\n$15\r\nradix-tree-keys\r\n:1\r\n$16\r\nradix-"
                      "tree-nodes\r\n:2\r\n$17\r\nlast-generated-id\r\n$3\r\n2-1\r\n$20\r\nmax-"
                      "deleted-entry-id\r\n$3\r\n2-1\r\n$13\r\nentries-added\r\n:2\r\n$"
                      "23\r\nrecorded-first-entry-id\r\n$3\r\n1-1\r\n$7\r\nentries\r\n*1\r\n*2\r\n$"
                      "3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n$6\r\ngroups\r\n*0\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "STREAM", "sccache/none"}), "-ERR no such key\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "GROUPS", "sccache/r"}), "*0\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "CONSUMERS", "sccache/r", "g"}),
                      "-NOGROUP No such consumer group 'g' for key name 'sccache/r'\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "NOPE", "sccache/r"}),
                      "-ERR unknown subcommand 'NOPE'. Try XINFO HELP.\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "STREAM"}),
                      "-ERR wrong number of arguments for 'xinfo|stream' command\r\n");
    BOOST_CHECK_EQUAL(
        call({"XINFO", "STREAM", "sccache/r", "COUNT", "1"}),
        "-ERR unknown subcommand or wrong number of arguments for 'STREAM'. Try XINFO HELP.\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "STREAM", "sccache/str"}), wrongtype);
    BOOST_CHECK_EQUAL(
        call({"XINFO", "HELP"}),
        "*9\r\n+XINFO <subcommand> [<arg> [value] [opt] ...]. Subcommands are:\r\n+CONSUMERS <key> "
        "<groupname>\r\n+    Show consumers of <groupname>.\r\n+GROUPS <key>\r\n+    Show the "
        "stream consumer groups.\r\n+STREAM <key> [FULL [COUNT <count>]\r\n+    Show information "
        "about the stream.\r\n+HELP\r\n+    Print this help.\r\n");

    // RESP3: XINFO STREAM and XREAD answer maps, and nothing is a null.
    resp_client v3(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE(v3.call({"HELLO", "3", "AUTH", "ops", "ops-secret"}).starts_with('%'));
    BOOST_CHECK_EQUAL(v3.call({"XINFO", "STREAM", "sccache/r"}),
                      "%10\r\n$6\r\nlength\r\n:1\r\n$15\r\nradix-tree-keys\r\n:1\r\n$16\r\n"
                      "radix-tree-nodes\r\n:2\r\n$17\r\nlast-generated-id\r\n$3\r\n2-1\r\n$20\r\n"
                      "max-deleted-entry-id\r\n$3\r\n2-1\r\n$13\r\nentries-added\r\n:2\r\n$23\r\n"
                      "recorded-first-entry-id\r\n$3\r\n1-1\r\n$6\r\ngroups\r\n:0\r\n$11\r\n"
                      "first-entry\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n$10\r\n"
                      "last-entry\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n");
    BOOST_CHECK_EQUAL(v3.call({"XREAD", "STREAMS", "sccache/r", "a/r", "0", "0"}),
                      "%2\r\n$9\r\nsccache/r\r\n*1\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$1\r\na\r\n$1"
                      "\r\n1\r\n$3\r\na/r\r\n*1\r\n*2\r\n$3\r\n3-0\r\n*2\r\n$1\r\nc\r\n$1\r\n3"
                      "\r\n");
    BOOST_CHECK_EQUAL(v3.call({"XREAD", "STREAMS", "sccache/r", "$"}), "_\r\n");
    BOOST_CHECK_EQUAL(
        call({"COMMAND", "GETKEYS", "XREAD", "COUNT", "1", "STREAMS", "a", "b", "0", "0"}),
        "*2\r\n$1\r\na\r\n$1\r\nb\r\n");
}

// Task 9: lists end to end from a follower; the blocking forms stay
// unknown until phase 2.

namespace {
/// The bytes of a RESP2 bulk reply.
auto bulk_body(const std::string& reply) -> std::string {
    BOOST_REQUIRE(reply.starts_with('$'));
    const auto crlf = reply.find("\r\n");
    const auto n = std::stoul(reply.substr(1, crlf - 1));
    return reply.substr(crlf + 2, n);
}
}  // namespace

// Task 49: the JSON commands from a follower, on both groups, with Redis
// 8's bytes (RedisJSON 2.8): writes as exec records, reads on the entry or
// at the key's node, JSON.MGET one key at a time, RESP3's shapes, the
// value type's TYPE and OBJECT ENCODING, and COMMAND INFO's module form.
BOOST_AUTO_TEST_CASE(json_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_json_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._json = true;
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const auto bulk = [](const std::string& s) {
        return "$" + std::to_string(s.size()) + "\r\n" + s + "\r\n";
    };

    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$", R"({"a":[1,2.5,"x"],"b":{"c":null}})"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$.a[0]", "10"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$.d", "true", "NX"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$.d", "false", "NX"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$.e.f", "1"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/n", "$.a", "1"}),
                      "-ERR new objects must be created at the root\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j", "$", "{"}),
                      "-EOF while parsing an object at line 1 column 1\r\n");
    BOOST_CHECK_EQUAL(call({"json.set", "sccache/j", "$"}),
                      "-ERR wrong number of arguments for 'json.set' command\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j"}),
                      bulk(R"({"a":[10,2.5,"x"],"b":{"c":null},"d":true})"));
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j", "$..c", "INDENT", "  "}), bulk("[  null]"));
    // Several paths: the members in argument order (Redis's are in hash
    // order).
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j", ".a", "$.d"}),
                      bulk(R"({".a":[[10,2.5,"x"]],"$.d":[true]})"));
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j", ".zz"}),
                      "-ERR Path '$.zz' does not exist\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/none"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j", "FORMAT", "STRING"}),
                      "-ERR FORMAT argument is not supported on RESP2\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.TYPE", "sccache/j", "$.a[*]"}),
                      "*3\r\n$7\r\ninteger\r\n$6\r\nnumber\r\n$6\r\nstring\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.TYPE", "sccache/j"}), "$6\r\nobject\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/j"}), "+ReJSON-RL\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/j"}), "$3\r\nraw\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/j"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/s"}), "-Existing key has wrong Redis type\r\n");

    // The other group's key: the write and the read go to its node.
    BOOST_CHECK_EQUAL(call({"JSON.SET", "a/j", "$", "[1,[2]]"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.MGET", "sccache/j", "a/j", "sccache/s", "sccache/none", "$[1]"}),
                      "*4\r\n$2\r\n[]\r\n$5\r\n[[2]]\r\n$-1\r\n$-1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.MGET", "sccache/j", "a/j", ".b"}),
                      "*2\r\n" + bulk(R"({"c":null})") + "$-1\r\n");
    // JSON.MSET in one group; the plan sees the documents as they were.
    BOOST_CHECK_EQUAL(call({"JSON.MSET", "sccache/m", "$", "{}", "sccache/j", "$.b.c", "7"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j", "$.b.c"}), bulk("[7]"));
    BOOST_CHECK_EQUAL(call({"JSON.MSET", "sccache/m", "$", "1", "sccache/s", "$", "2"}),
                      "-Existing key has wrong Redis type\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/m"}), bulk("{}"));

    BOOST_CHECK_EQUAL(call({"JSON.DEL", "sccache/j", "$.a[0,1]"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.FORGET", "sccache/j", "$..c"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j"}), bulk(R"({"a":["x"],"b":{},"d":true})"));
    BOOST_CHECK_EQUAL(call({"JSON.DEL", "a/j"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "a/j"}), ":0\r\n");
    // A document is a key like any other.
    BOOST_CHECK_EQUAL(call({"COPY", "sccache/j", "sccache/j2"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"RENAME", "sccache/j2", "sccache/j3"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/j3", "$.d"}), bulk("[true]"));
    BOOST_CHECK_EQUAL(
        call({"SCAN", "0", "MATCH", "sccache/j*", "TYPE", "ReJSON-RL", "COUNT", "1000"}),
        "*2\r\n$1\r\n0\r\n*2\r\n$9\r\nsccache/j\r\n$10\r\nsccache/j3\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRE", "sccache/j3", "100000"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.SET", "sccache/j3", "$.d", "false"}), "+OK\r\n");
    BOOST_CHECK(call({"PTTL", "sccache/j3"}) != ":-1\r\n");

    // RESP3: nulls, and JSON.TYPE's one more array.
    resp_client v3(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE(v3.call({"HELLO", "3", "AUTH", "ops", "ops-secret"}).starts_with('%'));
    BOOST_CHECK_EQUAL(v3.call({"JSON.SET", "sccache/j", "$.d", "1", "NX"}), "_\r\n");
    BOOST_CHECK_EQUAL(v3.call({"JSON.TYPE", "sccache/j", "$.a"}), "*1\r\n*1\r\n$5\r\narray\r\n");
    BOOST_CHECK_EQUAL(v3.call({"JSON.TYPE", "sccache/none"}), "*1\r\n_\r\n");
    BOOST_CHECK_EQUAL(v3.call({"JSON.GET", "sccache/j", "$.d", "FORMAT", "STRING"}),
                      bulk("[true]"));
    BOOST_CHECK_EQUAL(v3.call({"JSON.MGET", "a/none", "$"}), "*1\r\n_\r\n");

    // Part 2: the other commands, here and on the other group's node.
    for (const std::string key : {"sccache/p", "a/p"}) {
        BOOST_CHECK_EQUAL(call({"JSON.SET", key, "$",
                                R"({"n":1,"f":2.5,"s":"ab","l":[1,2,3],)"
                                R"("b":true,"o":{"x":1}})"}),
                          "+OK\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.NUMINCRBY", key, "$.*", "2"}),
                          bulk("[3,4.5,null,null,null,null]"));
        BOOST_CHECK_EQUAL(call({"JSON.NUMMULTBY", key, ".n", "2"}), bulk("6"));
        BOOST_CHECK_EQUAL(v3.call({"JSON.NUMINCRBY", key, ".f", "1"}), "*1\r\n,5.5\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.STRAPPEND", key, "$.s", R"("cd")"}), "*1\r\n:4\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.STRLEN", key, ".s"}), ":4\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.ARRAPPEND", key, "$.l", "4", "5"}), "*1\r\n:5\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.ARRINSERT", key, ".l", "-1", R"("x")"}), ":6\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.ARRINDEX", key, "$.l", R"("x")"}), "*1\r\n:4\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.ARRPOP", key, ".l", "0"}), bulk("1"));
        BOOST_CHECK_EQUAL(call({"JSON.ARRTRIM", key, "$.l", "0", "1"}), "*1\r\n:2\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.ARRLEN", key, ".l"}), ":2\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.TOGGLE", key, ".b"}), bulk("false"));
        BOOST_CHECK_EQUAL(call({"JSON.OBJKEYS", key, ".o"}), "*1\r\n$1\r\nx\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.OBJLEN", key}), ":6\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.MERGE", key, "$.o", R"({"x":null,"y":[1]})"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.CLEAR", key, "$.o"}), ":1\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.GET", key}),
                          bulk(R"({"n":6,"f":5.5,"s":"abcd","l":[2,3],"b":false,"o":{}})"));
        // RESP and FORMAT EXPAND carry RESP3's own types.
        BOOST_CHECK_EQUAL(v3.call({"JSON.RESP", key, ".f"}), ",5.5\r\n");
        BOOST_CHECK_EQUAL(call({"JSON.RESP", key, "$.l"}), "*1\r\n*3\r\n+[\r\n:2\r\n:3\r\n");
        BOOST_CHECK_EQUAL(v3.call({"JSON.GET", key, "FORMAT", "EXPAND", "$.b", "$.l"}),
                          "*2\r\n*1\r\n#f\r\n*1\r\n*2\r\n:2\r\n:3\r\n");
        BOOST_CHECK(call({"JSON.DEBUG", "MEMORY", key}).starts_with(':'));
        BOOST_CHECK_EQUAL(call({"JSON.NUMINCRBY", key, "$.zz", "1"}), bulk("[]"));
        BOOST_CHECK_EQUAL(call({"JSON.ARRTRIM", key, "$.l", "x", "1"}),
                          "-Couldn't parse as integer\r\n");
    }
    BOOST_CHECK_EQUAL(call({"JSON.DEBUG", "HELP"}),
                      "*2\r\n" + bulk("MEMORY <key> [path] - reports memory usage") +
                          bulk("HELP                - this message"));
    BOOST_CHECK_EQUAL(call({"JSON.DEBUG", "FOO"}),
                      "-ERR unknown subcommand - try `JSON.DEBUG HELP`\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.TOGGLE", "sccache/none", "$"}),
                      "-ERR could not perform this operation on a key that doesn't exist\r\n");

    // INFO lists RedisJSON among the modules, as Redis 8 does, so a
    // client that probes for it finds it.
    BOOST_CHECK(call({"INFO", "modules"}).find("module:name=ReJSON,ver=80001,") !=
                std::string::npos);
    // DUMP and RESTORE carry a document as Redis 8 does (task 49c): this
    // is Redis 8.0.6's DUMP of the document, and Kythira's is the same.
    const std::string redis_dump(
        "\x07\x81\x45\xe2\x52\x38\xdf\x91\x2c\x03\x05\x19"
        R"({"n":7,"l":[1,2],"s":"x"})"
        "\x00\x0c\x00\xc8\x33\x73\xa7\x89\x8a\x4f\x7a",
        48);
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/jr", "0", redis_dump}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"JSON.GET", "sccache/jr", "$.l[1]"}), bulk("[2]"));
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/jr"}), "+ReJSON-RL\r\n");
    BOOST_CHECK_EQUAL(call({"DUMP", "sccache/jr"}), bulk(redis_dump));
    BOOST_CHECK_EQUAL(call({"RESTORE", "a/jr", "0", redis_dump}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"DUMP", "a/jr"}), bulk(redis_dump));
    auto broken = redis_dump;
    broken[12] = '[';
    BOOST_CHECK(call({"RESTORE", "a/jb", "0", broken}).starts_with("-ERR"));

    // The module's command metadata.
    BOOST_CHECK_EQUAL(
        call({"COMMAND", "INFO", "json.get"}),
        "*1\r\n*10\r\n$8\r\njson.get\r\n:-1\r\n*2\r\n+readonly\r\n+module\r\n:1\r\n:1\r\n:1\r\n"
        "*2\r\n+@read\r\n+@json\r\n*0\r\n*1\r\n*6\r\n$5\r\nflags\r\n*3\r\n+RW\r\n+access\r\n"
        "+update\r\n$12\r\nbegin_search\r\n*4\r\n$4\r\ntype\r\n$5\r\nindex\r\n$4\r\nspec\r\n*2"
        "\r\n$5\r\nindex\r\n:1\r\n$9\r\nfind_keys\r\n*4\r\n$4\r\ntype\r\n$5\r\nrange\r\n$4\r\n"
        "spec\r\n*6\r\n$7\r\nlastkey\r\n:0\r\n$7\r\nkeystep\r\n:1\r\n$5\r\nlimit\r\n:0\r\n*0\r\n");
    BOOST_CHECK_EQUAL(call({"COMMAND", "DOCS", "json.get"}),
                      "*2\r\n$8\r\njson.get\r\n*4\r\n$5\r\ngroup\r\n$6\r\nmodule\r\n$6\r\nmodule"
                      "\r\n$6\r\nReJSON\r\n");
}

// Task 50a: the Bloom filter commands from a follower, on both groups,
// with RedisBloom 8.0's bytes: writes as exec records, reads on the entry
// or at the key's node, RESP3's booleans and maps, SCANDUMP/LOADCHUNK
// copying a filter between groups, the value type's TYPE and OBJECT
// ENCODING, and COMMAND INFO and DOCS in the module's form.
BOOST_AUTO_TEST_CASE(bloom_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_probabilistic_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._probabilistic = true;
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    for (const std::string key : {"sccache/b", "a/b"}) {
        BOOST_TEST_CONTEXT(key) {
            BOOST_CHECK_EQUAL(call({"BF.RESERVE", key, "0.01", "2", "EXPANSION", "3"}), "+OK\r\n");
            BOOST_CHECK_EQUAL(call({"BF.RESERVE", key, "0.01", "2"}), "-ERR item exists\r\n");
            BOOST_CHECK_EQUAL(call({"BF.ADD", key, "a"}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"BF.ADD", key, "a"}), ":0\r\n");
            BOOST_CHECK_EQUAL(call({"BF.MADD", key, "b", "c", "d"}), "*3\r\n:1\r\n:1\r\n:1\r\n");
            BOOST_CHECK_EQUAL(call({"BF.EXISTS", key, "c"}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"BF.MEXISTS", key, "a", "zz"}), "*2\r\n:1\r\n:0\r\n");
            BOOST_CHECK_EQUAL(call({"BF.CARD", key}), ":4\r\n");
            // Two filters: capacity 2, then 6.
            BOOST_CHECK_EQUAL(call({"BF.INFO", key}),
                              "*10\r\n+Capacity\r\n:8\r\n+Size\r\n:184\r\n+Number of filters\r\n"
                              ":2\r\n+Number of items inserted\r\n:4\r\n+Expansion rate\r\n:3\r\n");
            BOOST_CHECK_EQUAL(call({"BF.INFO", key, "FILTERS"}), "*1\r\n:2\r\n");
            BOOST_CHECK_EQUAL(call({"BF.INFO", key, "NOPE"}), "-Invalid information value\r\n");
            BOOST_CHECK_EQUAL(call({"TYPE", key}), "+MBbloom--\r\n");
            BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", key}), "$3\r\nraw\r\n");
        }
    }
    BOOST_CHECK_EQUAL(call({"BF.INSERT", "a/n", "NOCREATE", "ITEMS", "x"}), "-ERR not found\r\n");
    BOOST_CHECK_EQUAL(call({"BF.INSERT", "a/n", "CAPACITY", "1", "NONSCALING", "ITEMS", "x", "y"}),
                      "*2\r\n:1\r\n-ERR non scaling filter is full\r\n");
    BOOST_CHECK_EQUAL(call({"BF.INSERT", "a/n", "BOGUS", "ITEMS", "x"}),
                      "-Unknown argument received\r\n");
    BOOST_CHECK_EQUAL(call({"bf.add", "a/n"}),
                      "-ERR wrong number of arguments for 'bf.add' command\r\n");
    BOOST_CHECK_EQUAL(call({"BF.EXISTS", "a/none", "x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"BF.INFO", "a/none"}), "-ERR not found\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"BF.EXISTS", "sccache/s", "x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"BF.ADD", "sccache/s", "x"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/b"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");

    // SCANDUMP here, LOADCHUNK on the other group: a client's copy.
    std::vector<std::pair<std::string, std::string>> chunks;
    for (std::string cursor = "0";;) {
        const auto reply = call({"BF.SCANDUMP", "sccache/b", cursor});
        const auto tree = kythira::parse_resp2_reply(reply);
        BOOST_REQUIRE(tree && tree->_elements.size() == 2);
        cursor = std::to_string(tree->_elements[0]._integer);
        if (cursor == "0") {
            break;
        }
        chunks.emplace_back(cursor, tree->_elements[1]._text);
    }
    BOOST_REQUIRE_EQUAL(chunks.size(), 3U);
    for (const auto& [cursor, data] : chunks) {
        BOOST_CHECK_EQUAL(call({"BF.LOADCHUNK", "a/copy", cursor, data}), "+OK\r\n");
    }
    BOOST_CHECK_EQUAL(call({"BF.MEXISTS", "a/copy", "a", "b", "c", "d"}),
                      "*4\r\n:1\r\n:1\r\n:1\r\n:1\r\n");
    BOOST_CHECK_EQUAL(call({"BF.DEBUG", "a/copy"}), call({"BF.DEBUG", "sccache/b"}));
    // A filter is a key like any other.
    BOOST_CHECK_EQUAL(call({"COPY", "sccache/b", "sccache/b2"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"BF.EXISTS", "sccache/b2", "d"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRE", "sccache/b2", "100000"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"BF.ADD", "sccache/b2", "e"}), ":1\r\n");
    BOOST_CHECK(call({"PTTL", "sccache/b2"}) != ":-1\r\n");

    // RESP3: booleans, and BF.INFO's map, here and from the other node.
    resp_client v3(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE(v3.call({"HELLO", "3", "AUTH", "ops", "ops-secret"}).starts_with('%'));
    for (const std::string key : {"sccache/b", "a/b"}) {
        BOOST_CHECK_EQUAL(v3.call({"BF.ADD", key, "a"}), "#f\r\n");
        BOOST_CHECK_EQUAL(v3.call({"BF.MADD", key, "a", "q"}), "*2\r\n#f\r\n#t\r\n");
        BOOST_CHECK_EQUAL(v3.call({"BF.EXISTS", key, "q"}), "#t\r\n");
        BOOST_CHECK_EQUAL(v3.call({"BF.INFO", key, "ITEMS"}),
                          "%1\r\n+Number of items inserted\r\n:5\r\n");
        BOOST_CHECK(v3.call({"BF.INFO", key}).starts_with("%5\r\n+Capacity\r\n:8\r\n"));
    }

    // The module's command metadata (RedisBloom 8.0's bytes).
    BOOST_CHECK_EQUAL(
        call({"COMMAND", "INFO", "bf.exists"}),
        "*1\r\n*10\r\n$9\r\nbf.exists\r\n:-1\r\n*3\r\n+readonly\r\n+module\r\n+fast\r\n:1\r\n:1\r\n"
        ":1\r\n*2\r\n+@read\r\n+@bloom\r\n*0\r\n*1\r\n*6\r\n$5\r\nflags\r\n*3\r\n+RW\r\n+access\r\n"
        "+update\r\n$12\r\nbegin_search\r\n*4\r\n$4\r\ntype\r\n$5\r\nindex\r\n$4\r\nspec\r\n*2\r\n"
        "$5\r\nindex\r\n:1\r\n$9\r\nfind_keys\r\n*4\r\n$4\r\ntype\r\n$5\r\nrange\r\n$4\r\nspec\r\n"
        "*6\r\n$7\r\nlastkey\r\n:0\r\n$7\r\nkeystep\r\n:1\r\n$5\r\nlimit\r\n:0\r\n*0\r\n");
    BOOST_CHECK_EQUAL(call({"COMMAND", "DOCS", "bf.add"}),
                      "*2\r\n$6\r\nbf.add\r\n*4\r\n$5\r\ngroup\r\n$6\r\nmodule\r\n$6\r\nmodule\r\n"
                      "$2\r\nbf\r\n");
    // The planned types answer as unknown until their parts ship.
    BOOST_CHECK(call({"CMS.INITBYDIM", "a/c", "2", "2"}).starts_with("-ERR unknown command"));
}

// Task 50b: the cuckoo filter commands from a follower, on both groups,
// with RedisBloom 8.0's bytes: kicks and a second filter, deletes, the
// module's errors, SCANDUMP/LOADCHUNK copying a filter between groups,
// RESP3's booleans (CF.INSERT's full -1 too) and maps, and the value
// type's TYPE.
BOOST_AUTO_TEST_CASE(cuckoo_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_probabilistic_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._probabilistic = true;
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const std::string wrongtype =
        "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";

    for (const std::string key : {"sccache/c", "a/c"}) {
        BOOST_TEST_CONTEXT(key) {
            BOOST_CHECK_EQUAL(call({"CF.RESERVE", key, "4", "BUCKETSIZE", "1", "EXPANSION", "2"}),
                              "+OK\r\n");
            BOOST_CHECK_EQUAL(call({"CF.RESERVE", key, "4"}), "-ERR item exists\r\n");
            BOOST_CHECK_EQUAL(call({"CF.ADD", key, "a"}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"CF.ADDNX", key, "a"}), ":0\r\n");
            BOOST_CHECK_EQUAL(call({"CF.INSERT", key, "ITEMS", "b", "c", "d", "e", "f"}),
                              "*5\r\n:1\r\n:1\r\n:1\r\n:1\r\n:1\r\n");
            BOOST_CHECK_EQUAL(call({"CF.INSERTNX", key, "ITEMS", "a", "g"}), "*2\r\n:0\r\n:1\r\n");
            BOOST_CHECK_EQUAL(call({"CF.EXISTS", key, "c"}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"CF.MEXISTS", key, "a", "zz"}), "*2\r\n:1\r\n:0\r\n");
            BOOST_CHECK_EQUAL(call({"CF.COUNT", key, "a"}), ":2\r\n");
            BOOST_CHECK_EQUAL(call({"CF.DEL", key, "a"}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"CF.INFO", key}),
                              "*16\r\n+Size\r\n:84\r\n+Number of buckets\r\n:4\r\n"
                              "+Number of filters\r\n:2\r\n+Number of items inserted\r\n:6\r\n"
                              "+Number of items deleted\r\n:0\r\n+Bucket size\r\n:1\r\n"
                              "+Expansion rate\r\n:2\r\n+Max iterations\r\n:20\r\n");
            BOOST_CHECK_EQUAL(call({"CF.COMPACT", key}), "+OK\r\n");
            BOOST_CHECK_EQUAL(call({"CF.DEBUG", key}),
                              "$77\r\nbktsize:1 buckets:4 items:6 deletes:0 filters:2 "
                              "max_iterations:20 expansion:2\r\n");
            BOOST_CHECK_EQUAL(call({"TYPE", key}), "+MBbloomCF\r\n");
            BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", key}), "$3\r\nraw\r\n");
        }
    }
    BOOST_CHECK_EQUAL(call({"CF.INSERT", "a/n", "NOCREATE", "ITEMS", "x"}), "-ERR not found\r\n");
    BOOST_CHECK_EQUAL(call({"CF.RESERVE", "a/n", "2", "BUCKETSIZE", "1", "EXPANSION", "0"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"CF.INSERT", "a/n", "ITEMS", "x", "y", "z", "w"}),
                      "*4\r\n:1\r\n:1\r\n:-1\r\n:-1\r\n");
    BOOST_CHECK_EQUAL(call({"CF.ADD", "a/n", "q"}), "-Filter is full\r\n");
    BOOST_CHECK_EQUAL(call({"CF.INSERT", "a/n", "BOGUS", "ITEMS", "x"}),
                      "-Unknown argument received\r\n");
    BOOST_CHECK_EQUAL(call({"cf.add", "a/n"}),
                      "-ERR wrong number of arguments for 'cf.add' command\r\n");
    BOOST_CHECK_EQUAL(call({"CF.EXISTS", "a/none", "x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"CF.INFO", "a/none"}), "-ERR not found\r\n");
    BOOST_CHECK_EQUAL(call({"CF.DEL", "a/none", "x"}), "-Not found\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"CF.EXISTS", "sccache/s", "x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"CF.ADD", "sccache/s", "x"}), wrongtype);
    BOOST_CHECK_EQUAL(call({"CF.COMPACT", "sccache/s"}), "-Cuckoo filter was not found\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/c"}), wrongtype);

    // SCANDUMP here, LOADCHUNK on the other group: a client's copy.
    std::vector<std::pair<std::string, std::string>> chunks;
    for (std::string cursor = "0";;) {
        const auto tree = kythira::parse_resp2_reply(call({"CF.SCANDUMP", "sccache/c", cursor}));
        BOOST_REQUIRE(tree && tree->_elements.size() == 2);
        cursor = std::to_string(tree->_elements[0]._integer);
        if (cursor == "0") {
            break;
        }
        chunks.emplace_back(cursor, tree->_elements[1]._text);
    }
    // The header, then each filter's slots.
    BOOST_REQUIRE_EQUAL(chunks.size(), 3U);
    BOOST_CHECK_EQUAL(chunks[1].first, "5");
    BOOST_CHECK_EQUAL(chunks[2].first, "13");
    for (const auto& [cursor, data] : chunks) {
        BOOST_CHECK_EQUAL(call({"CF.LOADCHUNK", "a/copy", cursor, data}), "+OK\r\n");
    }
    BOOST_CHECK_EQUAL(call({"CF.MEXISTS", "a/copy", "b", "c", "d", "e", "f", "g"}),
                      "*6\r\n:1\r\n:1\r\n:1\r\n:1\r\n:1\r\n:1\r\n");
    BOOST_CHECK_EQUAL(call({"CF.DEBUG", "a/copy"}), call({"CF.DEBUG", "sccache/c"}));

    // RESP3: booleans, CF.INSERT's too, and CF.INFO's map, here and from
    // the other node.
    resp_client v3(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE(v3.call({"HELLO", "3", "AUTH", "ops", "ops-secret"}).starts_with('%'));
    for (const std::string key : {"sccache/c", "a/c"}) {
        BOOST_TEST_CONTEXT(key) {
            BOOST_CHECK_EQUAL(v3.call({"CF.ADD", key, "a"}), "#t\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.ADDNX", key, "a"}), "#f\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.INSERT", key, "ITEMS", "q"}), "*1\r\n#t\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.INSERTNX", key, "ITEMS", "q", "r2"}),
                              "*2\r\n:0\r\n:1\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.EXISTS", key, "q"}), "#t\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.MEXISTS", key, "q", "zz"}), "*2\r\n#t\r\n#f\r\n");
            BOOST_CHECK_EQUAL(v3.call({"CF.DEL", key, "q"}), "#t\r\n");
            BOOST_CHECK(v3.call({"CF.INFO", key})
                            .starts_with(
                                "%8\r\n+Size\r\n:84\r\n+Number of buckets\r\n:4\r\n"
                                "+Number of filters\r\n:2\r\n+Number of items inserted\r\n:8\r\n"));
        }
    }
    BOOST_CHECK_EQUAL(v3.call({"CF.INSERT", "a/n", "ITEMS", "x", "r"}), "*2\r\n#f\r\n#f\r\n");

    BOOST_CHECK_EQUAL(call({"COMMAND", "DOCS", "cf.add"}),
                      "*2\r\n$6\r\ncf.add\r\n*4\r\n$5\r\ngroup\r\n$6\r\nmodule\r\n$6\r\nmodule\r\n"
                      "$2\r\nbf\r\n");
}

// Task 39c: DUMP writes a stream as Redis does and RESTORE takes back a
// stream Redis 7.4.12 dumped; both need format level 9, and a stream with
// consumer groups level 10 (task 40).
BOOST_AUTO_TEST_CASE(stream_dump_and_restore, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_stream_level) {
        return;
    }
    using kythira::rdb_stream;
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const auto unhex = [](std::string_view h) {
        std::string out;
        for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
            out.push_back(static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
        }
        return out;
    };
    // XADD s 1798778575798-0..2 f v0..2 g 0..2 on Redis 7.4.12.
    const auto redis_small = unhex(
        "150110000001a2cf8edbb600000000000000003f3f0000001800030100010201816602816702000102010"
        "0010001827630030001050102010001010182763103010105010201000102018276320302010501ff0381"
        "000001a2cf8edbb60281000001a2cf8edbb600000003000c00d3249cfc0a2e9cf6");
    const std::string gate = "-" + std::string(kythira::k_redis_format_gate_error) + "\r\n";
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/s", "0", redis_small}), gate);

    raise_both_groups(*c);
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/s", "0", redis_small}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"XRANGE", "sccache/s", "-", "+", "COUNT", "1"}),
                      "*1\r\n*2\r\n$15\r\n1798778575798-0\r\n*4\r\n$1\r\nf\r\n$2\r\nv0\r\n$"
                      "1\r\ng\r\n$1\r\n0\r\n");
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/s"}), ":3\r\n");
    // Kythira's DUMP of it is Redis 7.2's encoding of the same stream.
    const auto ours = bulk_body(call({"DUMP", "sccache/s"}));
    BOOST_CHECK((kythira::rdb_restore_value(ours) == kythira::rdb_restore_value(redis_small)));
    BOOST_CHECK_EQUAL(ours, kythira::rdb_dump_value(kythira::rdb_restore_value(redis_small)));

    // A stream with deletions and XSETID keeps its metadata through DUMP,
    // DEL and RESTORE.
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/m", "1-1", "a", "1"}), "$3\r\n1-1\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/m", "2-1", "a", "2", "b", "3"}), "$3\r\n2-1\r\n");
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/m", "3-1", "a", "4"}), "$3\r\n3-1\r\n");
    BOOST_CHECK_EQUAL(call({"XDEL", "sccache/m", "2-1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"XSETID", "sccache/m", "9-9", "ENTRIESADDED", "7"}), "+OK\r\n");
    const auto dump = bulk_body(call({"DUMP", "sccache/m"}));
    rdb_stream want;
    want._entries = {{{1, 1}, {"a", "1"}}, {{3, 1}, {"a", "4"}}};
    want._last_id = {9, 9};
    want._first_id = {1, 1};
    want._max_deleted_id = {2, 1};
    want._entries_added = 7;
    BOOST_CHECK((kythira::rdb_restore_value(dump)._stream == want));
    const auto info = call({"XINFO", "STREAM", "sccache/m"});
    BOOST_CHECK_EQUAL(call({"DEL", "sccache/m"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/m", "0", dump}), "+OK\r\n");
    BOOST_CHECK_EQUAL(bulk_body(call({"DUMP", "sccache/m"})), dump);
    BOOST_CHECK_EQUAL(call({"XINFO", "STREAM", "sccache/m"}), info);
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/m", "*", "z", "1"}).substr(0, 1), "$");

    // An emptied stream stays a key through the round trip.
    BOOST_CHECK_EQUAL(call({"XADD", "sccache/e", "5-5", "a", "1"}), "$3\r\n5-5\r\n");
    BOOST_CHECK_EQUAL(call({"XDEL", "sccache/e", "5-5"}), ":1\r\n");
    const auto empty = bulk_body(call({"DUMP", "sccache/e"}));
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/e2", "0", empty}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/e2"}), "+stream\r\n");
    BOOST_CHECK_EQUAL(call({"XLEN", "sccache/e2"}), ":0\r\n");

    // XGROUP CREATE s g 0 on Redis 7.4.12, after XADD s 1-1 a 1.
    const auto grouped = unhex(
        "150110000000000000000100000000000000011c1c0000000a00010100010101816102000102010001000"
        "101010401ff01010101010000010103677270000081ffffffffffffffff00000c00dd4be77fd3151776");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/g", "0", grouped}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"XINFO", "GROUPS", "sccache/g"}),
                      "*1\r\n*12\r\n$4\r\nname\r\n$3\r\ngrp\r\n$9\r\nconsumers\r\n:0\r\n$"
                      "7\r\npending\r\n:0\r\n$17\r\nlast-delivered-id\r\n$3\r\n0-0\r\n$"
                      "12\r\nentries-read\r\n$-1\r\n$3\r\nlag\r\n:1\r\n");
    // Kythira's DUMP of it restores as the same stream and groups.
    const auto ours_grouped = bulk_body(call({"DUMP", "sccache/g"}));
    BOOST_CHECK((kythira::rdb_restore_value(ours_grouped) == kythira::rdb_restore_value(grouped)));
}

// Task 43 (Requirement 44): DUMP serializes every type as Redis does,
// RESTORE takes it back (and the reference servers' own payloads), MIGRATE
// moves keys to another Redis-protocol server by DUMP + RESTORE and refuses
// a gateway of its own cluster, and OBJECT answers REFCOUNT, IDLETIME, FREQ
// and HELP.
BOOST_AUTO_TEST_CASE(dump_restore_migrate_and_object, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    // DUMP: Redis 7.2's bytes for SET k hello (RDB 11 footer).
    BOOST_CHECK_EQUAL(call({"SET", "sccache/s", "hello"}), "+OK\r\n");
    const auto hello = bulk_body(call({"DUMP", "sccache/s"}));
    BOOST_CHECK_EQUAL(hello, kythira::rdb_dump_value(kythira::rdb_value::make_string("hello")));
    BOOST_CHECK_EQUAL(hello.substr(0, 9), std::string("\x00\x05hello\x0b\x00", 9));
    BOOST_CHECK_EQUAL(call({"DUMP", "sccache/missing"}), "$-1\r\n");

    // Every type round trips through DEL + RESTORE.
    BOOST_CHECK_EQUAL(call({"HSET", "sccache/h", "b", "2", "a", "1"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"SADD", "sccache/x", "m2", "m1", "7"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"RPUSH", "sccache/l", "z", "y", "z"}), ":3\r\n");
    for (const std::string key : {"sccache/s", "sccache/h", "sccache/x", "sccache/l"}) {
        BOOST_TEST_CONTEXT(key) {
            const auto dump = bulk_body(call({"DUMP", key}));
            BOOST_CHECK_EQUAL(call({"RESTORE", key, "0", dump}),
                              "-BUSYKEY Target key name already exists.\r\n");
            BOOST_CHECK_EQUAL(call({"DEL", key}), ":1\r\n");
            BOOST_CHECK_EQUAL(call({"RESTORE", key, "0", dump}), "+OK\r\n");
            BOOST_CHECK_EQUAL(bulk_body(call({"DUMP", key})), dump);
            BOOST_CHECK_EQUAL(call({"RESTORE", key, "0", dump, "REPLACE"}), "+OK\r\n");
        }
    }
    BOOST_CHECK_EQUAL(call({"HGETALL", "sccache/h"}),
                      "*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"SMEMBERS", "sccache/x"}), "*3\r\n$1\r\n7\r\n$2\r\nm1\r\n$2\r\nm2\r\n");
    BOOST_CHECK_EQUAL(call({"LRANGE", "sccache/l", "0", "-1"}),
                      "*3\r\n$1\r\nz\r\n$1\r\ny\r\n$1\r\nz\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/s"}), bulk("hello"));

    // TTLs: relative, absolute, and an absolute one in the past.
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/t", "100000", hello}), "+OK\r\n");
    const auto pttl = std::stoll(call({"PTTL", "sccache/t"}).substr(1));
    BOOST_CHECK(pttl > 90000 && pttl <= 100000);
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/u", "4102444800123", hello, "ABSTTL"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRETIME", "sccache/u"}), ":4102444800123\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/u", "1000", hello, "ABSTTL", "REPLACE"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/u"}), ":0\r\n");

    // A payload Redis 7.2 wrote (HSET h f1 v1 f2 2 f3 "" from the RDB
    // goldens), and the refusals.
    const auto redis_hash = kythira::rdb_dump_value(
        kythira::rdb_value::make_hash({{"f1", "v1", 0}, {"f2", "2", 0}, {"f3", "", 0}}),
        kythira::rdb_format{kythira::rdb_magic::redis, 11});
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/r", "0", redis_hash}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"HGET", "sccache/r", "f1"}), bulk("v1"));
    auto corrupt = hello;
    corrupt[3] = 'X';
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "0", corrupt}),
                      "-ERR DUMP payload version or checksum are wrong\r\n");
    const auto zset = kythira::rdb_dump_wrap(kythira::rdb_type::zset_listpack, "",
                                             kythira::rdb_format{kythira::rdb_magic::redis, 11});
    BOOST_CHECK(call({"RESTORE", "sccache/c", "0", zset}).starts_with("-ERR Bad data format"));
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "-1", hello}),
                      "-ERR Invalid TTL value, must be >= 0\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "0", hello, "FREQ", "256"}),
                      "-ERR Invalid FREQ value, must be >= 0 and <= 255\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "0", hello, "IDLETIME", "5", "FREQ", "1"}),
                      "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "0", hello, "IDLETIME", "5"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"RESTORE", "sccache/c", "0", hello, "NOPE"}), "-ERR syntax error\r\n");

    // OBJECT: computed REFCOUNT, leader-local IDLETIME, no LFU policy.
    BOOST_CHECK_EQUAL(call({"SET", "sccache/n", "100"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "REFCOUNT", "sccache/n"}), ":2147483647\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "REFCOUNT", "sccache/s"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "REFCOUNT", "sccache/h"}), ":1\r\n");
    const auto idle = call({"OBJECT", "IDLETIME", "sccache/s"});
    BOOST_CHECK(idle == ":0\r\n" || idle == ":1\r\n");
    BOOST_CHECK(call({"OBJECT", "FREQ", "sccache/s"}).starts_with("-ERR An LFU maxmemory policy"));
    BOOST_CHECK_EQUAL(call({"OBJECT", "IDLETIME", "sccache/missing"}), "$-1\r\n");
    BOOST_CHECK(call({"OBJECT", "HELP"}).starts_with("*15\r\n+OBJECT <subcommand>"));
    BOOST_CHECK(call({"OBJECT", "NOPE", "sccache/s"}).starts_with("-ERR unknown subcommand"));

    // MIGRATE to a gateway of this cluster: refused, nothing moves.
    const auto own = std::to_string(c->port(c->leader_of(k_sccache_group)));
    BOOST_CHECK(call({"MIGRATE", "127.0.0.1", own, "sccache/s", "0", "1000", "REPLACE"})
                    .starts_with("-ERR MIGRATE to a gateway of this Kythira cluster"));
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/s"}), ":1\r\n");

    // MIGRATE to another cluster's gateway (another Redis-protocol server).
    auto other = typed_cluster();
    const auto there = std::to_string(other->port(1));
    resp_client t(other->port(1));
    BOOST_REQUIRE_EQUAL(t.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"MIGRATE", "127.0.0.1", there, "sccache/missing", "0", "5000", "AUTH2",
                            "ops", "ops-secret"}),
                      "+NOKEY\r\n");
    BOOST_CHECK_EQUAL(call({"MIGRATE", "127.0.0.1", there, "sccache/s", "0", "5000", "COPY",
                            "AUTH2", "ops", "ops-secret"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(t.call({"GET", "sccache/s"}), bulk("hello"));
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/s"}), ":1\r\n");
    // Without REPLACE the target refuses a key it has; the source keeps it.
    BOOST_CHECK_EQUAL(call({"MIGRATE", "127.0.0.1", there, "sccache/s", "0", "5000", "AUTH2", "ops",
                            "ops-secret"}),
                      "-ERR Target instance replied with error: BUSYKEY Target key name already "
                      "exists.\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/s"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"MIGRATE", "127.0.0.1", there, "", "0", "5000", "REPLACE", "AUTH2",
                            "ops", "ops-secret", "KEYS", "sccache/s", "sccache/h", "sccache/l",
                            "sccache/t", "sccache/missing"}),
                      "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/s", "sccache/h", "sccache/l", "sccache/t"}),
                      ":0\r\n");
    BOOST_CHECK_EQUAL(t.call({"HGET", "sccache/h", "a"}), bulk("1"));
    BOOST_CHECK_EQUAL(t.call({"LLEN", "sccache/l"}), ":3\r\n");
    const auto moved_ttl = std::stoll(t.call({"PTTL", "sccache/t"}).substr(1));
    BOOST_CHECK(moved_ttl > 0 && moved_ttl <= 100000);
    BOOST_CHECK(call({"MIGRATE", "127.0.0.1", there, "sccache/x", "0", "5000", "AUTH", "wrong"})
                    .starts_with("-ERR Target instance replied with error:"));
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(
        call({"MIGRATE", "127.0.0.1", there, "sccache/x", "0", "5000", "KEYS", "sccache/x"}),
        "-ERR When using MIGRATE KEYS option, the key argument must be set to the "
        "empty string\r\n");

    // Nobody listening: an I/O error, the key stays.
    const auto closed = std::to_string(kythira::testing::free_port());
    BOOST_CHECK_EQUAL(call({"MIGRATE", "127.0.0.1", closed, "sccache/x", "0", "500"}),
                      "-IOERR error or timeout connecting to the client\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/x"}), ":1\r\n");

    // Read-write users cannot RESTORE or MIGRATE (@dangerous), as in Redis.
    resp_client farm(c->port(1));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(farm.call({"RESTORE", "sccache/f", "0", hello}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(bulk_body(farm.call({"DUMP", "sccache/x"})).empty(), false);
}

// redis-migration-tooling task 2: KYTHIRA.MIGRATE controls over the job
// store, and KYTHIRA.LOAD refused from clients. The import that creates
// jobs (task 3) drives the rest.
BOOST_AUTO_TEST_CASE(migration_job_controls, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "STATUS"}), "*0\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "STATUS", "nope"}),
                      "-ERR no such migration job 'nope'\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "PAUSE", "nope"}),
                      "-ERR no such migration job 'nope'\r\n");
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "BOGUS", "x"}).starts_with("-ERR unknown subcommand"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.LOAD", "R", "sccache/k", "0", "string", "1", "v"}),
                      "-NOPERM KYTHIRA.LOAD is internal to the gateways\r\n");
    BOOST_CHECK_EQUAL(r.call({"GET", "sccache/k"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(
        r.call({"KYTHIRA.RDB", "IMPORT", "dump.rdb"}),
        "-ERR KYTHIRA.RDB needs a migration directory (KYTHIRA_REDIS_MIGRATION_DIR)\r\n");
    resp_client farm(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(farm.call({"KYTHIRA.MIGRATE", "STATUS"}).starts_with("-NOPERM"));
}

// redis-migration-tooling task 11a: a build without CONFIG_REDIS_MIGRATION
// (`_migration` off) answers the tooling's commands as unknown, while the
// server surface (ROLE, WAIT) stays.
BOOST_AUTO_TEST_CASE(migration_commands_need_the_build_option, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._migration = false;
    cfg._migration_dir = KYTHIRA_REDIS_RDB_GOLDEN_DIR;
    auto c = typed_cluster(cfg);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    for (const std::vector<std::string>& argv : {
             std::vector<std::string>{"KYTHIRA.MIGRATE", "STATUS"},
             {"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb"},
             {"REPLICAOF", "127.0.0.1", "1"},
             {"SLAVEOF", "NO", "ONE"},
             {"SYNC"},
             {"PSYNC", "?", "-1"},
             {"REPLCONF", "listening-port", "1"},
         }) {
        BOOST_CHECK_MESSAGE(r.call(argv).starts_with("-ERR unknown command"), argv[0]);
    }
    BOOST_CHECK(r.call({"ROLE"}).starts_with("*3\r\n$6\r\nmaster"));
    BOOST_CHECK_EQUAL(r.call({"WAIT", "0", "0"}), ":0\r\n");
}

// redis-migration-tooling task 3: KYTHIRA.RDB IMPORT of a real Redis
// dump.rdb into the cluster, as a job.
namespace {
/// A field of a KYTHIRA.MIGRATE STATUS map (RESP2: a flat array).
auto status_field(const kythira::redis_reply& map, std::string_view name)
    -> std::optional<kythira::redis_reply> {
    for (std::size_t i = 0; i + 1 < map._elements.size(); i += 2) {
        if (map._elements[i]._text == name) {
            return map._elements[i + 1];
        }
    }
    return std::nullopt;
}
auto status_count(const kythira::redis_reply& map, std::string_view name) -> std::int64_t {
    auto counts = status_field(map, "counts");
    if (!counts) {
        return -1;
    }
    auto v = status_field(*counts, name);
    return v ? v->_integer : 0;
}
}  // namespace

BOOST_AUTO_TEST_CASE(rdb_import_jobs, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._migration_dir = KYTHIRA_REDIS_RDB_GOLDEN_DIR;
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };

    // Paths stay inside the migration directory; object stores wait for
    // credentials by reference.
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.RDB", "IMPORT", "../redis/command_ids.txt"}),
                      "-ERR the path must be inside the migration directory\r\n");
    BOOST_CHECK(r.call({"KYTHIRA.RDB", "IMPORT", "s3://bucket/dump.rdb"})
                    .starts_with("-ERR object-store sources are not supported yet"));
    BOOST_CHECK(r.call({"KYTHIRA.RDB", "IMPORT", "missing.rdb"}).starts_with("-ERR RDB io"));
    BOOST_CHECK(r.call({"KYTHIRA.RDB", "IMPORT", "redis-8.4.keys"})
                    .starts_with("-ERR RDB unsupported_version"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb", "ON-CONFLICT", "x"}),
                      "-ERR ON-CONFLICT must be replace, skip or fail\r\n");

    // DRYRUN writes nothing and reports what the import would do.
    auto dry = status({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb", "DRYRUN", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(dry, "state")->_text, "done");
    BOOST_CHECK_GT(status_count(dry, "keys-written"), 10);
    BOOST_CHECK_EQUAL(status_count(dry, "refused.database"), 4);
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "s:short"}), ":0\r\n");

    // The real import, every key Kythira holds, in both groups.
    auto done = status({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(done, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(done, "keys-written"), status_count(dry, "keys-written"));
    BOOST_CHECK_GT(status_count(done, "refused.unsupported"), 0);
    BOOST_CHECK_EQUAL(status_field(done, "operator")->_text, "ops");
    BOOST_CHECK(!status_field(done, "refusals")->_elements.empty());
    std::ifstream keys(std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-8.4.keys");
    std::string line;
    int checked = 0;
    int fields_with_deadlines = 0;
    while (std::getline(keys, line)) {
        std::istringstream f(line);
        std::string db;
        std::string hexkey;
        std::string exp;
        std::string hexdump;
        f >> db >> hexkey >> exp >> hexdump;
        auto unhex = [](const std::string& h) {
            std::string out;
            for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
                out.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
            }
            return out;
        };
        const auto key = unhex(hexkey);
        const auto serialized = unhex(hexdump);  // parts point into it
        const auto parts = kythira::rdb_dump_unwrap(serialized);
        kythira::rdb_value want;
        try {
            want = kythira::rdb_decode_value(parts._format, parts._type, parts._payload);
        } catch (const kythira::rdb_error& e) {
            BOOST_TEST_CONTEXT(key << ": " << e.what()) {
                BOOST_CHECK_EQUAL(r.call({"EXISTS", key}), ":0\r\n");
            }
            continue;
        }
        if (db != "0") {
            continue;
        }
        fields_with_deadlines += want.has_field_expiry() ? 1 : 0;
        BOOST_TEST_CONTEXT(key) {
            const auto dump = bulk_body(r.call({"DUMP", key}));
            const auto got = kythira::rdb_dump_unwrap(dump);
            auto have = kythira::rdb_decode_value(got._format, got._type, got._payload);
            auto canon = [](kythira::rdb_value v) {
                std::ranges::sort(v._elements);
                std::ranges::sort(v._fields, {}, &kythira::rdb_hash_field::_field);
                return v;
            };
            if (want._kind == kythira::rdb_value_kind::list) {
                BOOST_CHECK(have == want);
            } else {
                BOOST_CHECK(canon(have) == canon(want));
            }
            if (exp != "-1") {
                BOOST_CHECK_EQUAL(r.call({"PEXPIRETIME", key}), ":" + exp + "\r\n");
            }
            ++checked;
        }
    }
    BOOST_CHECK_GT(checked, 15);
    // Hashes with field deadlines arrive with them (task 42).
    BOOST_CHECK_GE(fields_with_deadlines, 3);

    // ON-CONFLICT fail stops at the first key already there; skip counts
    // them; without WAIT the answer is the job id and STATUS follows it.
    auto failed = status({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb", "ON-CONFLICT", "fail", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(failed, "state")->_text, "failed");
    BOOST_CHECK(status_field(failed, "error")->_text.find("stopped at key") != std::string::npos);
    const auto id = bulk_body(
        r.call({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb", "ON-CONFLICT", "skip", "DB", "0"}));
    BOOST_REQUIRE(id.starts_with("rdb-import-"));
    kythira::redis_reply skipped;
    for (int i = 0; i < 500; ++i) {
        skipped = status({"KYTHIRA.MIGRATE", "STATUS", id});
        if (status_field(skipped, "state")->_text == "done") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_EQUAL(status_field(skipped, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(skipped, "keys-written"), 0);
    BOOST_CHECK_EQUAL(status_count(skipped, "keys-skipped-existing"),
                      status_count(done, "keys-written"));
    BOOST_CHECK_EQUAL(status_count(skipped, "keys-other-db"), 4);
    BOOST_CHECK_EQUAL(status({"KYTHIRA.MIGRATE", "STATUS"})._elements.size(), 4U);
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "CANCEL", id}).starts_with("-ERR migration job"));

    // An operator outside the admin role cannot import.
    resp_client farm(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(farm.call({"KYTHIRA.RDB", "IMPORT", "redis-8.4.rdb"}).starts_with("-NOPERM"));
}

// redis-migration-tooling task 10 (Requirement 14.1): the backups that
// ElastiCache (Redis OSS 7.1, Valkey 9.1) and MemoryDB (Redis OSS 7.1,
// Valkey 7.3) wrote, checked in under golden/rdb/aws/ with their engine,
// version and date (*.txt), imported into a fresh cluster each and every
// key verified against the key listing of the seed the service loaded
// (redis_rdb_golden_test checks that each backup holds exactly its seed).
namespace {
struct listed_key {
    std::uint64_t _db = 0;
    std::string _key;
    std::int64_t _expire_ms = -1;
    std::string _dump;
};

auto read_listing(const std::string& path) -> std::vector<listed_key> {
    const auto unhex = [](const std::string& h) {
        std::string out;
        for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
            out.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
        }
        return out;
    };
    std::vector<listed_key> out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream f(line);
        std::string db;
        std::string key;
        std::string exp;
        std::string dump;
        f >> db >> key >> exp >> dump;
        out.push_back({std::stoull(db), unhex(key), std::stoll(exp), unhex(dump)});
    }
    return out;
}
}  // namespace

BOOST_AUTO_TEST_CASE(managed_service_backups_import_and_verify, *boost::unit_test::timeout(480)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    struct backup {
        const char* _file;
        const char* _seed;
        bool _db0_only;  // MemoryDB holds only database 0
    };
    const std::vector<backup> backups = {
        {"aws/elasticache-redis-7.1.0.rdb", "redis-7.2", false},
        {"aws/elasticache-valkey-9.1.0.rdb", "valkey-8.0", false},
        {"aws/memorydb-redis-7.1.1.rdb", "redis-7.2", true},
        {"aws/memorydb-valkey-7.3.0.rdb", "valkey-8.0", true},
    };
    const auto now_ms = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    };
    for (const auto& b : backups) {
        BOOST_TEST_CONTEXT(b._file) {
            redis_gateway_config cfg;
            cfg._migration_dir = KYTHIRA_REDIS_RDB_GOLDEN_DIR;
            auto c = typed_cluster(cfg);
            raise_both_groups(*c);
            resp_client r(c->port(c->leader_of(k_sccache_group)));
            BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
            auto tree =
                kythira::parse_resp2_reply(r.call({"KYTHIRA.RDB", "IMPORT", b._file, "WAIT"}));
            BOOST_REQUIRE(tree.has_value());
            BOOST_REQUIRE_EQUAL(status_field(*tree, "state")->_text, "done");

            std::int64_t decodable = 0;
            std::int64_t other_db = 0;
            std::int64_t unsupported = 0;
            std::int64_t expired = 0;
            for (const auto& k : read_listing(std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/" +
                                              b._seed + ".keys")) {
                if (b._db0_only && k._db != 0) {
                    continue;  // never in the backup
                }
                BOOST_TEST_CONTEXT("db " << k._db << " key " << k._key) {
                    if (k._db != 0) {
                        ++other_db;  // one database until multiple databases ship
                        continue;
                    }
                    const auto parts = kythira::rdb_dump_unwrap(k._dump);
                    kythira::rdb_value want;
                    try {
                        want =
                            kythira::rdb_decode_value(parts._format, parts._type, parts._payload);
                    } catch (const kythira::rdb_error&) {
                        ++unsupported;  // a type Kythira does not hold yet
                        BOOST_CHECK_EQUAL(r.call({"EXISTS", k._key}), ":0\r\n");
                        continue;
                    }
                    if (k._expire_ms >= 0 && k._expire_ms <= now_ms()) {
                        ++expired;
                        BOOST_CHECK_EQUAL(r.call({"EXISTS", k._key}), ":0\r\n");
                        continue;
                    }
                    const auto dump = bulk_body(r.call({"DUMP", k._key}));
                    BOOST_REQUIRE(!dump.empty());
                    const auto got = kythira::rdb_dump_unwrap(dump);
                    auto have = kythira::rdb_decode_value(got._format, got._type, got._payload);
                    BOOST_CHECK(kythira::redis_verify_digest(have) ==
                                kythira::redis_verify_digest(want));
                    if (k._expire_ms >= 0) {
                        BOOST_CHECK_EQUAL(r.call({"PEXPIRETIME", k._key}),
                                          ":" + std::to_string(k._expire_ms) + "\r\n");
                    } else {
                        BOOST_CHECK_EQUAL(r.call({"PEXPIRETIME", k._key}), ":-1\r\n");
                    }
                    ++decodable;
                }
            }
            BOOST_TEST_MESSAGE(b._file << ": " << decodable << " keys verified, " << unsupported
                                       << " of unsupported types, " << other_db
                                       << " in other databases, " << expired << " expired");
            BOOST_CHECK_GT(decodable, 15);
            BOOST_CHECK_EQUAL(status_count(*tree, "keys-written"), decodable);
            BOOST_CHECK_EQUAL(r.call({"DBSIZE"}), ":" + std::to_string(decodable) + "\r\n");
            if (b._db0_only) {
                BOOST_CHECK_EQUAL(other_db, 0);
            } else {
                BOOST_CHECK_GT(other_db, 0);
            }
        }
    }
}

// redis-migration-tooling task 4: KYTHIRA.RDB EXPORT writes what the
// cluster holds as an RDB file another server loads; reading it back gives
// every key, and importing it gives the same keyspace.
BOOST_AUTO_TEST_CASE(rdb_export_round_trip, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    namespace fs = std::filesystem;
    const auto dir = kythira::testing::fast_scratch_root() /
                     ("kythira-rdb-export-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir / "out");
    fs::copy_file(fs::path(KYTHIRA_REDIS_RDB_GOLDEN_DIR) / "redis-8.4.rdb", dir / "in.rdb");
    struct cleanup {
        fs::path _dir;
        ~cleanup() {
            std::error_code ec;
            fs::remove_all(_dir, ec);
        }
    } guard{dir};
    redis_gateway_config cfg;
    cfg._migration_dir = dir.string();
    auto c = typed_cluster(cfg);
    raise_both_groups(*c);
    // The export reads this node's replicas; on the group it leads (keys
    // from "m", where zz:after lives) after a read barrier.
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    auto imported = status({"KYTHIRA.RDB", "IMPORT", "in.rdb", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(imported, "state")->_text, "done");
    BOOST_CHECK_EQUAL(r.call({"SET", "zz:after", "late"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"PEXPIREAT", "zz:after", "4102444800500"}), ":1\r\n");

    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.RDB", "EXPORT", "out.rdb", "VERSION", "9"}),
                      "-ERR VERSION must be 10, 11, 12 or 80\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.RDB", "EXPORT", "nowhere/out.rdb"}),
                      "-ERR the destination's directory does not exist\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.RDB", "EXPORT", "../out.rdb"}),
                      "-ERR the path must be inside the migration directory\r\n");

    for (const auto* version : {"11", "10", "12", "80"}) {
        BOOST_TEST_CONTEXT("VERSION " << version) {
            const std::string name = std::string("out/v") + version + ".rdb";
            auto done = status({"KYTHIRA.RDB", "EXPORT", name, "VERSION", version, "WAIT"});
            BOOST_REQUIRE_MESSAGE(status_field(done, "state")->_text == "done",
                                  status_field(done, "error")->_text);
            const auto written = status_count(done, "keys-written");
            // RDB 10 and 11 cannot hold field deadlines (Redis 7.4 added
            // them in RDB 12), so the three hx: hashes are left out and
            // named; 12 and Valkey's 80 carry them.
            const bool old_rdb = std::string(version) == "10" || std::string(version) == "11";
            BOOST_CHECK_EQUAL(status_count(done, "keys-refused"), old_rdb ? 3 : 0);
            BOOST_CHECK_EQUAL(written, status_count(imported, "keys-written") + 1 -
                                           status_count(done, "keys-refused"));
            BOOST_CHECK_EQUAL(status_count(done, "groups"), 2);
            // Nothing but the file is left behind.
            BOOST_CHECK_EQUAL(
                std::distance(fs::directory_iterator(dir / "out"), fs::directory_iterator{}),
                std::string(version) == "11"   ? 1
                : std::string(version) == "10" ? 2
                : std::string(version) == "12" ? 3
                                               : 4);
            kythira::rdb_file_source src((dir / name).string());
            kythira::rdb_reader reader(src);
            BOOST_CHECK_EQUAL(reader.format()._version, std::stoi(version));
            int keys = 0;
            int groups = 0;
            bool per_group = false;
            while (auto rec = reader.next()) {
                if (const auto* aux = std::get_if<kythira::rdb_aux>(&*rec)) {
                    groups += aux->_key == "kythira-group" ? 1 : 0;
                    per_group |= aux->_key == "kythira-consistency" && aux->_value == "per-group";
                }
                const auto* k = std::get_if<kythira::rdb_key>(&*rec);
                if (k == nullptr) {
                    continue;
                }
                ++keys;
                BOOST_TEST_CONTEXT(k->_key) {
                    const auto value =
                        kythira::rdb_decode_value(reader.format(), k->_type, k->_payload);
                    const auto mine =
                        kythira::rdb_dump_value(value, kythira::rdb_dump_format_for(value));
                    const auto theirs = bulk_body(r.call({"DUMP", k->_key}));
                    // Same value: DUMP writes RDB 11, so compare decoded.
                    const auto a = kythira::rdb_dump_unwrap(mine);
                    const auto b = kythira::rdb_dump_unwrap(theirs);
                    auto canon = [](kythira::rdb_value v) {
                        if (v._kind != kythira::rdb_value_kind::list) {
                            std::ranges::sort(v._elements);
                        }
                        std::ranges::sort(v._fields, {}, &kythira::rdb_hash_field::_field);
                        return v;
                    };
                    BOOST_CHECK(canon(kythira::rdb_decode_value(a._format, a._type, a._payload)) ==
                                canon(kythira::rdb_decode_value(b._format, b._type, b._payload)));
                    const auto pexp = r.call({"PEXPIRETIME", k->_key});
                    BOOST_CHECK_EQUAL(pexp, k->_expire_ms
                                                ? ":" + std::to_string(*k->_expire_ms) + "\r\n"
                                                : std::string(":-1\r\n"));
                }
            }
            BOOST_CHECK_EQUAL(keys, written);
            BOOST_CHECK_EQUAL(groups, 2);
            BOOST_CHECK(per_group);
        }
    }

    // The export imports back: skip finds every key already there (RDB 12
    // holds every key, field deadlines too).
    auto again = status({"KYTHIRA.RDB", "IMPORT", "out/v12.rdb", "ON-CONFLICT", "skip", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(again, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(again, "keys-skipped-existing"),
                      status_count(imported, "keys-written") + 1);
    BOOST_CHECK_EQUAL(status_count(again, "keys-refused"), 0);

    // DB 3 has no keys; an async export answers its job id.
    auto empty = status({"KYTHIRA.RDB", "EXPORT", "out/db3.rdb", "DB", "3", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(empty, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(empty, "keys-written"), 0);
    const auto id = bulk_body(r.call({"KYTHIRA.RDB", "EXPORT", "out/async.rdb"}));
    BOOST_CHECK(id.starts_with("rdb-export-"));
    for (int i = 0; i < 500; ++i) {
        if (status_field(status({"KYTHIRA.MIGRATE", "STATUS", id}), "state")->_text == "done") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK(fs::exists(dir / "out" / "async.rdb"));
    // KYTHIRA_RDB_EXPORT_KEEP=DIR keeps the exports for
    // golden/rdb/generate_rdb_goldens.py --load-check (Requirement 4.3).
    if (const char* keep = std::getenv("KYTHIRA_RDB_EXPORT_KEEP")) {
        fs::create_directories(keep);
        fs::copy(dir / "out", keep,
                 fs::copy_options::overwrite_existing | fs::copy_options::recursive);
    }
}

// redis-migration-tooling task 5: inbound replication (REPLICAOF).
namespace {
/// A scripted Redis primary: it answers a replica's handshake, then sends
/// whatever the test gives it, and reads the replica's acknowledgements.
class fake_primary {
public:
    using tcp = boost::asio::ip::tcp;

    fake_primary() : _acceptor(_io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)) {}

    [[nodiscard]] auto port() const -> std::uint16_t { return _acceptor.local_endpoint().port(); }

    /// Take the replica's next connection and answer up to its PSYNC,
    /// which is returned unanswered.
    auto accept() -> std::vector<std::string> {
        _sock.emplace(_io);
        _acceptor.accept(*_sock);
        _parser = kythira::resp_parser{};
        _pending.clear();
        for (;;) {
            auto argv = read_command();
            const auto name = kythira::resp_to_upper(argv.front());
            if (name == "PSYNC") {
                return argv;
            }
            send(name == "PING" ? "+PONG\r\n" : "+OK\r\n");
        }
    }

    void send(const std::string& bytes) { boost::asio::write(*_sock, boost::asio::buffer(bytes)); }

    /// The replica's next command.
    auto read_command() -> std::vector<std::string> {
        while (_pending.empty()) {
            std::array<char, 4096> chunk{};
            const auto n = _sock->read_some(boost::asio::buffer(chunk));
            for (auto& c : _parser.consume(std::string_view(chunk.data(), n))) {
                _pending.push_back(std::move(c._argv));
            }
        }
        auto out = std::move(_pending.front());
        _pending.erase(_pending.begin());
        return out;
    }

    /// The first `REPLCONF ACK` at or past `offset`.
    auto wait_ack(std::int64_t offset) -> std::int64_t {
        for (;;) {
            auto argv = read_command();
            if (argv.size() == 3 && kythira::resp_iequals(argv[0], "REPLCONF") &&
                kythira::resp_iequals(argv[1], "ACK") && std::stoll(argv[2]) >= offset) {
                return std::stoll(argv[2]);
            }
        }
    }

    void drop() {
        boost::system::error_code ec;
        (void)_sock->shutdown(tcp::socket::shutdown_both, ec);
        (void)_sock->close(ec);
    }

private:
    boost::asio::io_context _io;
    tcp::acceptor _acceptor;
    std::optional<tcp::socket> _sock;
    kythira::resp_parser _parser;
    std::vector<std::vector<std::string>> _pending;
};

auto info_field(const std::string& info, std::string_view name) -> std::string {
    const auto at = info.find("\n" + std::string(name) + ":");
    if (at == std::string::npos) {
        return {};
    }
    const auto from = at + name.size() + 2;
    return info.substr(from, info.find('\r', from) - from);
}
}  // namespace

BOOST_AUTO_TEST_CASE(replicate_in_from_a_primary, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    redis_gateway_config cfg;
    auto c = typed_cluster(cfg);
    const auto node = c->leader_of(k_sccache_group);
    resp_client r(c->port(node));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto info = [&] { return bulk_body(r.call({"INFO", "replication"})); };
    const auto status = [&](const std::string& id) {
        auto tree = kythira::parse_resp2_reply(r.call({"KYTHIRA.MIGRATE", "STATUS", id}));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };

    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "h"}),
                      "-ERR wrong number of arguments for 'replicaof' command\r\n");
    BOOST_CHECK_EQUAL(r.call({"ROLE"}), "*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n");
    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(info_field(info(), "role"), "master");
    BOOST_CHECK(r.call({"REPLICAOF", "127.0.0.1", std::to_string(c->port(node))})
                    .starts_with("-ERR REPLICAOF a gateway of this Kythira cluster"));
    // A key the primary does not hold stays: a full sync replaces keys, it
    // does not empty the cluster first.
    BOOST_CHECK_EQUAL(r.call({"SET", "local:keep", "1"}), "+OK\r\n");

    fake_primary p;
    BOOST_CHECK_EQUAL(r.call({"SLAVEOF", "127.0.0.1", std::to_string(p.port())}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "127.0.0.1", std::to_string(p.port())}),
                      "+OK Already connected to specified master\r\n");
    const std::vector<std::string> first_psync{"PSYNC", "?", "-1"};
    BOOST_CHECK(p.accept() == first_psync);
    std::ifstream in(std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-8.4.rdb",
                     std::ios::binary);
    const std::string rdb((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const std::string replid = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c";
    p.send("+FULLRESYNC " + replid + " 100\r\n\n$" + std::to_string(rdb.size()) + "\r\n" + rdb);
    BOOST_CHECK_EQUAL(p.wait_ack(100), 100);

    // Client writes are refused; reads work.
    BOOST_CHECK_EQUAL(r.call({"SET", "x", "1"}),
                      "-READONLY You can't write against a read only replica.\r\n");
    BOOST_CHECK_EQUAL(r.call({"GET", "local:keep"}), bulk("1"));

    const auto e = resp_client::encode;
    const auto getack = e({"REPLCONF", "GETACK", "*"});
    const auto stream = e({"SELECT", "0"}) + e({"SET", "rep:a", "1"}) + e({"MULTI"}) +
                        e({"SET", "rep:b", "2"}) + e({"INCR", "rep:n"}) + e({"EXEC"}) +
                        e({"SELECT", "3"}) + e({"SET", "rep:other", "1"}) + e({"SELECT", "0"}) +
                        e({"DEL", "s:short"}) + e({"PING"}) + getack;
    p.send(stream);
    const auto offset = 100 + static_cast<std::int64_t>(stream.size());
    // GETACK is answered with the offset before it.
    BOOST_CHECK_EQUAL(p.wait_ack(offset - static_cast<std::int64_t>(getack.size())),
                      offset - static_cast<std::int64_t>(getack.size()));
    BOOST_CHECK_EQUAL(p.wait_ack(offset), offset);
    BOOST_CHECK_EQUAL(r.call({"GET", "rep:a"}), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"GET", "rep:b"}), bulk("2"));
    BOOST_CHECK_EQUAL(r.call({"GET", "rep:n"}), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "rep:other"}), ":0\r\n");
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "s:short"}), ":0\r\n");
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "local:keep"}), ":1\r\n");

    auto text = info();
    BOOST_CHECK_EQUAL(info_field(text, "role"), "slave");
    BOOST_CHECK_EQUAL(info_field(text, "master_port"), std::to_string(p.port()));
    BOOST_CHECK_EQUAL(info_field(text, "master_link_status"), "up");
    BOOST_CHECK_EQUAL(info_field(text, "master_replid"), replid);
    BOOST_CHECK_EQUAL(info_field(text, "slave_repl_offset"), std::to_string(offset));
    BOOST_CHECK(r.call({"ROLE"}).starts_with("*5\r\n$5\r\nslave\r\n$9\r\n127.0.0.1\r\n"));
    const auto job = info_field(text, "kythira_replication_job");
    BOOST_CHECK(job.starts_with("replicate-in-"));

    // A lost link resumes with PSYNC after the last applied byte.
    p.drop();
    const std::vector<std::string> resume{"PSYNC", replid, std::to_string(offset + 1)};
    BOOST_CHECK(p.accept() == resume);
    const auto more = e({"SET", "rep:c", "3"});
    p.send("+CONTINUE\r\n" + more);
    const auto offset2 = offset + static_cast<std::int64_t>(more.size());
    BOOST_CHECK_EQUAL(p.wait_ack(offset2), offset2);
    BOOST_CHECK_EQUAL(r.call({"GET", "rep:c"}), bulk("3"));

    auto st = status(job);
    BOOST_CHECK_EQUAL(status_field(st, "kind")->_text, "replicate-in");
    BOOST_CHECK_EQUAL(status_field(st, "state")->_text, "running");
    BOOST_CHECK_EQUAL(status_count(st, "full-syncs"), 1);
    BOOST_CHECK_EQUAL(status_count(st, "partial-syncs"), 1);
    BOOST_CHECK_EQUAL(status_count(st, "transactions"), 1);
    BOOST_CHECK_EQUAL(status_count(st, "commands-other-db"), 1);
    BOOST_CHECK_GE(status_count(st, "commands-applied"), 5);
    BOOST_CHECK_GT(status_count(st, "sync.keys-written"), 10);

    if (!cfg._transactions) {
        // A block across groups cannot apply whole without transactions:
        // the job fails and the cluster stays read-only until NO ONE.
        p.send(e({"MULTI"}) + e({"SET", "a:x", "1"}) + e({"SET", "z:y", "1"}) + e({"EXEC"}));
        for (int i = 0; i < 500 && status_field(status(job), "state")->_text != "failed"; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        st = status(job);
        BOOST_CHECK_EQUAL(status_field(st, "state")->_text, "failed");
        BOOST_CHECK(status_field(st, "error")->_text.starts_with("CROSSSLOT"));
        BOOST_CHECK_EQUAL(r.call({"EXISTS", "a:x"}), ":0\r\n");
        BOOST_CHECK(r.call({"SET", "x", "1"}).starts_with("-READONLY"));
        BOOST_CHECK_EQUAL(info_field(info(), "master_link_status"), "down");
    }

    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "x", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"ROLE"}), "*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n");
    BOOST_CHECK_EQUAL(info_field(info(), "role"), "master");
    if (cfg._transactions) {
        BOOST_CHECK_EQUAL(status_field(status(job), "state")->_text, "done");
    }
}

// A write the cluster keeps answering "retry" (no group can commit) is
// not skipped: the replica drops the link instead of moving its offset
// past it, and the write lands once the primary sends it again.
BOOST_AUTO_TEST_CASE(replicate_in_keeps_a_write_the_cluster_cannot_take_yet,
                     *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    redis_gateway_config cfg;
    auto c = typed_cluster(cfg);
    const auto node = c->leader_of(k_sccache_group);
    resp_client r(c->port(node));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");

    fake_primary p;
    BOOST_REQUIRE_EQUAL(r.call({"REPLICAOF", "127.0.0.1", std::to_string(p.port())}), "+OK\r\n");
    BOOST_REQUIRE(p.accept() == (std::vector<std::string>{"PSYNC", "?", "-1"}));
    std::ifstream in(std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-8.4.rdb",
                     std::ios::binary);
    const std::string rdb((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const std::string replid = "2a3b4c5d6e7f80912a3b4c5d6e7f80912a3b4c5d";
    p.send("+FULLRESYNC " + replid + " 100\r\n\n$" + std::to_string(rdb.size()) + "\r\n" + rdb);
    BOOST_REQUIRE_EQUAL(p.wait_ack(100), 100);

    const auto write = resp_client::encode({"SET", "rep:deferred", "1"});
    const std::int64_t before = 100;
    const auto after = before + static_cast<std::int64_t>(write.size());
    c->partition_all();
    p.send(write);
    // Until the replica gives up on the write it acknowledges only what it
    // applied; then it must drop the link, not acknowledge past the write.
    bool dropped = false;
    try {
        for (;;) {
            auto argv = p.read_command();
            if (argv.size() == 3 && kythira::resp_iequals(argv[0], "REPLCONF") &&
                kythira::resp_iequals(argv[1], "ACK")) {
                BOOST_REQUIRE_MESSAGE(std::stoll(argv[2]) < after,
                                      "the replica acknowledged a write it never made");
            }
        }
    } catch (const boost::system::system_error&) {
        dropped = true;
    }
    BOOST_REQUIRE(dropped);
    c->heal_partitions();
    BOOST_REQUIRE(c->await_all_leaders(std::chrono::seconds{30}));
    BOOST_CHECK(p.accept() ==
                (std::vector<std::string>{"PSYNC", replid, std::to_string(before + 1)}));
    p.send("+CONTINUE\r\n" + write);
    BOOST_CHECK_EQUAL(p.wait_ack(after), after);
    BOOST_CHECK_EQUAL(r.call({"GET", "rep:deferred"}), bulk("1"));
    const auto job =
        info_field(bulk_body(r.call({"INFO", "replication"})), "kythira_replication_job");
    auto st = kythira::parse_resp2_reply(r.call({"KYTHIRA.MIGRATE", "STATUS", job}));
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK_GE(status_count(*st, "commands-deferred"), 1);
    BOOST_CHECK_EQUAL(status_count(*st, "commands-failed"), 0);
    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
}

// A proposal that timed out may still commit: with every Raft link cut,
// each of the worker's attempts at one RPUSH stays in the leader's log and
// all of them commit once the cluster heals, and the primary sends the
// command again after the resync. At level 6 the stream fence lets one of
// them apply (redis_stream_fence.hpp).
BOOST_AUTO_TEST_CASE(replicate_in_applies_a_retried_write_once, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < kythira::k_redis_fence_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    redis_gateway_config cfg;
    auto c = typed_cluster(cfg);
    const auto node = c->leader_of(k_sccache_group);
    resp_client r(c->port(node));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    // This cluster has no catalog group, which UPGRADE founds from level 4
    // on, so the peers' gate hop raises the key's group alone.
    resp_client peer(c->port(node));
    BOOST_REQUIRE_EQUAL(peer.auth("kythira-internal", "internal-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(peer.call({"KYTHIRA.FORMAT", "GATE",
                                   std::to_string(kythira::k_redis_fence_level), "rep:once"}),
                        "+OK\r\n");
    fake_primary p;
    BOOST_REQUIRE_EQUAL(r.call({"REPLICAOF", "127.0.0.1", std::to_string(p.port())}), "+OK\r\n");
    BOOST_REQUIRE(p.accept() == (std::vector<std::string>{"PSYNC", "?", "-1"}));
    std::ifstream in(std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-8.4.rdb",
                     std::ios::binary);
    const std::string rdb((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const std::string replid = "2a3b4c5d6e7f80912a3b4c5d6e7f80912a3b4c5d";
    p.send("+FULLRESYNC " + replid + " 100\r\n\n$" + std::to_string(rdb.size()) + "\r\n" + rdb);
    BOOST_REQUIRE_EQUAL(p.wait_ack(100), 100);
    const auto write = resp_client::encode({"RPUSH", "rep:once", "x"});
    const auto after = 100 + static_cast<std::int64_t>(write.size());
    c->partition_all();
    p.send(write);
    // The worker gives up and drops the link (it acknowledges nothing past
    // the write meanwhile).
    try {
        for (;;) {
            (void)p.read_command();
        }
    } catch (const boost::system::system_error&) {
    }
    c->heal_partitions();
    BOOST_REQUIRE(c->await_all_leaders(std::chrono::seconds{30}));
    BOOST_CHECK(p.accept() == (std::vector<std::string>{"PSYNC", replid, "101"}));
    p.send("+CONTINUE\r\n" + write);
    BOOST_CHECK_EQUAL(p.wait_ack(after), after);
    BOOST_CHECK_EQUAL(r.call({"LLEN", "rep:once"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
}

namespace {
/// A redis-server (or valkey-server) that KYTHIRA_REDIS_SERVER names, on a
/// free port without persistence, in a directory of its own (a replica
/// that loads its sync from disk writes the file there); nullopt when the
/// variable is unset.
class redis_server_process {
public:
    static auto start(const std::vector<std::string>& extra = {})
        -> std::unique_ptr<redis_server_process> {
        const char* bin = std::getenv("KYTHIRA_REDIS_SERVER");
        if (bin == nullptr || *bin == '\0') {
            return nullptr;
        }
        auto p = std::unique_ptr<redis_server_process>(new redis_server_process());
        p->_port = kythira::testing::free_port();
        p->_dir =
            std::filesystem::temp_directory_path() /
            ("kythira-redis-server-" + std::to_string(::getpid()) + "-" + std::to_string(p->_port));
        std::filesystem::create_directories(p->_dir);
        p->_pid = ::fork();
        BOOST_REQUIRE(p->_pid >= 0);
        if (p->_pid == 0) {
            std::vector<std::string> args{bin,
                                          "--port",
                                          std::to_string(p->_port),
                                          "--bind",
                                          "127.0.0.1",
                                          "--save",
                                          "",
                                          "--appendonly",
                                          "no",
                                          "--repl-diskless-sync-delay",
                                          "0",
                                          "--dir",
                                          p->_dir.string()};
            args.insert(args.end(), extra.begin(), extra.end());
            std::vector<char*> argv;
            for (auto& a : args) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);
            ::execvp(bin, argv.data());
            ::_exit(127);
        }
        for (int i = 0; i < 200 && !p->_client; ++i) {
            try {
                p->_client = std::make_unique<resp_client>(p->_port);
            } catch (const std::exception&) {
                std::this_thread::sleep_for(std::chrono::milliseconds{25});
            }
        }
        BOOST_REQUIRE(p->_client);
        return p;
    }
    redis_server_process(const redis_server_process&) = delete;
    auto operator=(const redis_server_process&) -> redis_server_process& = delete;
    redis_server_process(redis_server_process&&) = delete;
    auto operator=(redis_server_process&&) -> redis_server_process& = delete;
    ~redis_server_process() {
        _client.reset();
        ::kill(_pid, SIGTERM);
        int st = 0;
        ::waitpid(_pid, &st, 0);
        std::error_code ec;
        std::filesystem::remove_all(_dir, ec);
    }
    [[nodiscard]] auto port() const -> std::uint16_t { return _port; }
    [[nodiscard]] auto client() -> std::unique_ptr<resp_client>& { return _client; }

private:
    redis_server_process() = default;
    std::filesystem::path _dir;
    std::uint16_t _port = 0;
    pid_t _pid = -1;
    std::unique_ptr<resp_client> _client;
};
}  // namespace

// The same against a real redis-server when KYTHIRA_REDIS_SERVER names one
// (a disk-less sync, Redis's default, and a partial resync after the
// primary drops the link).
BOOST_AUTO_TEST_CASE(replicate_in_from_redis_server, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto server = redis_server_process::start();
    if (!server) {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
        return;
    }
    const auto port = server->port();
    auto& src = server->client();
    BOOST_CHECK_EQUAL(src->call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"HSET", "h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src->call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src->call({"ZADD", "z", "1", "m"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");

    auto c = typed_cluster();
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto wait_for = [&](const std::vector<std::string>& argv, const std::string& want) {
        std::string got;
        for (int i = 0; i < 1000; ++i) {
            got = r.call(argv);
            if (got == want) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return got;
    };
    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "127.0.0.1", std::to_string(port)}), "+OK\r\n");
    BOOST_CHECK_EQUAL(wait_for({"GET", "s"}, bulk("1")), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"HGET", "h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(r.call({"SCARD", "set"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"LRANGE", "l", "0", "-1"}), "*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "z"}), ":0\r\n");  // sorted sets wait for Kythira
    BOOST_CHECK(r.call({"PTTL", "ttl"}) != ":-1\r\n");

    // The stream: a transaction (its keys in one group, since transactions
    // are off here), a delete, an expiry, a hash field.
    BOOST_CHECK_EQUAL(src->call({"MULTI"}), "+OK\r\n");
    (void)src->call({"INCR", "n"});
    (void)src->call({"RPUSH", "q", "w"});
    BOOST_CHECK(src->call({"EXEC"}).starts_with("*2"));
    BOOST_CHECK_EQUAL(src->call({"DEL", "set"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"EXPIRE", "s", "1000"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"HSET", "h", "g", "w"}), ":1\r\n");
    BOOST_CHECK_EQUAL(wait_for({"HGET", "h", "g"}, bulk("w")), bulk("w"));
    BOOST_CHECK_EQUAL(r.call({"GET", "n"}), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"LRANGE", "q", "0", "-1"}), "*1\r\n$1\r\nw\r\n");
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "set"}), ":0\r\n");
    const auto ttl = r.call({"TTL", "s"});
    BOOST_CHECK(ttl == ":1000\r\n" || ttl == ":999\r\n");

    // The primary drops its replica; it comes back with a partial resync.
    BOOST_CHECK(src->call({"CLIENT", "KILL", "TYPE", "replica"}).starts_with(":"));
    BOOST_CHECK_EQUAL(src->call({"SET", "after", "kill"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(wait_for({"GET", "after"}, bulk("kill")), bulk("kill"));
    const auto text = bulk_body(r.call({"INFO", "replication"}));
    BOOST_CHECK_EQUAL(info_field(text, "kythira_replication_full_syncs"), "1");
    BOOST_CHECK_EQUAL(info_field(text, "kythira_replication_partial_syncs"), "1");
    // Kythira's acknowledged offset is the primary's.
    const auto src_info = bulk_body(src->call({"INFO", "replication"}));
    BOOST_CHECK_EQUAL(info_field(src_info, "connected_slaves"), "1");
    // The handshake asked what the primary is (Requirement 1.5).
    {
        auto job = kythira::parse_resp2_reply(
            r.call({"KYTHIRA.MIGRATE", "STATUS", info_field(text, "kythira_replication_job")}));
        BOOST_REQUIRE(job.has_value());
        auto options = status_field(*job, "options");
        BOOST_REQUIRE(options.has_value());
        auto peer = status_field(*options, "peer");
        BOOST_REQUIRE(peer.has_value());
        BOOST_TEST_MESSAGE("peer " << peer->_text);
        BOOST_CHECK(peer->_text.starts_with("redis ") || peer->_text.starts_with("valkey "));
    }

    BOOST_CHECK_EQUAL(r.call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "mine"}), "+OK\r\n");
}

// redis-migration-tooling task 6: an external replica of a gateway. A
// scripted replica checks the protocol byte by byte: the full sync (both
// framings), the stream of effects, ACKs and WAIT, INFO and ROLE, and a
// resume with +CONTINUE.
namespace {
using tcp = boost::asio::ip::tcp;

class fake_replica {
public:
    explicit fake_replica(std::uint16_t port) : _sock(_io) {
        _sock.connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port));
    }

    auto call(const std::vector<std::string>& argv) -> std::string {
        send(resp_client::encode(argv));
        return line() + "\r\n";
    }

    void send(const std::string& bytes) { boost::asio::write(_sock, boost::asio::buffer(bytes)); }

    /// One CRLF-terminated line, without the CRLF.
    auto line() -> std::string {
        for (;;) {
            if (const auto at = _buf.find("\r\n"); at != std::string::npos) {
                auto out = _buf.substr(0, at);
                _buf.erase(0, at + 2);
                return out;
            }
            fill();
        }
    }

    /// Exactly `n` bytes.
    auto bytes(std::size_t n) -> std::string {
        while (_buf.size() < n) {
            fill();
        }
        auto out = _buf.substr(0, n);
        _buf.erase(0, n);
        return out;
    }

    /// The snapshot after +FULLRESYNC, in either framing.
    auto snapshot() -> std::string {
        const auto head = line();
        BOOST_REQUIRE(head.starts_with("$"));
        if (head.starts_with("$EOF:")) {
            const auto mark = head.substr(5);
            BOOST_REQUIRE_EQUAL(mark.size(), 40U);
            for (;;) {
                if (const auto at = _buf.find(mark); at != std::string::npos) {
                    auto out = _buf.substr(0, at);
                    _buf.erase(0, at + mark.size());
                    return out;
                }
                fill();
            }
        }
        return bytes(std::stoull(head.substr(1)));
    }

    /// The stream's next command; its bytes count toward the offset.
    auto command() -> std::vector<std::string> {
        for (;;) {
            if (!_pending.empty()) {
                auto out = std::move(_pending.front());
                _pending.erase(_pending.begin());
                return out;
            }
            if (!_buf.empty()) {
                _offset += static_cast<std::int64_t>(_buf.size());
                for (auto& c : _parser.consume(std::string_view(_buf))) {
                    _pending.push_back(std::move(c._argv));
                }
                _buf.clear();
                continue;
            }
            fill();
        }
    }

    /// The next command other than PING and REPLCONF GETACK.
    auto write() -> std::vector<std::string> {
        for (;;) {
            auto c = command();
            if (c.front() != "PING" && c.front() != "REPLCONF") {
                return c;
            }
        }
    }

    /// Bytes of the stream consumed so far (complete commands only: the
    /// test reads whole commands).
    [[nodiscard]] auto offset() const -> std::int64_t { return _offset; }
    void start_offset(std::int64_t o) { _offset = o; }

    void ack() { send(resp_client::encode({"REPLCONF", "ACK", std::to_string(_offset)})); }

    auto closed() -> bool {
        try {
            for (int i = 0; i < 100; ++i) {
                fill();
            }
        } catch (const std::exception&) {
            return true;
        }
        return false;
    }

private:
    void fill() {
        std::array<char, 65536> chunk{};
        const auto n = _sock.read_some(boost::asio::buffer(chunk));
        _buf.append(chunk.data(), n);
    }

    boost::asio::io_context _io;
    tcp::socket _sock;
    std::string _buf;
    kythira::resp_parser _parser;
    std::vector<std::vector<std::string>> _pending;
    std::int64_t _offset = 0;
};

/// Every key of an RDB file, by name, as its decoded value.
auto rdb_keys(const std::string& file) -> std::map<std::string, kythira::rdb_value> {
    kythira::rdb_memory_source src(file);
    kythira::rdb_reader reader(src);
    std::map<std::string, kythira::rdb_value> out;
    while (auto rec = reader.next()) {
        if (auto* k = std::get_if<kythira::rdb_key>(&*rec)) {
            out[k->_key] = kythira::rdb_decode_value(reader.format(), k->_type, k->_payload);
        }
    }
    return out;
}
}  // namespace

BOOST_AUTO_TEST_CASE(replicate_out_to_a_scripted_replica, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto c = typed_cluster();
    const auto port = c->port(c->leader_of(k_sccache_group));
    resp_client r(port);
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"WAIT", "0", "0"}), ":0\r\n");
    BOOST_CHECK_EQUAL(r.call({"PSYNC", "?"}),
                      "-ERR wrong number of arguments for 'psync' command\r\n");

    // The full sync is read from this node's replica of each group, which
    // may trail a group another node leads; such a write would come in the
    // stream instead. The checks below want all four in the file, so the
    // replica syncs again until they are.
    std::unique_ptr<fake_replica> sync;
    std::string full;
    std::map<std::string, kythira::rdb_value> keys;
    for (int attempt = 0; attempt < 100; ++attempt) {
        sync = std::make_unique<fake_replica>(port);
        BOOST_REQUIRE_EQUAL(sync->call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(sync->call({"REPLCONF", "listening-port", "7777"}), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(sync->call({"REPLCONF", "capa", "eof", "capa", "psync2"}), "+OK\r\n");
        sync->send(resp_client::encode({"PSYNC", "?", "-1"}));
        full = sync->line();
        BOOST_REQUIRE(full.starts_with("+FULLRESYNC "));
        keys = rdb_keys(sync->snapshot());
        if (keys.size() == 4) {
            break;
        }
        sync.reset();
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    auto& rep = *sync;
    const auto replid = full.substr(12, 40);
    BOOST_CHECK(full.ends_with(" 0"));
    // A disk-less replica says it loaded the file before the stream starts.
    BOOST_CHECK(bulk_body(r.call({"INFO", "replication"})).find("state=send_bulk") !=
                std::string::npos);
    rep.ack();
    BOOST_CHECK_EQUAL(keys.count("s"), 1U);
    BOOST_CHECK_EQUAL(keys.count("h"), 1U);
    BOOST_CHECK_EQUAL(keys.count("set"), 1U);
    BOOST_CHECK_EQUAL(keys.count("ttl"), 1U);

    // The stream: SELECT, then each write as an absolute one.
    BOOST_CHECK((rep.command() == std::vector<std::string>{"SELECT", "0"}));
    BOOST_CHECK_EQUAL(r.call({"SET", "a", "1"}), "+OK\r\n");
    BOOST_CHECK((rep.write() == std::vector<std::string>{"SET", "a", "1"}));
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "g", "w"}), ":1\r\n");
    BOOST_CHECK((rep.write() == std::vector<std::string>{"HSET", "h", "g", "w"}));
    BOOST_CHECK_EQUAL(r.call({"EXPIRE", "s", "1000"}), ":1\r\n");
    const auto expire = rep.write();
    BOOST_REQUIRE_EQUAL(expire.size(), 5U);
    BOOST_CHECK_EQUAL(expire[0], "SET");
    BOOST_CHECK_EQUAL(expire[3], "PXAT");
    BOOST_CHECK_EQUAL(r.call({"DEL", "set"}), ":1\r\n");
    BOOST_CHECK((rep.write() == std::vector<std::string>{"DEL", "set"}));
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    const auto restore = rep.write();
    BOOST_REQUIRE_EQUAL(restore.size(), 5U);
    BOOST_CHECK_EQUAL(restore[0], "RESTORE");
    BOOST_CHECK_EQUAL(restore[4], "REPLACE");

    // ACKs: WAIT counts the replica once it acknowledged every write.
    const auto info = [&] { return bulk_body(r.call({"INFO", "replication"})); };
    BOOST_CHECK_EQUAL(info_field(info(), "connected_slaves"), "1");
    BOOST_CHECK(info_field(info(), "slave0").starts_with("ip=127.0.0.1,port=7777,state=online"));
    BOOST_CHECK_EQUAL(info_field(info(), "master_replid"), replid);
    BOOST_CHECK_EQUAL(r.call({"WAIT", "1", "50"}), ":0\r\n");
    rep.ack();
    BOOST_CHECK_EQUAL(r.call({"WAIT", "1", "5000"}), ":1\r\n");
    BOOST_CHECK(r.call({"ROLE"}).starts_with("*3\r\n$6\r\nmaster\r\n:"));
    BOOST_CHECK_EQUAL(r.call({"SET", "b", "2"}), "+OK\r\n");
    // A WAIT with the replica behind asks it for an ACK.
    std::thread acker([&] {
        for (;;) {
            auto cmd = rep.command();
            if (cmd.size() == 3 && cmd[0] == "REPLCONF" && cmd[1] == "GETACK") {
                rep.ack();
                return;
            }
        }
    });
    BOOST_CHECK_EQUAL(r.call({"WAIT", "1", "5000"}), ":1\r\n");
    acker.join();

    // The replica drops its link and resumes where it was.
    const auto at = rep.offset();
    {
        fake_replica again(port);
        BOOST_CHECK_EQUAL(again.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
        again.send(resp_client::encode({"PSYNC", replid, std::to_string(at + 1)}));
        BOOST_CHECK_EQUAL(again.line(), "+CONTINUE " + replid);
        BOOST_CHECK_EQUAL(r.call({"SET", "c", "3"}), "+OK\r\n");
        // Effects the replica may hold already can come again first.
        for (;;) {
            auto w = again.write();
            if (w == std::vector<std::string>{"SET", "c", "3"}) {
                break;
            }
            BOOST_CHECK(w.front() == "SET" || w.front() == "SELECT" || w.front() == "HSET" ||
                        w.front() == "DEL" || w.front() == "RESTORE" || w.front() == "MULTI" ||
                        w.front() == "EXEC");
        }
    }
    // An unknown history gets a full sync, here with its length first.
    fake_replica other(port);
    BOOST_CHECK_EQUAL(other.call({"AUTH", "ops", "ops-secret"}), "+OK\r\n");
    other.send(resp_client::encode({"PSYNC", std::string(40, 'f'), "100"}));
    BOOST_CHECK(other.line().starts_with("+FULLRESYNC "));
    keys = rdb_keys(other.snapshot());
    BOOST_CHECK_EQUAL(keys.count("c"), 1U);
    BOOST_CHECK_EQUAL(keys.count("set"), 0U);
}

BOOST_AUTO_TEST_CASE(replicate_out_to_redis_server, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto server =
        redis_server_process::start({"--masteruser", "ops", "--masterauth", "ops-secret"});
    if (!server) {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
        return;
    }
    auto& rep = server->client();
    // Redis before 7.2 loads RDB 10 at most; 7.2 and later (and every
    // Valkey, which reports 7.2.4) load the default 11.
    redis_gateway_config cfg;
    const auto version = info_field(bulk_body(rep->call({"INFO", "server"})), "redis_version");
    if (version < "7.2") {
        cfg._repl_rdb_version = 10;
    }
    auto c = typed_cluster(cfg);
    const auto port = c->port(c->leader_of(k_sccache_group));
    resp_client r(port);
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    const auto wait_for = [&](const std::vector<std::string>& argv, const std::string& want) {
        std::string got;
        for (int i = 0; i < 1000; ++i) {
            got = rep->call(argv);
            if (got == want) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return got;
    };
    BOOST_CHECK_EQUAL(rep->call({"REPLICAOF", "127.0.0.1", std::to_string(port)}), "+OK\r\n");
    BOOST_CHECK_EQUAL(wait_for({"GET", "s"}, bulk("1")), bulk("1"));
    BOOST_CHECK_EQUAL(rep->call({"HGET", "h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(rep->call({"SCARD", "set"}), ":2\r\n");
    BOOST_CHECK_EQUAL(rep->call({"LRANGE", "l", "0", "-1"}), "*2\r\n$1\r\nx\r\n$1\r\ny\r\n");

    // The stream, and WAIT once the replica acknowledged it.
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "g", "w"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "l", "z"}), ":3\r\n");
    BOOST_CHECK_EQUAL(r.call({"DEL", "set"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "t", "v", "EX", "1000"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"WAIT", "1", "10000"}), ":1\r\n");
    BOOST_CHECK_EQUAL(rep->call({"HGET", "h", "g"}), bulk("w"));
    BOOST_CHECK_EQUAL(rep->call({"LLEN", "l"}), ":3\r\n");
    BOOST_CHECK_EQUAL(rep->call({"EXISTS", "set"}), ":0\r\n");
    const auto ttl = rep->call({"TTL", "t"});
    BOOST_CHECK(ttl == ":1000\r\n" || ttl == ":999\r\n");
    const auto info = bulk_body(rep->call({"INFO", "replication"}));
    BOOST_CHECK_EQUAL(info_field(info, "master_link_status"), "up");

    // The replica's link drops; it comes back with a partial resync.
    BOOST_CHECK(rep->call({"CLIENT", "KILL", "TYPE", "master"}).starts_with(":"));
    BOOST_CHECK_EQUAL(r.call({"SET", "after", "kill"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(wait_for({"GET", "after"}, bulk("kill")), bulk("kill"));
    const auto stats = bulk_body(rep->call({"INFO", "stats"}));
    BOOST_TEST_MESSAGE("replica stats: " << info_field(stats, "sync_partial_ok"));
    BOOST_CHECK_EQUAL(rep->call({"REPLICAOF", "NO", "ONE"}), "+OK\r\n");
    // The stream notices the closed link within its one-second check.
    std::string slaves;
    for (int i = 0; i < 300; ++i) {
        slaves = info_field(bulk_body(r.call({"INFO", "replication"})), "connected_slaves");
        if (slaves == "0") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_EQUAL(slaves, "0");
}

// redis-migration-tooling task 7: KYTHIRA.MIGRATE FROM copies a server's
// keys in with SCAN and DUMP. The source here is another Kythira cluster
// whose notify-keyspace-events is empty, and NOTIFY auto leaves it alone,
// so the final pass is a second full walk.
BOOST_AUTO_TEST_CASE(copy_in_from_another_cluster, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto from = typed_cluster();
    const auto from_port = std::to_string(from->port(1));
    resp_client src(from->port(1));
    BOOST_REQUIRE_EQUAL(src.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(src.call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src.call({"HSET", "h", "f", "v", "g", "w"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src.call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src.call({"RPUSH", "l", "x", "y", "x"}), ":3\r\n");
    BOOST_CHECK_EQUAL(src.call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src.call({"SET", "mine", "theirs"}), "+OK\r\n");
    for (int i = 0; i < 25; ++i) {
        BOOST_CHECK_EQUAL(src.call({"SET", "k:" + std::to_string(i), std::to_string(i)}),
                          "+OK\r\n");
    }
    constexpr std::int64_t k_keys = 31;

    auto c = typed_cluster();
    const auto own = std::to_string(c->port(c->leader_of(k_sccache_group)));
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const auto option = [](const kythira::redis_reply& j, std::string_view name) {
        auto o = status_field(j, "options");
        auto v = o ? status_field(*o, name) : std::nullopt;
        return v ? v->_text : std::string();
    };

    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + own})
                    .starts_with("-ERR KYTHIRA.MIGRATE FROM a gateway of this Kythira cluster"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "COUNT", "0"}),
                      "-ERR COUNT must be 1 to 100000\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "FROM", "nowhere"}),
                      "-ERR the source must be host:port\r\n");
    BOOST_CHECK_EQUAL(
        r.call({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "TLS", "CACERT", "../ca.pem"}),
        "-ERR KYTHIRA.RDB needs a migration directory "
        "(KYTHIRA_REDIS_MIGRATION_DIR)\r\n");
    resp_client farm(c->port(1));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(
        farm.call({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port}).starts_with("-NOPERM"));

    // A wrong password fails the job, and says why; no password at all
    // fails at the first command the source refuses.
    auto denied = status({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "USER", "ops",
                          "PASSWORD", "wrong", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(denied, "state")->_text, "failed");
    BOOST_CHECK(status_field(denied, "error")->_text.starts_with("the source refused AUTH"));
    auto anonymous = status({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "WAIT"});
    BOOST_CHECK_EQUAL(status_field(anonymous, "state")->_text, "failed");
    BOOST_CHECK(status_field(anonymous, "error")->_text.find("NOAUTH") != std::string::npos);
    // The source's password is never written to the job.
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "STATUS"}).find("wrong") == std::string::npos);

    // The copy: four keys a page, then a second walk.
    BOOST_CHECK_EQUAL(r.call({"SET", "mine", "ours"}), "+OK\r\n");
    auto done = status({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "USER", "ops",
                        "PASSWORD", "ops-secret", "COUNT", "4", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(done, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_field(done, "kind")->_text, "copy-in");
    BOOST_CHECK_EQUAL(status_field(done, "source")->_text, "127.0.0.1:" + from_port);
    BOOST_CHECK_EQUAL(status_count(done, "keys-written"), 2 * k_keys);
    BOOST_CHECK_EQUAL(status_count(done, "keys-read"), 2 * k_keys);
    BOOST_CHECK_EQUAL(status_count(done, "keys-refused"), 0);
    BOOST_CHECK(status_count(done, "pages") >= 1);
    BOOST_CHECK(status_count(done, "second-pass-pages") >= 1);
    BOOST_CHECK(status_count(done, "bytes-read") > 0);
    BOOST_CHECK_EQUAL(option(done, "user"), "ops");
    BOOST_CHECK_EQUAL(option(done, "phase"), "done");
    const auto final_pass = option(done, "final-pass");
    BOOST_TEST_MESSAGE("final pass: " << final_pass);
    BOOST_CHECK(final_pass.starts_with("second full pass: notify-keyspace-events is ''"));
    BOOST_CHECK(final_pass.find("cut-over") != std::string::npos);
    BOOST_CHECK_EQUAL(r.call({"GET", "s"}), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"GET", "mine"}), bulk("theirs"));
    BOOST_CHECK_EQUAL(r.call({"HGET", "h", "g"}), bulk("w"));
    BOOST_CHECK_EQUAL(r.call({"SISMEMBER", "set", "b"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"LRANGE", "l", "0", "-1"}),
                      "*3\r\n$1\r\nx\r\n$1\r\ny\r\n$1\r\nx\r\n");
    BOOST_CHECK_EQUAL(r.call({"GET", "k:24"}), bulk("24"));
    const auto pttl = std::stoll(r.call({"PTTL", "ttl"}).substr(1));
    BOOST_CHECK(pttl > 0 && pttl <= 100000000);
    BOOST_CHECK_EQUAL(r.call({"PTTL", "s"}), ":-1\r\n");

    // MATCH, PREFIX and ON-CONFLICT skip; NOTIFY off says so.
    BOOST_CHECK_EQUAL(r.call({"SET", "copied:12", "ours"}), "+OK\r\n");
    auto some = status({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "USER", "ops",
                        "PASSWORD", "ops-secret", "MATCH", "k:1*", "PREFIX",
                        "k:", "copied:", "ON-CONFLICT", "skip", "NOTIFY", "off", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(some, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(some, "keys-written"), 10);  // k:1, k:10-k:19 less k:12
    BOOST_CHECK_EQUAL(status_count(some, "keys-skipped-existing"), 12);
    BOOST_CHECK(option(some, "final-pass").starts_with("second full pass: NOTIFY off; writes"));
    BOOST_CHECK_EQUAL(r.call({"GET", "copied:1"}), bulk("1"));
    BOOST_CHECK_EQUAL(r.call({"GET", "copied:12"}), bulk("ours"));
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "copied:2"}), ":0\r\n");

    // RATE paces the reads; CANCEL stops the job.
    const auto id =
        bulk_body(r.call({"KYTHIRA.MIGRATE", "FROM", "127.0.0.1:" + from_port, "USER", "ops",
                          "PASSWORD", "ops-secret", "COUNT", "1", "RATE", "4", "NOTIFY", "off"}));
    BOOST_REQUIRE(id.starts_with("copy-in-"));
    std::this_thread::sleep_for(std::chrono::milliseconds{1500});
    auto running = status({"KYTHIRA.MIGRATE", "STATUS", id});
    BOOST_CHECK_EQUAL(status_field(running, "state")->_text, "running");
    BOOST_CHECK(status_count(running, "keys-read") <= 12);
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "CANCEL", id}), "+OK\r\n");
    kythira::redis_reply cancelled;
    for (int i = 0; i < 250; ++i) {
        cancelled = status({"KYTHIRA.MIGRATE", "STATUS", id});
        if (status_field(cancelled, "state")->_text == "cancelled") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK_EQUAL(status_field(cancelled, "state")->_text, "cancelled");
    BOOST_CHECK(status_count(cancelled, "keys-read") < k_keys);
}

// The same from a real redis-server when KYTHIRA_REDIS_SERVER names one:
// keyspace notifications turned on for the copy (and back off after), the
// keys changed and deleted during the walk copied again or deleted here,
// a type Kythira does not hold refused by name, and a user that may not
// DUMP read type by type.
BOOST_AUTO_TEST_CASE(copy_in_from_redis_server, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto server = redis_server_process::start();
    if (!server) {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
        return;
    }
    const auto from = "127.0.0.1:" + std::to_string(server->port());
    auto& src = server->client();
    BOOST_CHECK_EQUAL(src->call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"HSET", "h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src->call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(src->call({"ZADD", "z", "1", "m"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 40; ++i) {
        BOOST_CHECK_EQUAL(src->call({"SET", "n:" + std::to_string(i), "v"}), "+OK\r\n");
    }
    BOOST_CHECK_EQUAL(src->call({"CONFIG", "GET", "notify-keyspace-events"}),
                      "*2\r\n$22\r\nnotify-keyspace-events\r\n$0\r\n\r\n");

    auto c = typed_cluster();
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const auto option = [](const kythira::redis_reply& j, std::string_view name) {
        auto o = status_field(j, "options");
        auto v = o ? status_field(*o, name) : std::nullopt;
        return v ? v->_text : std::string();
    };
    const auto wait_done = [&](const std::string& id) {
        kythira::redis_reply j;
        for (int i = 0; i < 1500; ++i) {
            j = status({"KYTHIRA.MIGRATE", "STATUS", id});
            if (status_field(j, "state")->_text != "running") {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
        return j;
    };

    // Notifications are off: NOTIFY auto walks twice and says how to turn
    // them on.
    auto plain = status({"KYTHIRA.MIGRATE", "FROM", from, "MATCH", "s", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(plain, "state")->_text, "done");
    BOOST_CHECK(option(plain, "final-pass")
                    .starts_with("second full pass: notify-keyspace-events is ''; NOTIFY enable"));

    // NOTIFY enable, paced so the walk takes a few seconds; the source
    // changes under it once the subscription is up.
    const auto id = bulk_body(
        r.call({"KYTHIRA.MIGRATE", "FROM", from, "COUNT", "2", "RATE", "15", "NOTIFY", "enable"}));
    BOOST_REQUIRE(id.starts_with("copy-in-"));
    for (int i = 0; i < 500; ++i) {
        if (option(status({"KYTHIRA.MIGRATE", "STATUS", id}), "final-pass") ==
            "keyspace notifications") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    BOOST_CHECK(src->call({"CONFIG", "GET", "notify-keyspace-events"}).find('K') !=
                std::string::npos);
    BOOST_CHECK_EQUAL(src->call({"SET", "n:39", "changed"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"DEL", "n:38"}), ":1\r\n");
    BOOST_CHECK_EQUAL(src->call({"SET", "late", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"HSET", "h", "g", "w"}), ":1\r\n");
    auto done = wait_done(id);
    BOOST_REQUIRE_EQUAL(status_field(done, "state")->_text, "done");
    BOOST_CHECK_EQUAL(option(done, "final-pass"), "keyspace notifications");
    BOOST_CHECK(status_count(done, "keys-recopied") >= 4);
    BOOST_CHECK(status_count(done, "keys-deleted") >= 1);
    BOOST_CHECK(status_count(done, "catch-up-rounds") >= 1);
    BOOST_CHECK_EQUAL(status_count(done, "keys-changed-left"), 0);
    BOOST_CHECK_EQUAL(status_count(done, "refused.unsupported"), 1);
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "STATUS", id}).find('z') != std::string::npos);
    BOOST_CHECK_EQUAL(r.call({"GET", "n:39"}), bulk("changed"));
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "n:38"}), ":0\r\n");
    BOOST_CHECK_EQUAL(r.call({"GET", "late"}), bulk("v"));
    BOOST_CHECK_EQUAL(r.call({"HGET", "h", "g"}), bulk("w"));
    BOOST_CHECK_EQUAL(r.call({"EXISTS", "z"}), ":0\r\n");
    BOOST_CHECK_EQUAL(r.call({"LRANGE", "l", "0", "-1"}), "*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    BOOST_CHECK(r.call({"PTTL", "ttl"}) != ":-1\r\n");
    // The source's setting is as it was.
    BOOST_CHECK_EQUAL(src->call({"CONFIG", "GET", "notify-keyspace-events"}),
                      "*2\r\n$22\r\nnotify-keyspace-events\r\n$0\r\n\r\n");

    // A user that may not DUMP: read type by type.
    BOOST_CHECK_EQUAL(
        src->call({"ACL", "SETUSER", "nodump", "on", ">pw", "~*", "&*", "+@all", "-dump"}),
        "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"SET", "s", "2"}), "+OK\r\n");
    auto typed = status({"KYTHIRA.MIGRATE", "FROM", from, "USER", "nodump", "PASSWORD", "pw",
                         "NOTIFY", "off", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(typed, "state")->_text, "done");
    BOOST_CHECK(status_count(typed, "keys-fallback") >= 40);
    BOOST_CHECK_EQUAL(status_count(typed, "refused.unsupported"), 2);  // z, once a pass
    BOOST_CHECK_EQUAL(r.call({"GET", "s"}), bulk("2"));
    BOOST_CHECK_EQUAL(r.call({"HGET", "h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(r.call({"SCARD", "set"}), ":2\r\n");

    // DB picks the source's database; the keys land in database 0 here.
    BOOST_CHECK_EQUAL(src->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"SET", "indb2", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(src->call({"SELECT", "0"}), "+OK\r\n");
    auto db2 = status({"KYTHIRA.MIGRATE", "FROM", from, "DB", "2", "NOTIFY", "enable", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(db2, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(db2, "keys-written"), 1);
    BOOST_CHECK_EQUAL(option(db2, "final-pass"), "keyspace notifications");
    BOOST_CHECK_EQUAL(r.call({"GET", "indb2"}), bulk("v"));
}

// A cluster-mode source (three primaries, when KYTHIRA_REDIS_SERVER names a
// server): CLUSTER SLOTS finds every primary, each is walked and
// subscribed to, and DB is refused.
BOOST_AUTO_TEST_CASE(copy_in_from_redis_cluster, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    std::vector<std::unique_ptr<redis_server_process>> nodes;
    std::vector<std::string> buses;
    for (int i = 0; i < 3; ++i) {
        const auto bus = buses.emplace_back(std::to_string(kythira::testing::free_port()));
        auto n = redis_server_process::start(
            {"--cluster-enabled", "yes", "--cluster-port", bus, "--cluster-config-file",
             "kythira-copy-nodes-" + bus + ".conf", "--dir", "/tmp"});
        if (!n) {
            BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
            return;
        }
        nodes.push_back(std::move(n));
    }
    const std::array<std::pair<int, int>, 3> ranges{{{0, 5460}, {5461, 10922}, {10923, 16383}}};
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(
            nodes[i]->client()->call({"CLUSTER", "ADDSLOTSRANGE", std::to_string(ranges[i].first),
                                      std::to_string(ranges[i].second)}),
            "+OK\r\n");
    }
    for (std::size_t i = 1; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(nodes[0]->client()->call({"CLUSTER", "MEET", "127.0.0.1",
                                                      std::to_string(nodes[i]->port()), buses[i]}),
                            "+OK\r\n");
    }
    const auto shard_of = [&](const std::string& key) -> resp_client& {
        const auto slot = kythira::redis_key_slot(key);
        for (std::size_t i = 0; i < 3; ++i) {
            if (slot >= ranges[i].first && slot <= ranges[i].second) {
                return *nodes[i]->client();
            }
        }
        return *nodes[0]->client();
    };
    for (int t = 0; t < 1000; ++t) {
        bool ok = true;
        for (auto& n : nodes) {
            ok = ok && n->client()->call({"CLUSTER", "INFO"}).find("cluster_state:ok") !=
                           std::string::npos;
            ok = ok && n->client()->call({"CLUSTER", "SLOTS"}).starts_with("*3");
        }
        if (ok) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    constexpr int k_keys = 60;
    for (int i = 0; i < k_keys; ++i) {
        const auto key = "c:" + std::to_string(i);
        BOOST_CHECK_EQUAL(shard_of(key).call({"SET", key, std::to_string(i)}), "+OK\r\n");
    }
    BOOST_CHECK_EQUAL(shard_of("{c}l").call({"RPUSH", "{c}l", "a", "b"}), ":2\r\n");

    auto c = typed_cluster();
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const auto from = "127.0.0.1:" + std::to_string(nodes[1]->port());
    auto db1 = status({"KYTHIRA.MIGRATE", "FROM", from, "DB", "1", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(db1, "state")->_text, "failed");
    BOOST_CHECK_EQUAL(status_field(db1, "error")->_text,
                      "a cluster-mode source has only database 0");

    auto done = status({"KYTHIRA.MIGRATE", "FROM", from, "COUNT", "7", "NOTIFY", "enable", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(done, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(done, "keys-written"), k_keys + 1);
    BOOST_CHECK(status_count(done, "pages") >= 3);
    auto options = status_field(done, "options");
    BOOST_REQUIRE(options);
    BOOST_CHECK_EQUAL(status_field(*options, "final-pass")->_text, "keyspace notifications");
    for (int i = 0; i < k_keys; ++i) {
        BOOST_CHECK_EQUAL(r.call({"GET", "c:" + std::to_string(i)}), bulk(std::to_string(i)));
    }
    BOOST_CHECK_EQUAL(r.call({"LLEN", "{c}l"}), ":2\r\n");
    for (auto& n : nodes) {
        BOOST_CHECK_EQUAL(n->client()->call({"CONFIG", "GET", "notify-keyspace-events"}),
                          "*2\r\n$22\r\nnotify-keyspace-events\r\n$0\r\n\r\n");
    }
}

// redis-migration-tooling task 7: KYTHIRA.MIGRATE TO copies this
// cluster's keys out with SCAN, DUMP and RESTORE; the target here is
// another Kythira cluster. A target user that may not RESTORE is written
// type by type, renamed into place.
BOOST_AUTO_TEST_CASE(copy_out_to_another_cluster, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto c = typed_cluster();
    const auto own = std::to_string(c->port(c->leader_of(k_sccache_group)));
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "sccache/h", "f", "v", "g", "w"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "sccache/set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "sccache/l", "x", "y", "x"}), ":3\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 20; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "k:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    constexpr std::int64_t k_keys = 25;

    auto to = typed_cluster();
    const auto to_port = std::to_string(to->port(1));
    resp_client t(to->port(1));
    BOOST_REQUIRE_EQUAL(t.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(t.call({"SET", "k:3", "theirs"}), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const auto option = [](const kythira::redis_reply& j, std::string_view name) {
        auto o = status_field(j, "options");
        auto v = o ? status_field(*o, name) : std::nullopt;
        return v ? v->_text : std::string();
    };

    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + own})
                    .starts_with("-ERR KYTHIRA.MIGRATE TO a gateway of this Kythira cluster"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "NOTIFY", "off"}),
                      "-ERR NOTIFY and THRESHOLD are for KYTHIRA.MIGRATE FROM\r\n");
    auto denied = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "USER", "ops",
                          "PASSWORD", "wrong", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(denied, "state")->_text, "failed");
    BOOST_CHECK(status_field(denied, "error")->_text.starts_with("the target refused AUTH"));

    // ON-CONFLICT skip keeps the target's k:3.
    auto skip = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "USER", "ops", "PASSWORD",
                        "ops-secret", "COUNT", "4", "ON-CONFLICT", "skip", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(skip, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_field(skip, "kind")->_text, "copy-out");
    BOOST_CHECK_EQUAL(status_field(skip, "source")->_text, "this cluster");
    BOOST_CHECK_EQUAL(status_field(skip, "destination")->_text, "127.0.0.1:" + to_port);
    BOOST_CHECK_EQUAL(status_count(skip, "keys-written"), k_keys - 1);
    BOOST_CHECK_EQUAL(status_count(skip, "keys-skipped-existing"), k_keys + 1);
    BOOST_CHECK_EQUAL(status_count(skip, "keys-read"), 2 * k_keys);
    BOOST_CHECK(status_count(skip, "pages") >= 1);
    BOOST_CHECK(status_count(skip, "second-pass-pages") >= 1);
    BOOST_CHECK_EQUAL(option(skip, "payload-version"), "11");
    BOOST_CHECK(option(skip, "peer").starts_with("kythira "));
    BOOST_CHECK(option(skip, "final-pass").find("cut-over") != std::string::npos);
    BOOST_CHECK_EQUAL(t.call({"GET", "k:3"}), bulk("theirs"));
    BOOST_CHECK_EQUAL(t.call({"GET", "k:4"}), bulk("4"));
    BOOST_CHECK_EQUAL(t.call({"HGET", "sccache/h", "g"}), bulk("w"));
    BOOST_CHECK_EQUAL(t.call({"LRANGE", "sccache/l", "0", "-1"}),
                      "*3\r\n$1\r\nx\r\n$1\r\ny\r\n$1\r\nx\r\n");
    const auto pttl = std::stoll(t.call({"PTTL", "sccache/ttl"}).substr(1));
    BOOST_CHECK(pttl > 0 && pttl <= 100000000);
    BOOST_CHECK_EQUAL(t.call({"PTTL", "sccache/s"}), ":-1\r\n");

    // ON-CONFLICT fail stops at the first key the target holds.
    auto fail = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "USER", "ops", "PASSWORD",
                        "ops-secret", "MATCH", "k:3", "ON-CONFLICT", "fail", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(fail, "state")->_text, "failed");
    BOOST_CHECK_EQUAL(status_field(fail, "error")->_text,
                      "the target already holds 'k:3' (ON-CONFLICT fail)");

    // A target user that may not RESTORE (@dangerous): type by type, under
    // a temporary name its key pattern allows, then RENAME; PREFIX renames.
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/s", "2"}), "+OK\r\n");
    auto typed = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "USER", "farm",
                         "PASSWORD", "farm-secret", "MATCH", "sccache/*", "PREFIX", "sccache/",
                         "sccache/copy/", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(typed, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(typed, "keys-written"), 10);
    BOOST_CHECK_EQUAL(status_count(typed, "keys-fallback"), 10);
    BOOST_CHECK_EQUAL(status_count(typed, "keys-refused"), 0);
    BOOST_CHECK_EQUAL(option(typed, "writes"), "by-type");
    BOOST_CHECK_EQUAL(t.call({"GET", "sccache/copy/s"}), bulk("2"));
    BOOST_CHECK_EQUAL(t.call({"HGET", "sccache/copy/h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(t.call({"SCARD", "sccache/copy/set"}), ":2\r\n");
    BOOST_CHECK_EQUAL(t.call({"LRANGE", "sccache/copy/l", "0", "-1"}),
                      "*3\r\n$1\r\nx\r\n$1\r\ny\r\n$1\r\nx\r\n");
    const auto typed_ttl = std::stoll(t.call({"PTTL", "sccache/copy/ttl"}).substr(1));
    BOOST_CHECK(typed_ttl > 0 && typed_ttl <= 100000000);
    BOOST_CHECK(t.call({"KEYS", "*kythira-copy*"}) == "*0\r\n");
    // Keys the target user may not write are refused by name.
    auto outside = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + to_port, "USER", "farm",
                           "PASSWORD", "farm-secret", "MATCH", "k:1", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(outside, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(outside, "keys-refused"), 2);
    BOOST_CHECK(
        r.call({"KYTHIRA.MIGRATE", "STATUS", status_field(outside, "id")->_text}).find("NOPERM") !=
        std::string::npos);
}

// The same to a real redis-server when KYTHIRA_REDIS_SERVER names one,
// standalone and as a three-primary Redis Cluster: an older server gets an
// older payload version, and keys land on their slot's primary.
BOOST_AUTO_TEST_CASE(copy_out_to_redis_server, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto server = redis_server_process::start();
    if (!server) {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 40; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "n:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const auto option = [](const kythira::redis_reply& j, std::string_view name) {
        auto o = status_field(j, "options");
        auto v = o ? status_field(*o, name) : std::nullopt;
        return v ? v->_text : std::string();
    };
    auto& dst = server->client();
    const auto target = "127.0.0.1:" + std::to_string(server->port());
    auto done = status({"KYTHIRA.MIGRATE", "TO", target, "DB", "3", "RATE", "200", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(done, "state")->_text, "done");
    BOOST_TEST_MESSAGE("payload version " << option(done, "payload-version"));
    BOOST_TEST_MESSAGE("peer " << option(done, "peer"));
    BOOST_CHECK(option(done, "peer").starts_with("redis "));
    BOOST_CHECK_EQUAL(status_count(done, "keys-written"), 2 * 45);
    BOOST_CHECK_EQUAL(dst->call({"SELECT", "3"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(dst->call({"DBSIZE"}), ":45\r\n");
    BOOST_CHECK_EQUAL(dst->call({"GET", "n:39"}), bulk("39"));
    BOOST_CHECK_EQUAL(dst->call({"HGET", "h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(dst->call({"SCARD", "set"}), ":2\r\n");
    BOOST_CHECK_EQUAL(dst->call({"LRANGE", "l", "0", "-1"}), "*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    BOOST_CHECK(dst->call({"PTTL", "ttl"}) != ":-1\r\n");
    BOOST_CHECK_EQUAL(dst->call({"OBJECT", "ENCODING", "h"}), bulk("listpack"));
    const auto info = bulk_body(dst->call({"INFO", "server"}));
    if (info.find("redis_version:7.0") != std::string::npos) {
        BOOST_CHECK_EQUAL(option(done, "payload-version"), "10");
    }

    // A user that may not RESTORE: type by type.
    BOOST_CHECK_EQUAL(
        dst->call({"ACL", "SETUSER", "norestore", "on", ">pw", "~*", "&*", "+@all", "-restore"}),
        "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "2"}), "+OK\r\n");
    auto typed = status({"KYTHIRA.MIGRATE", "TO", target, "USER", "norestore", "PASSWORD", "pw",
                         "DB", "3", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(typed, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(typed, "keys-fallback"), 2 * 45);
    BOOST_CHECK_EQUAL(dst->call({"GET", "s"}), bulk("2"));
    BOOST_CHECK_EQUAL(dst->call({"DBSIZE"}), ":45\r\n");
    BOOST_CHECK(dst->call({"PTTL", "ttl"}) != ":-1\r\n");

    // A three-primary cluster.
    std::vector<std::unique_ptr<redis_server_process>> nodes;
    std::vector<std::string> buses;
    for (int i = 0; i < 3; ++i) {
        const auto bus = buses.emplace_back(std::to_string(kythira::testing::free_port()));
        nodes.push_back(redis_server_process::start(
            {"--cluster-enabled", "yes", "--cluster-port", bus, "--cluster-config-file",
             "kythira-copy-out-" + bus + ".conf", "--dir", "/tmp"}));
    }
    const std::array<std::pair<int, int>, 3> ranges{{{0, 5460}, {5461, 10922}, {10923, 16383}}};
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(
            nodes[i]->client()->call({"CLUSTER", "ADDSLOTSRANGE", std::to_string(ranges[i].first),
                                      std::to_string(ranges[i].second)}),
            "+OK\r\n");
    }
    for (std::size_t i = 1; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(nodes[0]->client()->call({"CLUSTER", "MEET", "127.0.0.1",
                                                      std::to_string(nodes[i]->port()), buses[i]}),
                            "+OK\r\n");
    }
    for (int w = 0; w < 1000; ++w) {
        bool ok = true;
        for (auto& n : nodes) {
            ok = ok && n->client()->call({"CLUSTER", "INFO"}).find("cluster_state:ok") !=
                           std::string::npos;
            ok = ok && n->client()->call({"CLUSTER", "SLOTS"}).starts_with("*3");
        }
        if (ok) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    auto clustered =
        status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + std::to_string(nodes[2]->port()), "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(clustered, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(clustered, "keys-written"), 2 * 45);
    std::int64_t held = 0;
    for (std::size_t i = 0; i < 3; ++i) {
        held += std::stoll(nodes[i]->client()->call({"DBSIZE"}).substr(1));
        for (int k = 0; k < 40; ++k) {
            const auto key = "n:" + std::to_string(k);
            const auto slot = kythira::redis_key_slot(key);
            if (slot >= ranges[i].first && slot <= ranges[i].second) {
                BOOST_CHECK_EQUAL(nodes[i]->client()->call({"GET", key}), bulk(std::to_string(k)));
            }
        }
    }
    BOOST_CHECK_EQUAL(held, 45);
    auto db = status({"KYTHIRA.MIGRATE", "TO", "127.0.0.1:" + std::to_string(nodes[0]->port()),
                      "DB", "1", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(db, "error")->_text,
                      "a cluster-mode target has only database 0");
}

namespace {
/// A verification job's findings (`<kind> <key> <detail>` lines).
auto findings_of(const kythira::redis_reply& job) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (auto r = status_field(job, "refusals")) {
        for (const auto& e : r->_elements) {
            out.push_back(e._text);
        }
    }
    std::ranges::sort(out);
    return out;
}
}  // namespace

// KYTHIRA.MIGRATE VERIFY (redis-migration-tooling task 8, Requirement 9)
// against another Kythira cluster: agreement after a copy, then every
// kind of difference by name and count, LIMIT, SAMPLE and TOLERANCE.
BOOST_AUTO_TEST_CASE(verify_against_another_cluster, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto c = typed_cluster();
    const auto own = std::to_string(c->port(c->leader_of(k_sccache_group)));
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "sccache/h", "f", "v", "g", "w"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "sccache/set", "a", "b", "c"}), ":3\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "sccache/l", "x", "y", "x"}), ":3\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 20; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "k:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    constexpr std::int64_t k_keys = 25;

    auto other = typed_cluster();
    const auto there = "127.0.0.1:" + std::to_string(other->port(1));
    resp_client t(other->port(1));
    BOOST_REQUIRE_EQUAL(t.auth("ops", "ops-secret"), "+OK\r\n");
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    const std::vector<std::string> creds{"USER", "ops", "PASSWORD", "ops-secret"};
    const auto verify = [&](std::vector<std::string> extra) {
        std::vector<std::string> argv{"KYTHIRA.MIGRATE", "VERIFY", there};
        argv.insert(argv.end(), creds.begin(), creds.end());
        argv.insert(argv.end(), extra.begin(), extra.end());
        argv.emplace_back("WAIT");
        return status(argv);
    };

    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "VERIFY", "127.0.0.1:" + own})
                    .starts_with("-ERR KYTHIRA.MIGRATE VERIFY against a gateway of this Kythira"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "VERIFY", there, "SAMPLE", "0"}),
                      "-ERR SAMPLE must be a positive key count\r\n");
    auto denied =
        status({"KYTHIRA.MIGRATE", "VERIFY", there, "USER", "ops", "PASSWORD", "wrong", "WAIT"});
    BOOST_REQUIRE(status_field(denied, "state"));
    BOOST_CHECK_EQUAL(status_field(denied, "state")->_text, "failed");
    BOOST_CHECK(status_field(denied, "error")->_text.starts_with("the other side refused AUTH"));

    // An empty other side: every key is extra.
    auto empty = verify({"COUNT", "7"});
    BOOST_REQUIRE_EQUAL(status_field(empty, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_field(empty, "kind")->_text, "verify");
    BOOST_CHECK_EQUAL(status_field(empty, "source")->_text, there);
    BOOST_CHECK_EQUAL(status_count(empty, "keys-extra"), k_keys);
    BOOST_CHECK_EQUAL(status_count(empty, "keys-checked"), k_keys);
    BOOST_CHECK_EQUAL(findings_of(empty).size(), static_cast<std::size_t>(k_keys));

    // Copied with VERIFY: the copy starts a verification when it is done.
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", there, "PREFIX", "a", "b", "VERIFY"}),
                      "-ERR VERIFY compares keys by name; it cannot follow PREFIX\r\n");
    auto copy = status({"KYTHIRA.MIGRATE", "TO", there, "USER", "ops", "PASSWORD", "ops-secret",
                        "VERIFY", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(copy, "state")->_text, "done");
    const auto after = status_field(*status_field(copy, "options"), "verify-job");
    BOOST_REQUIRE(after.has_value());
    kythira::redis_reply followed;
    for (int i = 0; i < 1500; ++i) {
        followed = status({"KYTHIRA.MIGRATE", "STATUS", after->_text});
        if (status_field(followed, "state")->_text == "done") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_REQUIRE_EQUAL(status_field(followed, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_field(followed, "kind")->_text, "verify");
    BOOST_CHECK_EQUAL(status_count(followed, "keys-checked"), k_keys);
    BOOST_CHECK(findings_of(followed).empty());
    auto same = verify({});
    BOOST_REQUIRE_EQUAL(status_field(same, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(same, "keys-checked"), k_keys);
    BOOST_CHECK_EQUAL(status_count(same, "keys-checked-here"), k_keys);
    BOOST_CHECK_EQUAL(status_count(same, "keys-checked-there"), k_keys);
    BOOST_CHECK_EQUAL(status_count(same, "keys-differing"), 0);
    BOOST_CHECK_EQUAL(status_count(same, "keys-missing"), 0);
    BOOST_CHECK_EQUAL(status_count(same, "keys-extra"), 0);
    BOOST_CHECK(findings_of(same).empty());

    // One of each difference.
    BOOST_CHECK_EQUAL(t.call({"SET", "k:1", "theirs"}), "+OK\r\n");       // value
    BOOST_CHECK_EQUAL(t.call({"DEL", "k:2"}), ":1\r\n");                  // extra
    BOOST_CHECK_EQUAL(t.call({"SET", "k:only-there", "x"}), "+OK\r\n");   // missing
    BOOST_CHECK_EQUAL(t.call({"PEXPIRE", "k:3", "50000000"}), ":1\r\n");  // ttl
    BOOST_CHECK_EQUAL(t.call({"DEL", "k:4"}), ":1\r\n");                  // type
    BOOST_CHECK_EQUAL(t.call({"RPUSH", "k:4", "4"}), ":1\r\n");
    BOOST_CHECK_EQUAL(t.call({"SADD", "sccache/set", "d"}), ":1\r\n");  // value
    // Half a second apart: within the default tolerance.
    const auto here_ttl = std::stoll(r.call({"PTTL", "sccache/ttl"}).substr(1));
    BOOST_CHECK_EQUAL(t.call({"PEXPIRE", "sccache/ttl", std::to_string(here_ttl - 500)}), ":1\r\n");
    auto diff = verify({});
    BOOST_REQUIRE_EQUAL(status_field(diff, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(diff, "keys-differing"), 4);
    BOOST_CHECK_EQUAL(status_count(diff, "keys-missing"), 1);
    BOOST_CHECK_EQUAL(status_count(diff, "keys-extra"), 1);
    BOOST_CHECK_EQUAL(status_count(diff, "diff.value"), 2);
    BOOST_CHECK_EQUAL(status_count(diff, "diff.ttl"), 1);
    BOOST_CHECK_EQUAL(status_count(diff, "diff.type"), 1);
    const auto lines = findings_of(diff);
    BOOST_REQUIRE_EQUAL(lines.size(), 6U);
    BOOST_CHECK_EQUAL(lines[0], "extra k:2 a string here");
    BOOST_CHECK_EQUAL(lines[1], "missing k:only-there a string there");
    BOOST_CHECK(lines[2].starts_with("ttl k:3 here none, there "));
    BOOST_CHECK_EQUAL(lines[3], "type k:4 here string, there list");
    BOOST_CHECK(lines[4].starts_with("value k:1 digest here "));
    BOOST_CHECK(lines[5].starts_with("value sccache/set digest here "));

    // A tight tolerance flags the deadline half a second apart; LIMIT names
    // fewer, the counts stay whole; MATCH narrows both walks.
    auto tight = verify({"TOLERANCE", "0", "LIMIT", "2"});
    BOOST_CHECK_EQUAL(status_count(tight, "diff.ttl"), 2);
    BOOST_CHECK_EQUAL(findings_of(tight).size(), 2U);
    auto narrow = verify({"MATCH", "sccache/*"});
    BOOST_CHECK_EQUAL(status_count(narrow, "keys-checked"), 5);
    BOOST_CHECK_EQUAL(status_count(narrow, "keys-differing"), 1);

    // SAMPLE checks at most n keys per side.
    auto sampled = verify({"SAMPLE", "5"});
    BOOST_REQUIRE_EQUAL(status_field(sampled, "state")->_text, "done");
    BOOST_CHECK(status_count(sampled, "keys-checked-here") <= 5);
    BOOST_CHECK(status_count(sampled, "keys-checked-there") <= 5);
}

// The same against a real redis-server when KYTHIRA_REDIS_SERVER names one,
// standalone (with a sorted set Kythira does not hold, and a user that may
// not DUMP) and as a three-primary Redis Cluster (keys read from their
// slot's primary).
BOOST_AUTO_TEST_CASE(verify_against_redis_server, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    auto server = redis_server_process::start();
    if (!server) {
        BOOST_TEST_MESSAGE("KYTHIRA_REDIS_SERVER is not set; skipped");
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "s", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "h", "f", "v", "g", "w"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SADD", "set", "a", "b"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "l", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 40; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "n:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    constexpr std::int64_t k_keys = 45;
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };
    auto& dst = server->client();
    const auto target = "127.0.0.1:" + std::to_string(server->port());
    auto copy = status({"KYTHIRA.MIGRATE", "TO", target, "DB", "2", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(copy, "state")->_text, "done");
    auto same = status({"KYTHIRA.MIGRATE", "VERIFY", target, "DB", "2", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(same, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(same, "keys-checked"), k_keys);
    BOOST_CHECK_EQUAL(status_count(same, "keys-differing") + status_count(same, "keys-missing") +
                          status_count(same, "keys-extra"),
                      0);
    BOOST_CHECK(findings_of(same).empty());

    // A sorted set only there; a user that may not DUMP reads type by type.
    BOOST_CHECK_EQUAL(dst->call({"SELECT", "2"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(dst->call({"ZADD", "z", "1", "m"}), ":1\r\n");
    BOOST_CHECK_EQUAL(dst->call({"HSET", "h", "g", "changed"}), ":0\r\n");
    BOOST_CHECK_EQUAL(
        dst->call({"ACL", "SETUSER", "nodump", "on", ">pw", "~*", "&*", "+@all", "-dump"}),
        "+OK\r\n");
    for (const auto& user : {std::string("default"), std::string("nodump")}) {
        std::vector<std::string> argv{"KYTHIRA.MIGRATE", "VERIFY", target, "DB", "2", "WAIT"};
        if (user == "nodump") {
            argv.insert(argv.begin() + 3, {"USER", "nodump", "PASSWORD", "pw"});
        }
        auto diff = status(argv);
        BOOST_REQUIRE_EQUAL(status_field(diff, "state")->_text, "done");
        BOOST_CHECK_EQUAL(status_count(diff, "keys-missing"), 1);
        BOOST_CHECK_EQUAL(status_count(diff, "keys-differing"), 1);
        const auto lines = findings_of(diff);
        BOOST_REQUIRE_EQUAL(lines.size(), 2U);
        BOOST_CHECK_EQUAL(lines[0], "missing z a zset there");
        BOOST_CHECK(lines[1].starts_with("value h digest here "));
    }

    // A three-primary cluster.
    std::vector<std::unique_ptr<redis_server_process>> nodes;
    std::vector<std::string> buses;
    for (int i = 0; i < 3; ++i) {
        const auto bus = buses.emplace_back(std::to_string(kythira::testing::free_port()));
        nodes.push_back(redis_server_process::start({"--cluster-enabled", "yes", "--cluster-port",
                                                     bus, "--cluster-config-file",
                                                     "kythira-verify-" + bus + ".conf"}));
    }
    const std::array<std::pair<int, int>, 3> ranges{{{0, 5460}, {5461, 10922}, {10923, 16383}}};
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(
            nodes[i]->client()->call({"CLUSTER", "ADDSLOTSRANGE", std::to_string(ranges[i].first),
                                      std::to_string(ranges[i].second)}),
            "+OK\r\n");
    }
    for (std::size_t i = 1; i < 3; ++i) {
        BOOST_REQUIRE_EQUAL(nodes[0]->client()->call({"CLUSTER", "MEET", "127.0.0.1",
                                                      std::to_string(nodes[i]->port()), buses[i]}),
                            "+OK\r\n");
    }
    for (int w = 0; w < 1000; ++w) {
        bool ok = true;
        for (auto& n : nodes) {
            ok = ok && n->client()->call({"CLUSTER", "INFO"}).find("cluster_state:ok") !=
                           std::string::npos;
            ok = ok && n->client()->call({"CLUSTER", "SLOTS"}).starts_with("*3");
        }
        if (ok) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    const auto seed = "127.0.0.1:" + std::to_string(nodes[1]->port());
    auto clustered = status({"KYTHIRA.MIGRATE", "TO", seed, "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(clustered, "state")->_text, "done");
    auto agree = status({"KYTHIRA.MIGRATE", "VERIFY", seed, "COUNT", "8", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(agree, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(agree, "keys-checked"), k_keys);
    BOOST_CHECK_EQUAL(status_count(agree, "keys-checked-there"), k_keys);
    BOOST_CHECK(findings_of(agree).empty());
    // n:5's primary loses it; another primary gains a key.
    for (std::size_t i = 0; i < 3; ++i) {
        const auto slot = kythira::redis_key_slot("n:5");
        if (slot >= ranges[i].first && slot <= ranges[i].second) {
            BOOST_CHECK_EQUAL(nodes[i]->client()->call({"DEL", "n:5"}), ":1\r\n");
        }
        const auto extra_slot = kythira::redis_key_slot("only-there");
        if (extra_slot >= ranges[i].first && extra_slot <= ranges[i].second) {
            BOOST_CHECK_EQUAL(nodes[i]->client()->call({"SET", "only-there", "1"}), "+OK\r\n");
        }
    }
    auto split = status({"KYTHIRA.MIGRATE", "VERIFY", seed, "WAIT"});
    const auto split_lines = findings_of(split);
    BOOST_REQUIRE_EQUAL(split_lines.size(), 2U);
    BOOST_CHECK_EQUAL(split_lines[0], "extra n:5 a string here");
    BOOST_CHECK_EQUAL(split_lines[1], "missing only-there a string there");
}

// Credentials by reference (redis-migration-tooling task 8, Requirement
// 10.2): PASSWORD-FILE from the migration directory and PASSWORD-ENV
// (KYTHIRA_MIGRATE_* only) are read when a job starts and resumes, and
// only the reference is kept: no job record holds the secret.
BOOST_AUTO_TEST_CASE(migration_credentials_by_reference, *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() /
                     ("kythira-migrate-creds-" + std::to_string(kythira::testing::free_port()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    struct cleanup {
        fs::path _dir;
        ~cleanup() {
            std::error_code ec;
            fs::remove_all(_dir, ec);
            ::unsetenv("KYTHIRA_MIGRATE_TEST_OPS");
        }
    } guard{dir};
    {
        std::ofstream(dir / "ops.pw") << "ops-secret\n";
    }
    ::setenv("KYTHIRA_MIGRATE_TEST_OPS", "ops-secret", 1);
    redis_gateway_config cfg;
    cfg._migration_dir = dir.string();
    auto c = typed_cluster(cfg);
    resp_client r(c->port(c->leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    for (int i = 0; i < 20; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "k:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    auto other = typed_cluster();
    const auto there = "127.0.0.1:" + std::to_string(other->port(1));
    const auto status = [&](const std::vector<std::string>& argv) {
        auto tree = kythira::parse_resp2_reply(r.call(argv));
        BOOST_REQUIRE(tree.has_value());
        return *tree;
    };

    // Refused up front.
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", there, "USER", "ops", "PASSWORD-ENV",
                              "AWS_SECRET_ACCESS_KEY"}),
                      "-ERR PASSWORD-ENV must name a variable KYTHIRA_MIGRATE_<NAME> (A-Z, 0-9, "
                      "_)\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", there, "USER", "ops", "PASSWORD-ENV",
                              "KYTHIRA_MIGRATE_TEST_UNSET"}),
                      "-ERR the environment variable KYTHIRA_MIGRATE_TEST_UNSET is not set\r\n");
    BOOST_CHECK(
        r.call({"KYTHIRA.MIGRATE", "TO", there, "USER", "ops", "PASSWORD-FILE", "/etc/passwd"})
            .starts_with("-ERR the path must be inside the migration directory"));
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", "redis://ops:ops-secret@" + there}),
                      "-ERR put the password in PASSWORD-FILE or PASSWORD-ENV, not the URL\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "TO", there, "INSECURE"}),
                      "-ERR CACERT, CERT, KEY and INSECURE need TLS\r\n");
    BOOST_CHECK_EQUAL(r.call({"KYTHIRA.MIGRATE", "VERIFY", there, "USER", "app", "IAM",
                              "elasticache", "us-east-1", "my-group"}),
                      "-ERR IAM needs TLS\r\n");

    // A file, through a redis:// URL naming the user; paused and resumed,
    // the job reads the file again.
    const auto id = r.call(
        {"KYTHIRA.MIGRATE", "TO", "redis://ops@" + there, "PASSWORD-FILE", "ops.pw", "RATE", "10"});
    BOOST_REQUIRE(id.starts_with("$"));
    const auto job = bulk_body(id);
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "PAUSE", job}).starts_with("+OK"));
    for (int i = 0; i < 500; ++i) {
        if (status_field(status({"KYTHIRA.MIGRATE", "STATUS", job}), "state")->_text == "paused") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "RESUME", job}).starts_with("+OK"));
    std::string state;
    for (int i = 0; i < 1500; ++i) {
        // The maintenance pass claims a pending job (a timer, in a node).
        (void)c->gateway(c->leader_of(k_sccache_group)).run_maintenance();
        state = status_field(status({"KYTHIRA.MIGRATE", "STATUS", job}), "state")->_text;
        if (state == "done" || state == "failed") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    auto copied = status({"KYTHIRA.MIGRATE", "STATUS", job});
    BOOST_REQUIRE_EQUAL(state, "done");
    BOOST_CHECK_EQUAL(status_count(copied, "keys-written"), 2 * 20);
    BOOST_CHECK(r.call({"KYTHIRA.MIGRATE", "STATUS"}).find("ops-secret") == std::string::npos);

    // The environment, for a verification.
    auto verified = status({"KYTHIRA.MIGRATE", "VERIFY", there, "USER", "ops", "PASSWORD-ENV",
                            "KYTHIRA_MIGRATE_TEST_OPS", "WAIT"});
    BOOST_REQUIRE_EQUAL(status_field(verified, "state")->_text, "done");
    BOOST_CHECK_EQUAL(status_count(verified, "keys-checked"), 20);
    BOOST_CHECK(findings_of(verified).empty());

    // A rotated secret is read by the next job.
    {
        std::ofstream(dir / "ops.pw") << "rotated\n";
    }
    auto stale = status(
        {"KYTHIRA.MIGRATE", "VERIFY", there, "USER", "ops", "PASSWORD-FILE", "ops.pw", "WAIT"});
    BOOST_CHECK_EQUAL(status_field(stale, "state")->_text, "failed");
    BOOST_CHECK(status_field(stale, "error")->_text.starts_with("the other side refused AUTH"));
}

namespace {
/// The stand-alone tool's connection over TCP, as its main() makes one.
class tool_conn final : public kythira::redis_migrate_conn {
public:
    tool_conn(const kythira::redis_replicaof_options& o, const std::string& host,
              std::uint16_t port)
        : _link(nullptr), _io(_link), _client(_io) {
        _link.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds{10});
        _link.connect(host, port);
        auto side = o;
        if (auto err =
                kythira::redis_resolve_password(side, kythira::redis_gateway_detail::process_env)) {
            throw kythira::redis_psync_error(*err);
        }
        if (side._password) {
            auto r = _client.call({"AUTH", side._user.value_or("default"), *side._password});
            if (r.is_error()) {
                throw kythira::redis_psync_error("AUTH: " + r._text);
            }
        }
    }
    auto client() -> kythira::redis_remote_client& override { return _client; }

private:
    kythira::redis_forward_link _link;
    kythira::redis_gateway_detail::forward_psync_link _io;
    kythira::redis_remote_client _client;
};

auto tool_hooks() -> kythira::redis_migrate_hooks {
    kythira::redis_migrate_hooks h;
    h._connect = [](const kythira::redis_replicaof_options& o, const std::string& host,
                    std::uint16_t port) -> std::unique_ptr<kythira::redis_migrate_conn> {
        return std::make_unique<tool_conn>(o, host, port);
    };
    h._now_ms = [] {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    };
    h._sleep_ms = [](std::uint64_t ms) {
        std::this_thread::sleep_for(std::chrono::milliseconds{ms});
    };
    return h;
}
}  // namespace

// redis-migration-tooling Requirement 11.4: the stand-alone tool copies
// between Kythira clusters and imports an RDB file into one, speaking only
// RESP (redis_migrate_tool.hpp).
BOOST_AUTO_TEST_CASE(standalone_tool_copies_and_imports_into_kythira,
                     *boost::unit_test::timeout(300)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level ||
                  gateway_type::k_string_only_store) {
        return;
    }
    ::setenv("KYTHIRA_MIGRATE_TOOL_OPS", "ops-secret", 1);
    struct unset {
        ~unset() { ::unsetenv("KYTHIRA_MIGRATE_TOOL_OPS"); }
    } guard;
    auto from = typed_cluster();
    auto to = typed_cluster();
    resp_client r(from->port(1));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(r.call({"HSET", "sccache/h", "f", "v"}), ":1\r\n");
    BOOST_CHECK_EQUAL(r.call({"RPUSH", "sccache/l", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(r.call({"SET", "sccache/ttl", "v", "PX", "100000000"}), "+OK\r\n");
    for (int i = 0; i < 30; ++i) {
        BOOST_CHECK_EQUAL(r.call({"SET", "k:" + std::to_string(i), std::to_string(i)}), "+OK\r\n");
    }
    const auto ep = [](auto& c) { return "127.0.0.1:" + std::to_string(c->port(1)); };
    auto parsed = kythira::parse_redis_migrate_args(
        {"copy", "FROM", ep(from), "USER", "ops", "PASSWORD-ENV", "KYTHIRA_MIGRATE_TOOL_OPS", "TO",
         ep(to), "USER", "ops", "PASSWORD-ENV", "KYTHIRA_MIGRATE_TOOL_OPS", "COUNT", "7"});
    BOOST_REQUIRE(std::holds_alternative<kythira::redis_migrate_args>(parsed));
    kythira::redis_migrate_runner copy(std::get<kythira::redis_migrate_args>(parsed), tool_hooks());
    auto result = copy.run();
    BOOST_REQUIRE_MESSAGE(result._error.empty(), result._error);
    for (const auto& x : result._refusals) {
        BOOST_TEST_MESSAGE("refused " << x);
    }
    BOOST_CHECK_EQUAL(result._checkpoint._counts["keys-written"], 33U);
    resp_client t(to->port(1));
    BOOST_REQUIRE_EQUAL(t.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(t.call({"GET", "k:7"}), bulk("7"));
    BOOST_CHECK_EQUAL(t.call({"HGET", "sccache/h", "f"}), bulk("v"));
    BOOST_CHECK_EQUAL(t.call({"LRANGE", "sccache/l", "0", "-1"}), "*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    const auto pttl = t.call({"PTTL", "sccache/ttl"});
    BOOST_CHECK(pttl.starts_with(":9"));

    // An RDB file Redis 7.2 wrote, into the other cluster: the keys
    // Kythira holds are written, the rest refused by name.
    auto imported = typed_cluster();
    parsed = kythira::parse_redis_migrate_args(
        {"import", std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-7.2.rdb", "TO", ep(imported),
         "USER", "ops", "PASSWORD-ENV", "KYTHIRA_MIGRATE_TOOL_OPS"});
    BOOST_REQUIRE(std::holds_alternative<kythira::redis_migrate_args>(parsed));
    kythira::redis_migrate_runner import(std::get<kythira::redis_migrate_args>(parsed),
                                         tool_hooks());
    result = import.run();
    BOOST_REQUIRE_MESSAGE(result._error.empty(), result._error);
    auto& counts = result._checkpoint._counts;
    BOOST_CHECK_GT(counts["keys-written"], 0U);
    BOOST_CHECK_EQUAL(counts["keys-written"] + counts["keys-refused"] + counts["keys-expired"],
                      counts["keys-read"]);
    resp_client i(imported->port(1));
    BOOST_REQUIRE_EQUAL(i.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(i.call({"DBSIZE"}) != ":0\r\n");
}

BOOST_AUTO_TEST_CASE(list_commands, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("ops", "ops-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };

    BOOST_CHECK_EQUAL(call({"RPUSH", "sccache/l", "b", "c"}), ":2\r\n");
    BOOST_CHECK_EQUAL(call({"LPUSH", "sccache/l", "a"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"LPUSHX", "sccache/none", "a"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"LRANGE", "sccache/l", "0", "-1"}),
                      "*3\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n");
    BOOST_CHECK_EQUAL(call({"LLEN", "sccache/l"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"LINDEX", "sccache/l", "-1"}), bulk("c"));
    BOOST_CHECK_EQUAL(call({"LINDEX", "sccache/l", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"LSET", "sccache/l", "1", "B"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"LINSERT", "sccache/l", "before", "B", "x"}), ":4\r\n");
    BOOST_CHECK_EQUAL(call({"LPOS", "sccache/l", "x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"LPOS", "sccache/l", "x", "RANK", "0"}).substr(0, 25),
                      "-ERR RANK can't be zero: ");
    BOOST_CHECK_EQUAL(call({"LREM", "sccache/l", "0", "x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"LTRIM", "sccache/l", "0", "1"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"RPOPLPUSH", "sccache/l", "sccache/m"}), bulk("B"));
    BOOST_CHECK_EQUAL(call({"LMOVE", "sccache/m", "sccache/l", "left", "right"}), bulk("B"));
    BOOST_CHECK_EQUAL(call({"LMPOP", "2", "sccache/none", "sccache/l", "LEFT", "COUNT", "5"}),
                      "*2\r\n$9\r\nsccache/l\r\n*2\r\n$1\r\na\r\n$1\r\nB\r\n");
    BOOST_CHECK_EQUAL(call({"LMPOP", "1", "sccache/l", "LEFT"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(call({"RPUSH", "sccache/l", "1", "2", "3"}), ":3\r\n");
    BOOST_CHECK_EQUAL(call({"LPOP", "sccache/l"}), bulk("1"));
    BOOST_CHECK_EQUAL(call({"RPOP", "sccache/l", "5"}), "*2\r\n$1\r\n3\r\n$1\r\n2\r\n");
    BOOST_CHECK_EQUAL(call({"LPOP", "sccache/l"}), "$-1\r\n");
    BOOST_CHECK_EQUAL(call({"LPOP", "sccache/l", "2"}), "*-1\r\n");
    BOOST_CHECK_EQUAL(call({"RPUSH", "sccache/t", "x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"TYPE", "sccache/t"}), "+list\r\n");
    BOOST_CHECK_EQUAL(call({"OBJECT", "ENCODING", "sccache/t"}), bulk("listpack"));
    BOOST_CHECK_EQUAL(call({"GET", "sccache/t"}),
                      "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    BOOST_CHECK_EQUAL(call({"RPUSH", "a/t", "y"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"LMOVE", "a/t", "sccache/t", "LEFT", "LEFT"}),
                      "-CROSSSLOT Keys in request don't hash to the same slot\r\n");
    for (const auto* name : {"BLPOP", "BRPOP", "BLMOVE", "BRPOPLPUSH", "BLMPOP"}) {
        BOOST_CHECK(call({name, "sccache/t", "0"}).starts_with("-ERR unknown command"));
    }
    BOOST_CHECK(call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(call({"LPOP", "sccache/none", "2"}), "_\r\n");
    BOOST_CHECK_EQUAL(call({"LRANGE", "a/t", "0", "-1"}), "*1\r\n$1\r\ny\r\n");
}

namespace {
/// The cursor and elements of a RESP2 SCAN-family reply.
auto parse_scan(const std::string& reply) -> std::pair<std::string, std::vector<std::string>> {
    BOOST_REQUIRE_MESSAGE(reply.starts_with("*2\r\n$"), reply);
    std::size_t at = 0;
    const auto line = [&] {
        const auto end = reply.find("\r\n", at);
        BOOST_REQUIRE(end != std::string::npos);
        auto out = reply.substr(at, end - at);
        at = end + 2;
        return out;
    };
    const auto bulk_at = [&] {
        const auto n = std::stoul(line().substr(1));
        auto out = reply.substr(at, n);
        at += n + 2;
        return out;
    };
    (void)line();
    auto cursor = bulk_at();
    const auto count = std::stoul(line().substr(1));
    std::vector<std::string> elements;
    for (std::size_t i = 0; i < count; ++i) {
        elements.push_back(bulk_at());
    }
    BOOST_REQUIRE_EQUAL(at, reply.size());
    return {cursor, elements};
}

/// Every element a walk returns: `head` is `{"SCAN"}` or `{"HSCAN", key}`,
/// `tail` the options; between calls `between(call_number)` runs.
auto scan_walk(resp_client& r, const std::vector<std::string>& head,
               const std::vector<std::string>& tail = {},
               const std::function<void(int)>& between = {}) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::string cursor = "0";
    for (int call = 0; call < 10000; ++call) {
        auto argv = head;
        argv.push_back(cursor);
        argv.insert(argv.end(), tail.begin(), tail.end());
        auto [next, elements] = parse_scan(r.call(argv));
        out.insert(out.end(), elements.begin(), elements.end());
        if (next == "0") {
            return out;
        }
        cursor = next;
        if (between) {
            between(call);
        }
    }
    BOOST_FAIL("the walk never ended");
    return out;
}

auto sorted(std::vector<std::string> v) -> std::vector<std::string> {
    std::sort(v.begin(), v.end());
    return v;
}

auto numbered(const std::string& prefix, int n) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (int i = 0; i < n; ++i) {
        out.push_back(prefix + (i < 10 ? "0" : "") + std::to_string(i));
    }
    return out;
}
}  // namespace

// Task 12 (Requirement 7): SCAN, HSCAN, SSCAN, KEYS and RANDOMKEY over
// both groups, from a node that leads neither or both.
BOOST_AUTO_TEST_CASE(scan_family, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._keys_limit = 50;
    cfg._cursor_idle = std::chrono::milliseconds{3000};
    auto c = typed_cluster(cfg);
    resp_client ops(c->port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client ops2(c->port(2));
    BOOST_REQUIRE_EQUAL(ops2.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(3));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");

    // A command far wider than the old 64-argument limit is accepted, and
    // still fits once forwarding to the leader adds its own arguments.
    {
        resp_client wide(c->port(c->a_follower_of(k_sccache_group)));
        BOOST_REQUIRE_EQUAL(wide.auth("ops", "ops-secret"), "+OK\r\n");
        std::vector<std::string> sadd{"SADD", "sccache/wide"};
        for (int i = 0; i < 500; ++i) {
            sadd.push_back(std::to_string(i));
        }
        BOOST_CHECK_EQUAL(wide.call(sadd), ":500\r\n");
        BOOST_CHECK_EQUAL(wide.call({"DEL", "sccache/wide"}), ":1\r\n");
    }

    // 40 strings in each group, a hash and a set in the upper one.
    const auto lower = numbered("a/k", 40);
    const auto upper = numbered("sccache/k", 40);
    for (const auto& k : lower) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    for (const auto& k : upper) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    std::vector<std::string> fields;
    std::vector<std::string> members;
    for (int batch = 0; batch < 10; ++batch) {
        std::vector<std::string> hset{"HSET", "sccache/h"};
        std::vector<std::string> sadd{"SADD", "sccache/s"};
        for (int i = batch * 30; i < (batch + 1) * 30; ++i) {
            if (i < 200) {
                fields.push_back("f" + std::to_string(i));
                hset.push_back(fields.back());
                hset.push_back(std::to_string(i));
            }
            members.push_back("m" + std::to_string(i));
            sadd.push_back(members.back());
        }
        if (hset.size() > 2) {
            const auto added = ops.call(hset);
            BOOST_REQUIRE_MESSAGE(added.starts_with(":"), added);
        }
        BOOST_REQUIRE_EQUAL(ops.call(sadd), ":30\r\n");
    }
    BOOST_REQUIRE_EQUAL(ops.call({"HLEN", "sccache/h"}), ":200\r\n");
    std::vector<std::string> all = lower;
    all.insert(all.end(), upper.begin(), upper.end());
    all.push_back("sccache/h");
    all.push_back("sccache/s");
    std::sort(all.begin(), all.end());

    // A full walk returns every key exactly once, in any COUNT.
    for (const auto* count : {"1", "7", "10", "1000"}) {
        BOOST_CHECK(sorted(scan_walk(ops, {"SCAN"}, {"COUNT", count})) == all);
    }
    // MATCH narrows the walk to the prefix's range; TYPE filters by type.
    BOOST_CHECK(sorted(scan_walk(ops, {"SCAN"}, {"MATCH", "a/k1*"})) ==
                std::vector<std::string>(lower.begin() + 10, lower.begin() + 20));
    const auto one = parse_scan(ops.call({"SCAN", "0", "MATCH", "a/k1*", "COUNT", "1000"}));
    BOOST_CHECK_EQUAL(one.first, "0");
    BOOST_CHECK_EQUAL(one.second.size(), 10u);
    BOOST_CHECK(scan_walk(ops, {"SCAN"}, {"MATCH", "*k3?", "COUNT", "5"}).size() == 20u);
    BOOST_CHECK(scan_walk(ops, {"SCAN"}, {"TYPE", "HASH"}) ==
                std::vector<std::string>{"sccache/h"});
    BOOST_CHECK(scan_walk(ops, {"SCAN"}, {"TYPE", "set"}) == std::vector<std::string>{"sccache/s"});
    BOOST_CHECK_EQUAL(scan_walk(ops, {"SCAN"}, {"TYPE", "string"}).size(), 80u);
    BOOST_CHECK(scan_walk(ops, {"SCAN"}, {"TYPE", "zset"}).empty());
    BOOST_CHECK_EQUAL(ops.call({"SCAN", "0", "COUNT", "0"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SCAN", "0", "COUNT", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SCAN", "0", "MATCH"}), "-ERR syntax error\r\n");

    // A user sees only the keys their scopes let them read, and a MATCH
    // outside every scope ends at once.
    std::vector<std::string> farm_keys;
    for (const auto& k : all) {
        if (k.starts_with("sccache/")) {
            farm_keys.push_back(k);
        }
    }
    BOOST_CHECK(sorted(scan_walk(farm, {"SCAN"}, {"COUNT", "9"})) == farm_keys);
    BOOST_CHECK_EQUAL(farm.call({"SCAN", "0", "MATCH", "a/*"}), "*2\r\n$1\r\n0\r\n*0\r\n");
    // Keys outside the scopes are not counted against COUNT either: the
    // 40 keys of the lower group cost the first call nothing.
    BOOST_CHECK_EQUAL(parse_scan(farm.call({"SCAN", "0", "COUNT", "40"})).second.size(), 40u);

    // A cursor is resumed on any node: the issuer serves it.
    const auto first = parse_scan(ops.call({"SCAN", "0", "COUNT", "5"}));
    BOOST_REQUIRE_NE(first.first, "0");
    auto rest = parse_scan(ops2.call({"SCAN", first.first, "COUNT", "1000"}));
    BOOST_CHECK_EQUAL(rest.first, "0");
    rest.second.insert(rest.second.end(), first.second.begin(), first.second.end());
    BOOST_CHECK(sorted(rest.second) == all);
    // A finished, unknown, malformed or someone else's cursor is invalid.
    const std::string invalid = "-ERR invalid cursor\r\n";
    BOOST_CHECK_EQUAL(ops.call({"SCAN", first.first}), invalid);
    BOOST_CHECK_EQUAL(ops.call({"SCAN", "12345"}), invalid);
    BOOST_CHECK_EQUAL(ops.call({"SCAN", "x"}), invalid);
    const auto held = parse_scan(ops.call({"SCAN", "0", "COUNT", "5"})).first;
    BOOST_CHECK_EQUAL(farm.call({"SCAN", held}), invalid);
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.CURSOR", "ops", "SCAN", held}).substr(0, 7), "-NOPERM");

    // HSCAN and SSCAN walk a large collection in element order; a small
    // one comes back whole.
    auto pairs = scan_walk(ops2, {"HSCAN", "sccache/h"}, {"COUNT", "33"});
    BOOST_REQUIRE_EQUAL(pairs.size(), 400u);
    std::vector<std::string> got_fields;
    for (std::size_t i = 0; i < pairs.size(); i += 2) {
        got_fields.push_back(pairs[i]);
        BOOST_CHECK_EQUAL(pairs[i], "f" + pairs[i + 1]);
    }
    BOOST_CHECK(sorted(got_fields) == sorted(fields));
    BOOST_CHECK_EQUAL(scan_walk(ops, {"HSCAN", "sccache/h"}, {"MATCH", "f1?"}).size(), 20u);
    BOOST_CHECK(sorted(scan_walk(farm, {"SSCAN", "sccache/s"}, {"COUNT", "50"})) ==
                sorted(members));
    BOOST_CHECK_EQUAL(ops.call({"SADD", "a/small", "x", "y"}), ":2\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SSCAN", "a/small", "0", "COUNT", "1"}),
                      "*2\r\n$1\r\n0\r\n*2\r\n$1\r\nx\r\n$1\r\ny\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SSCAN", "a/none", "0"}), "*2\r\n$1\r\n0\r\n*0\r\n");
    BOOST_CHECK(ops.call({"HSCAN", "sccache/s", "0"}).starts_with("-WRONGTYPE"));
    BOOST_CHECK(ops.call({"SSCAN", "a/k00", "0"}).starts_with("-WRONGTYPE"));
    BOOST_CHECK(ops.call({"SSCAN", "sccache/s", "0", "TYPE", "set"}) == "-ERR syntax error\r\n");
    const auto member_cursor =
        parse_scan(ops.call({"SSCAN", "sccache/s", "0", "COUNT", "5"})).first;
    BOOST_CHECK_EQUAL(ops.call({"SSCAN", "sccache/h", member_cursor}), invalid);
    BOOST_CHECK_EQUAL(ops.call({"SCAN", member_cursor}), invalid);
    BOOST_CHECK_EQUAL(ops.call({"DEL", "a/small"}), ":1\r\n");

    // KEYS: admin only, every match, or an error rather than a truncated
    // list past the limit.
    const auto keys = ops.call({"KEYS", "a/k0*"});
    BOOST_CHECK(keys.starts_with("*10\r\n"));
    BOOST_CHECK(ops.call({"KEYS", "*"}).starts_with("-ERR KEYS would return more than 50 keys"));
    BOOST_CHECK_EQUAL(ops.call({"KEYS", "nothing*"}), "*0\r\n");
    BOOST_CHECK(farm.call({"KEYS", "sccache/*"}).starts_with("-NOPERM"));

    // RANDOMKEY returns some key.
    for (int i = 0; i < 10; ++i) {
        const auto pick = ops2.call({"RANDOMKEY"});
        BOOST_REQUIRE(pick.starts_with("$"));
        const auto key = pick.substr(pick.find("\r\n") + 2, pick.size() - pick.find("\r\n") - 4);
        BOOST_CHECK(std::binary_search(all.begin(), all.end(), key));
    }

    // An idle cursor expires.
    const auto idle = parse_scan(ops.call({"SCAN", "0", "COUNT", "5"})).first;
    std::this_thread::sleep_for(std::chrono::milliseconds{3500});
    BOOST_CHECK_EQUAL(ops.call({"SCAN", idle}), invalid);
}

// Task 12 (Requirement 7.3): the cursor holds a key, not a slot, so a walk
// that runs while a group splits, merges back and changes leader returns
// every key that existed throughout exactly once.
BOOST_AUTO_TEST_CASE(a_walk_survives_splits_merges_and_leader_moves,
                     *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client ops(c->port(2));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    auto all = numbered("a/k", 60);
    const auto upper = numbered("x/k", 30);
    all.insert(all.end(), upper.begin(), upper.end());
    for (const auto& k : all) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    std::sort(all.begin(), all.end());

    // Round 0 splits the lower group, round 1 the upper one (a group just
    // merged is in its cooldown).
    for (int round = 0; round < 2; ++round) {
        const group_id_type parent = round == 0 ? 1 : 2;
        std::optional<group_id_type> child;
        int splits = 0;
        int merges = 0;
        int moves = 0;
        const auto got = scan_walk(ops, {"SCAN"}, {"COUNT", "6"}, [&](int call) {
            switch (call % 4) {
                case 0:
                    if (!child) {
                        child = c->split(parent, round == 0 ? "a/k30" : "x/k15");
                        splits += child ? 1 : 0;
                    }
                    break;
                case 1:
                    moves += c->move_leader(3 - parent) ? 1 : 0;
                    break;
                case 2:
                    if (child) {
                        moves += c->move_leader(*child) ? 1 : 0;
                    }
                    break;
                default:
                    if (child && c->merge(*child, parent)) {
                        ++merges;
                        child.reset();
                    }
                    break;
            }
        });
        BOOST_TEST_MESSAGE("round " << round << ": " << splits << " splits, " << merges
                                    << " merges, " << moves << " leader moves");
        BOOST_CHECK(sorted(got) == all);
        BOOST_CHECK_GT(splits, 0);
        BOOST_CHECK_GT(merges + moves, 0);
        if (child) {
            // A child split off by the last call may not have elected a
            // leader yet, or may still be in its post-split cooldown:
            // retry the clean-up merge for a while.
            bool merged = false;
            const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds{15};
            while (!(merged = c->merge(*child, parent)) &&
                   std::chrono::steady_clock::now() < give_up) {
                std::this_thread::sleep_for(std::chrono::milliseconds{200});
            }
            BOOST_CHECK(merged);
        }
    }
}

// Task 13 (Requirement 8.1-8.3, 8.5): prefix delete group by group in
// bounded entries, the flush guard, and an exact DBSIZE.
BOOST_AUTO_TEST_CASE(prefix_delete_flush_and_dbsize, *boost::unit_test::timeout(240)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._range_delete_keys = 7;
    auto c = typed_cluster(cfg);
    resp_client ops(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(1));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");

    for (const auto& k : numbered("a/x/", 20)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    for (const auto& k : numbered("a/y/", 5)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    for (const auto& k : numbered("sccache/x/", 15)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    BOOST_REQUIRE_EQUAL(ops.call({"HSET", "sccache/x/h", "f", "v"}), ":1\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"SET", "sccache/y", "v"}), "+OK\r\n");
    // Every group counted once, from any node.
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":42\r\n");
    BOOST_CHECK_EQUAL(farm.call({"DBSIZE"}), ":42\r\n");

    // 20 keys in entries of 7; the neighbouring prefix stays.
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.DELPREFIX", "a/x/"}), ":20\r\n");
    BOOST_CHECK_EQUAL(ops.call({"EXISTS", "a/x/00", "a/x/19"}), ":0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"EXISTS", "a/y/00", "a/y/04"}), ":2\r\n");
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.DELPREFIX", "a/x/"}), ":0\r\n");
    // A prefix whose range two groups share: both are walked.
    const auto child = c->split(k_sccache_group, "sccache/x/07");
    BOOST_REQUIRE(child.has_value());
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":22\r\n");
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.DELPREFIX", "sccache/x/"}), ":16\r\n");
    BOOST_CHECK_EQUAL(ops.call({"GET", "sccache/y"}), bulk("v"));
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":6\r\n");

    // Admin only, never an empty prefix, and the internal hop is internal.
    BOOST_CHECK(farm.call({"KYTHIRA.DELPREFIX", "sccache/"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.DELPREFIX", ""}),
                      "-ERR KYTHIRA.DELPREFIX needs a non-empty prefix; use FLUSHALL\r\n");
    BOOST_CHECK(ops.call({"KYTHIRA.RANGEDEL", "a", "0", ""}).starts_with("-NOPERM"));
    // Flushing is off unless the cluster turns it on.
    BOOST_CHECK_EQUAL(ops.call({"FLUSHALL"}),
                      "-ERR FLUSHALL is disabled on this cluster (KYTHIRA_REDIS_ALLOW_FLUSH)\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FLUSHDB", "ASYNC"}),
                      "-ERR FLUSHDB is disabled on this cluster (KYTHIRA_REDIS_ALLOW_FLUSH)\r\n");
    BOOST_CHECK(farm.call({"FLUSHDB"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":6\r\n");
}

BOOST_AUTO_TEST_CASE(flush_when_the_cluster_allows_it, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._allow_flush = true;
    cfg._range_delete_keys = 5;
    auto c = typed_cluster(cfg);
    resp_client ops(c->port(1));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    for (const auto& k : numbered("a/", 12)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    for (const auto& k : numbered("sccache/", 12)) {
        BOOST_REQUIRE_EQUAL(ops.call({"RPUSH", k, "v"}), ":1\r\n");
    }
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":24\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FLUSHDB", "NOW"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FLUSHALL", "SYNC"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SET", "a/again", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FLUSHDB"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DBSIZE"}), ":0\r\n");
}

// Task 13 (Requirement 8.4-8.5): usage per bucket over both groups, and
// MEMORY USAGE.
BOOST_AUTO_TEST_CASE(usage_and_memory_usage, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client ops(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(1));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    for (const auto& k : numbered("a/x/", 20)) {  // 6-byte keys, 1-byte values
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    for (const auto& k : numbered("a/y/", 3)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "vv"}), "+OK\r\n");
    }
    for (const auto& k : numbered("sccache/", 2)) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", k, "v"}), "+OK\r\n");
    }
    const auto row = [](const std::string& bucket, int keys, int bytes) {
        return "*3\r\n" + bulk(bucket) + ":" + std::to_string(keys) +
               "\r\n:" + std::to_string(bytes) + "\r\n";
    };
    // Depth 1 at "/": one bucket per top-level prefix, largest first.
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.USAGE", "DELIM", "/"}),
                      "*2\r\n" + row("a/", 23, 20 * 7 + 3 * 8) + row("sccache/", 2, 2 * 11));
    // A prefix and a deeper cut.
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.USAGE", "a/", "DEPTH", "2", "DELIM", "/"}),
                      "*2\r\n" + row("a/x/", 20, 140) + row("a/y/", 3, 24));
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.USAGE", "zzz"}), "*0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.USAGE", "a/", "DEPTH", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.USAGE", "a/", "WIDTH", "1"}), "-ERR syntax error\r\n");
    BOOST_CHECK(farm.call({"KYTHIRA.USAGE"}).starts_with("-NOPERM"));

    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "USAGE", "a/x/00"}), ":23\r\n");
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "USAGE", "a/x/00", "SAMPLES", "5"}), ":23\r\n");
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "USAGE", "a/none"}), "$-1\r\n");
    // Task 45 answers DOCTOR; a SAMPLES with no count is Redis's syntax error.
    BOOST_CHECK(ops.call({"MEMORY", "DOCTOR"}).find("Hi Sam") != std::string::npos);
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "USAGE", "a/x/00", "SAMPLES"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(farm.call({"MEMORY", "USAGE", "sccache/00"}), ":27\r\n");
    BOOST_CHECK(farm.call({"MEMORY", "USAGE", "a/x/00"}).starts_with("-NOPERM"));
}

// Task 13 (Requirement 22.2-22.3): INFO's keyspace, commandstats and
// errorstats sections in Redis's format, and the slow log with values
// never shown.
BOOST_AUTO_TEST_CASE(info_sections_and_slowlog, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._slowlog_slower_than_us = 0;  // every command
    cfg._slowlog_max_len = 5;
    auto c = typed_cluster(cfg);
    resp_client ops(c->port(2));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(2));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"SET", "a/k", "v"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"EXPIRE", "a/k", "1000"}), ":1\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"SET", "sccache/k", "v"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"GET", "a/k"}), bulk("v"));
    BOOST_REQUIRE(ops.call({"GET"}).starts_with("-ERR wrong number"));
    BOOST_REQUIRE(ops.call({"HSET", "a/k", "f", "v"}).starts_with("-WRONGTYPE"));
    BOOST_REQUIRE(farm.call({"GET", "a/k"}).starts_with("-NOPERM"));

    const auto info = [&](std::vector<std::string> argv) {
        argv.insert(argv.begin(), "INFO");
        const auto reply = ops.call(argv);
        BOOST_REQUIRE(reply.starts_with("$"));
        return reply.substr(reply.find("\r\n") + 2);
    };
    const auto stats = info({"commandstats"});
    BOOST_CHECK(stats.starts_with("# Commandstats\r\n"));
    BOOST_CHECK(stats.find("cmdstat_get:calls=1,usec=") != std::string::npos);
    BOOST_CHECK(stats.find(",rejected_calls=2,failed_calls=0\r\n") != std::string::npos);
    BOOST_CHECK(stats.find("cmdstat_set:calls=2,") != std::string::npos);
    BOOST_CHECK(stats.find("cmdstat_hset:calls=1,") != std::string::npos);
    BOOST_CHECK(stats.find("rejected_calls=0,failed_calls=1\r\n") != std::string::npos);
    const auto errors = info({"errorstats"});
    BOOST_CHECK(errors.starts_with("# Errorstats\r\n"));
    BOOST_CHECK(errors.find("errorstat_ERR:count=1\r\n") != std::string::npos);
    BOOST_CHECK(errors.find("errorstat_NOPERM:count=1\r\n") != std::string::npos);
    BOOST_CHECK(errors.find("errorstat_WRONGTYPE:count=1\r\n") != std::string::npos);
    // Keyspace counts the whole cluster, each group once.
    const auto keyspace = info({"keyspace"});
    BOOST_CHECK(keyspace.starts_with("# Keyspace\r\ndb0:keys=2,expires=1,avg_ttl=0\r\n"));
    BOOST_CHECK(keyspace.find("kythira_keyspace_scope:cluster\r\n") != std::string::npos);
    const auto by_default = info({});
    BOOST_CHECK(by_default.starts_with("# Server\r\n"));
    BOOST_CHECK(by_default.find("# Errorstats") != std::string::npos);
    BOOST_CHECK(by_default.find("db0:keys=2,") != std::string::npos);
    BOOST_CHECK(by_default.find("# Commandstats") == std::string::npos);
    BOOST_CHECK(info({"all"}).find("# Commandstats") != std::string::npos);
    const auto two = info({"server", "clients"});
    BOOST_CHECK(two.find("# Clients") != std::string::npos);
    BOOST_CHECK(two.find("# Stats") == std::string::npos);

    // The slow log keeps the newest five; a value never appears in it.
    // SLOWLOG logs itself, as in Redis, so the SET is second newest.
    BOOST_REQUIRE_EQUAL(ops.call({"SET", "a/secret", "hunter2-value"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SLOWLOG", "LEN"}), ":5\r\n");
    const auto newest = ops.call({"SLOWLOG", "GET", "2"});
    BOOST_CHECK(newest.starts_with("*2\r\n*6\r\n:"));
    BOOST_CHECK(newest.find("*2\r\n$7\r\nSLOWLOG\r\n$3\r\nLEN\r\n") != std::string::npos);
    BOOST_CHECK(newest.find("*3\r\n$3\r\nSET\r\n$8\r\na/secret\r\n$10\r\n(redacted)\r\n") !=
                std::string::npos);
    BOOST_CHECK(newest.find("hunter2") == std::string::npos);
    BOOST_CHECK(ops.call({"SLOWLOG", "GET"}).starts_with("*5\r\n"));
    BOOST_CHECK(ops.call({"SLOWLOG", "GET", "-1"}).starts_with("*5\r\n"));
    BOOST_CHECK_EQUAL(ops.call({"SLOWLOG", "GET", "-2"}),
                      "-ERR count should be greater than or equal to -1\r\n");
    BOOST_CHECK(ops.call({"SLOWLOG", "HELP"}).starts_with("*9\r\n"));
    BOOST_CHECK(ops.call({"SLOWLOG", "NOPE"}).starts_with("-ERR unknown subcommand"));
    BOOST_CHECK(farm.call({"SLOWLOG", "LEN"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(ops.call({"SLOWLOG", "RESET"}), "+OK\r\n");
    // Only the RESET, logged once it ran, as Redis logs it.
    BOOST_CHECK_EQUAL(ops.call({"SLOWLOG", "LEN"}), ":1\r\n");
}

// Task 48 (Requirement 47.1, D21): SAVE, BGSAVE, LASTSAVE and BGREWRITEAOF
// snapshot and compact every group on every node; no file is written.
BOOST_AUTO_TEST_CASE(persistence_commands_snapshot_the_groups, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client ops(c->port(2));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(2));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    for (int i = 0; i < 20; ++i) {
        BOOST_REQUIRE_EQUAL(ops.call({"SET", "k" + std::to_string(i), "v"}), "+OK\r\n");
    }
    const auto secs = [](const std::string& r) {
        BOOST_REQUIRE_MESSAGE(r.starts_with(":"), r);
        return std::stoll(r.substr(1));
    };
    const auto now = [] {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    };
    // Before any save, LASTSAVE is the oldest replica's start.
    const auto first = secs(ops.call({"LASTSAVE"}));
    BOOST_CHECK_LE(first, now());
    std::this_thread::sleep_for(std::chrono::milliseconds{1100});
    const auto before = now();
    BOOST_CHECK_EQUAL(ops.call({"SAVE"}), "+OK\r\n");
    // Every replica on every node saved.
    const auto saved = secs(ops.call({"LASTSAVE"}));
    BOOST_CHECK_GE(saved, before);
    BOOST_CHECK_GT(saved, first);
    const auto info = [&] { return ops.call({"INFO", "persistence"}); };
    BOOST_CHECK(info().find("rdb_saves:1\r\n") != std::string::npos);

    const auto settled = [&](const std::string& field) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
        while (std::chrono::steady_clock::now() < deadline) {
            if (info().find(field + "_in_progress:0\r\n") != std::string::npos) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
        return false;
    };
    BOOST_CHECK_EQUAL(ops.call({"BGSAVE"}), "+Background saving started\r\n");
    BOOST_REQUIRE(settled("rdb_bgsave"));
    BOOST_CHECK(info().find("rdb_saves:2\r\n") != std::string::npos);
    BOOST_CHECK(info().find("rdb_last_bgsave_status:ok\r\n") != std::string::npos);
    BOOST_CHECK_EQUAL(ops.call({"BGSAVE", "SCHEDULE"}), "+Background saving started\r\n");
    BOOST_REQUIRE(settled("rdb_bgsave"));
    BOOST_CHECK_EQUAL(ops.call({"BGSAVE", "NOW"}), "-ERR syntax error\r\n");
    BOOST_CHECK(
        ops.call({"BGSAVE", "SCHEDULE", "x"}).starts_with("-ERR wrong number of arguments"));
    BOOST_CHECK_EQUAL(ops.call({"BGREWRITEAOF"}),
                      "+Background append only file rewriting started\r\n");
    BOOST_REQUIRE(settled("aof_rewrite"));
    BOOST_CHECK(info().find("aof_rewrites:1\r\n") != std::string::npos);
    BOOST_CHECK(ops.call({"SAVE", "x"}).starts_with("-ERR wrong number of arguments"));
    // @admin and @dangerous, as in Redis.
    BOOST_CHECK(farm.call({"SAVE"}).starts_with("-NOPERM"));
    BOOST_CHECK(farm.call({"LASTSAVE"}).starts_with("-NOPERM"));
    // The data is still there.
    BOOST_CHECK_EQUAL(ops.call({"GET", "k7"}), "$1\r\nv\r\n");
}

// Task 45 (Requirement 45.6): TIME, LOLWUT, LATENCY, WAITAOF, MEMORY's
// other subcommands and INFO's full sections.
BOOST_AUTO_TEST_CASE(server_surface_commands, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    redis_gateway_config cfg;
    cfg._latency_monitor_threshold_ms = 1;
    auto c = typed_cluster(cfg);
    resp_client ops(c->port(2));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(2));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");

    // TIME: seconds and microseconds, as bulk strings.
    const auto time = ops.call({"TIME"});
    BOOST_REQUIRE(time.starts_with("*2\r\n$10\r\n"));
    const auto secs = std::stoll(time.substr(9, 10));
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    BOOST_CHECK_LE(std::llabs(secs - now), 5);
    BOOST_CHECK(ops.call({"TIME", "x"}).starts_with("-ERR wrong number of arguments"));

    // LOLWUT: the version line, or a picture for versions 5 and 6.
    BOOST_CHECK_EQUAL(ops.call({"LOLWUT"}), bulk("Redis ver. 7.0.0\n"));
    BOOST_CHECK(ops.call({"LOLWUT", "VERSION", "5", "20"}).find("Georg Nees - schotter") !=
                std::string::npos);
    BOOST_CHECK_EQUAL(ops.call({"LOLWUT", "VERSION", "x"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(farm.call({"LOLWUT"}), bulk("Redis ver. 7.0.0\n"));

    // WAITAOF: a write is on a quorum before its reply (D18).
    BOOST_CHECK_EQUAL(ops.call({"WAITAOF", "1", "1", "0"}), "*2\r\n:1\r\n:1\r\n");
    BOOST_CHECK_EQUAL(ops.call({"WAITAOF", "2", "0", "0"}),
                      "-ERR value is out of range, value must between 0 and 1\r\n");
    BOOST_CHECK_EQUAL(ops.call({"WAITAOF", "0", "-1", "0"}),
                      "-ERR value is out of range, must be positive\r\n");
    BOOST_CHECK_EQUAL(ops.call({"WAITAOF", "0", "0", "-1"}), "-ERR timeout is negative\r\n");
    BOOST_CHECK_EQUAL(ops.call({"WAITAOF", "0", "0", "x"}),
                      "-ERR timeout is not an integer or out of range\r\n");

    // LATENCY: nothing until a command takes a millisecond or more.
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "LATEST"}), "*0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "HISTORY", "command"}), "*0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "GRAPH", "command"}),
                      "-ERR No samples available for event 'command'\r\n");
    std::vector<std::string> push = {"RPUSH", "a/big"};
    for (int i = 0; i < 20000; ++i) {
        push.push_back("element-" + std::to_string((i * 7919) % 20000));
    }
    BOOST_REQUIRE_EQUAL(ops.call(push), ":20000\r\n");
    // The push itself may have been a `fast-command` sample.
    BOOST_REQUIRE(ops.call({"LATENCY", "RESET"}).starts_with(":"));
    for (int i = 0; i < 20 && ops.call({"LATENCY", "LATEST"}) == "*0\r\n"; ++i) {
        BOOST_REQUIRE(ops.call({"SORT", "a/big", "ALPHA"}).starts_with("*20000\r\n"));
    }
    const auto latest = ops.call({"LATENCY", "LATEST"});
    BOOST_CHECK(latest.starts_with("*1\r\n*4\r\n$7\r\ncommand\r\n:"));
    BOOST_CHECK(ops.call({"LATENCY", "HISTORY", "command"}).starts_with("*1\r\n*2\r\n:"));
    BOOST_CHECK(ops.call({"LATENCY", "GRAPH", "command"}).find("command - high ") !=
                std::string::npos);
    BOOST_CHECK(ops.call({"LATENCY", "DOCTOR"}).find("1. command: ") != std::string::npos);
    const auto histogram = ops.call({"LATENCY", "HISTOGRAM", "rpush", "nosuch", "RPUSH"});
    BOOST_CHECK(
        histogram.starts_with("*2\r\n$5\r\nrpush\r\n*4\r\n$5\r\ncalls\r\n:1\r\n"
                              "$14\r\nhistogram_usec\r\n*2\r\n:"));
    BOOST_CHECK(ops.call({"LATENCY", "HELP"}).starts_with("*17\r\n+LATENCY <subcommand>"));
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "NOPE"}),
                      "-ERR unknown subcommand 'NOPE'. Try LATENCY HELP.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "LATEST", "x"}),
                      "-ERR wrong number of arguments for 'latency|latest' command\r\n");
    BOOST_CHECK(farm.call({"LATENCY", "LATEST"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(ops.call({"LATENCY", "RESET", "nosuch"}), ":0\r\n");
    BOOST_CHECK(ops.call({"LATENCY", "RESET"}).starts_with(":"));

    // MEMORY: this node's numbers, Redis's fields.
    const auto stats = ops.call({"MEMORY", "STATS"});
    BOOST_CHECK(stats.starts_with("*"));
    for (const auto* field : {"peak.allocated", "keys.count", "dataset.bytes", "fragmentation"}) {
        BOOST_CHECK_MESSAGE(stats.find(std::string("\r\n") + field + "\r\n") != std::string::npos,
                            field);
    }
    BOOST_CHECK(ops.call({"MEMORY", "DOCTOR"}).find("Hi Sam") != std::string::npos);
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "PURGE"}), "+OK\r\n");
    BOOST_CHECK(ops.call({"MEMORY", "MALLOC-STATS"}).starts_with("$"));
    BOOST_CHECK(ops.call({"MEMORY", "HELP"}).starts_with("*14\r\n+MEMORY <subcommand>"));
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "STATS", "x"}),
                      "-ERR wrong number of arguments for 'memory|stats' command\r\n");
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "NOPE"}),
                      "-ERR unknown subcommand 'NOPE'. Try MEMORY HELP.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"MEMORY", "USAGE", "a/big", "SAMPLES"}), "-ERR syntax error\r\n");
    BOOST_CHECK(ops.call({"MEMORY", "USAGE", "a/big"}).starts_with(":"));

    // INFO: every Redis section, Kythira's values where it has them.
    const auto info = ops.call({"INFO"});
    for (const auto* part : {"# Server\r\n", "# Clients\r\n", "# Memory\r\n", "# Persistence\r\n",
                             "# Stats\r\n", "# Replication\r\n", "# CPU\r\n", "# Modules\r\n",
                             "# Errorstats\r\n", "# Cluster\r\n", "# Keyspace\r\n", "\r\nhz:10\r\n",
                             "\r\nprocess_id:", "\r\nmaxmemory_policy:", "\r\naof_enabled:0\r\n",
                             "\r\nused_cpu_sys:", "\r\nredis_git_sha1:00000000\r\n"}) {
        BOOST_CHECK_MESSAGE(info.find(part) != std::string::npos, part);
    }
    BOOST_CHECK(info.find("# Latencystats") == std::string::npos);
    const auto all = ops.call({"INFO", "latencystats"});
    BOOST_CHECK(all.find("latency_percentiles_usec_rpush:p50=") != std::string::npos);

    // RESP3: the text replies are verbatim strings.
    BOOST_REQUIRE(ops.call({"HELLO", "3"}).starts_with("%"));
    BOOST_CHECK_EQUAL(ops.call({"LOLWUT"}), "=21\r\ntxt:Redis ver. 7.0.0\n\r\n");
    BOOST_CHECK(ops.call({"MEMORY", "STATS"}).starts_with("%"));
}

// Task 45 (Requirement 45.7, 45.8): DEBUG behind its switch, with the
// answers Redis 7.4.12 gave for the same requests; FAILOVER moving this
// node's leaders; SHUTDOWN stopping the node through its hook.
BOOST_AUTO_TEST_CASE(debug_failover_and_shutdown, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    std::atomic<int> shutdowns{0};
    redis_gateway_config cfg;
    cfg._enable_debug_command = "yes";
    cfg._shutdown = [&shutdowns] { ++shutdowns; };
    auto c = typed_cluster(cfg);
    const auto leader = c->leader_of(1);
    BOOST_REQUIRE_NE(leader, 0U);
    resp_client ops(c->port(leader));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    resp_client farm(c->port(leader));
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");

    // DEBUG: admin only; the subcommands client suites use.
    BOOST_CHECK(farm.call({"DEBUG", "SLEEP", "0"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "SLEEP", "0"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "SLEEP", "x"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "SLEEP"}),
                      "-ERR unknown subcommand or wrong number of arguments for 'SLEEP'. Try "
                      "DEBUG HELP.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG"}),
                      "-ERR wrong number of arguments for 'debug' command\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "ERROR", "boom"}), "-boom\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "PROTOCOL", "bignum"}),
                      "$37\r\n1234567999999999999999999999999999999\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "PROTOCOL", "push"}),
                      "-ERR RESP2 is not supported by this command\r\n");
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "SET-ACTIVE-EXPIRE", "0"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(
        ops.call({"DEBUG", "QUICKLIST-PACKED-THRESHOLD", "-1"}),
        "-ERR argument must be a memory value bigger than 1 and smaller than 4gb\r\n");
    BOOST_CHECK(ops.call({"DEBUG", "RELOAD"}).starts_with("-ERR DEBUG RELOAD is refused"));
    BOOST_CHECK(ops.call({"DEBUG", "SEGFAULT"}).starts_with("-ERR DEBUG SEGFAULT is refused"));
    BOOST_CHECK(ops.call({"DEBUG", "DIGEST"}).starts_with("-ERR DEBUG DIGEST is not supported"));
    BOOST_CHECK(ops.call({"DEBUG", "NOSUCH"}).starts_with("-ERR unknown subcommand"));
    BOOST_CHECK(ops.call({"DEBUG", "HELP"}).starts_with("*110\r\n+DEBUG <subcommand>"));
    BOOST_CHECK_EQUAL(ops.call({"SET", "s", "ab"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SET", "n", "123"}), "+OK\r\n");
    const auto s = ops.call({"DEBUG", "OBJECT", "s"});
    BOOST_CHECK_MESSAGE(
        s.starts_with("+Value at:0x0 refcount:1 encoding:embstr serializedlength:3 lru:"), s);
    const auto n = ops.call({"DEBUG", "OBJECT", "n"});
    BOOST_CHECK_MESSAGE(
        n.starts_with("+Value at:0x0 refcount:2147483647 encoding:int serializedlength:2 lru:0 "
                      "lru_seconds_idle:"),
        n);
    BOOST_CHECK_EQUAL(ops.call({"DEBUG", "OBJECT", "nokey"}), "-ERR no such key\r\n");
    BOOST_CHECK_EQUAL(ops.call({"CONFIG", "GET", "enable-debug-command"}),
                      "*2\r\n" + bulk("enable-debug-command") + bulk("yes"));
    {
        resp_client three(c->port(leader));
        BOOST_REQUIRE_EQUAL(three.auth("ops", "ops-secret"), "+OK\r\n");
        BOOST_REQUIRE(three.call({"HELLO", "3"}).starts_with("%"));
        BOOST_CHECK_EQUAL(three.call({"DEBUG", "PROTOCOL", "map"}),
                          "%3\r\n:0\r\n#f\r\n:1\r\n#t\r\n:2\r\n#f\r\n");
        // An attribute comes ahead of its reply, as its own RESP value.
        BOOST_CHECK_EQUAL(three.call({"DEBUG", "PROTOCOL", "attrib"}),
                          "|1\r\n$14\r\nkey-popularity\r\n*2\r\n$7\r\nkey:123\r\n:90\r\n");
        BOOST_CHECK_EQUAL(three.read_reply(), "$39\r\nSome real reply following the attribute\r\n");
    }

    // FAILOVER: Redis's parsing, then the leader hands group 1 on.
    BOOST_CHECK_EQUAL(farm.call({"FAILOVER"}).substr(0, 7), "-NOPERM");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "ABORT"}), "-ERR No failover in progress.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "TIMEOUT", "0"}),
                      "-ERR FAILOVER timeout must be greater than 0\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "FORCE"}),
                      "-ERR FAILOVER with force option requires both a timeout and target HOST "
                      "and IP.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "TO", "192.0.2.1", "1"}),
                      "-ERR FAILOVER target HOST and PORT is not a replica.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "NOW"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(ops.call({"FAILOVER", "TIMEOUT", "8000"}), "+OK\r\n");
    // The old leader steps down once the new one's election is won.
    const auto moved_by = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (c->leader_of(1) == leader && std::chrono::steady_clock::now() < moved_by) {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_CHECK_NE(c->leader_of(1), leader);

    // SHUTDOWN: Redis's parsing, then the hook, and the connection closes.
    BOOST_CHECK_EQUAL(ops.call({"SHUTDOWN", "ABORT"}), "-ERR No shutdown in progress.\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SHUTDOWN", "SAVE", "NOSAVE"}), "-ERR syntax error\r\n");
    BOOST_CHECK_EQUAL(ops.call({"SHUTDOWN", "LATER"}), "-ERR syntax error\r\n");
    BOOST_CHECK(farm.call({"SHUTDOWN"}).starts_with("-NOPERM"));
    BOOST_CHECK_EQUAL(shutdowns.load(), 0);
    ops.send_raw(resp_client::encode({"SHUTDOWN", "NOW"}));
    BOOST_CHECK(ops.wait_closed(std::chrono::seconds{10}));
    BOOST_CHECK_EQUAL(shutdowns.load(), 1);
}

// Requirement 5.4: the rule is decided in apply(), so writers racing to
// create one key cannot both pass: exactly one INCR creates it and every
// other one finds it existing. In a mutable prefix every INCR counts.
BOOST_AUTO_TEST_CASE(racing_writers_under_the_immutable_rule, *boost::unit_test::timeout(180)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    {
        resp_client ops(c.port(1));
        BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.FORMAT", "UPGRADE", "3"}), "+OK\r\n");
    }
    constexpr int k_writers = 8;
    const auto race = [&](const std::string& user, const std::string& secret,
                          const std::string& key) {
        // Log in first, one at a time (the AUTH limiter counts concurrent
        // attempts per address), spread over every node: followers forward.
        std::vector<std::unique_ptr<resp_client>> clients;
        for (int i = 0; i < k_writers; ++i) {
            clients.push_back(
                std::make_unique<resp_client>(c.port(static_cast<node_id_t>(1 + (i % 3)))));
            BOOST_REQUIRE_EQUAL(clients.back()->auth(user, secret), "+OK\r\n");
        }
        std::vector<std::string> replies(k_writers);
        std::vector<std::thread> threads;
        std::atomic<int> ready{0};
        for (int i = 0; i < k_writers; ++i) {
            threads.emplace_back([&, i] {
                ready.fetch_add(1);
                while (ready.load() < k_writers) {
                    std::this_thread::yield();
                }
                // A forward the leader could not take is refused before
                // anything is proposed, and says to retry.
                auto& reply = replies[static_cast<std::size_t>(i)];
                for (int attempt = 0; attempt < 50; ++attempt) {
                    reply = clients[static_cast<std::size_t>(i)]->call({"INCR", key});
                    if (reply != "-ERR shard has no reachable leader, retry\r\n") {
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{20});
                }
            });
        }
        for (auto& t : threads) {
            t.join();
        }
        return replies;
    };
    const auto fixed = race("farm", "farm-secret", "sccache/race");
    BOOST_CHECK_EQUAL(std::ranges::count(fixed, std::string(":1\r\n")), 1);
    BOOST_CHECK_EQUAL(
        std::ranges::count(fixed, std::string("-ERR value conflict for an existing key\r\n")),
        k_writers - 1);
    auto counted = race("counter", "counter-secret", "sccache/counters/race");
    std::ranges::sort(counted);
    std::vector<std::string> expected;
    for (int i = 1; i <= k_writers; ++i) {
        expected.push_back(":" + std::to_string(i) + "\r\n");
    }
    std::ranges::sort(expected);
    std::string got;
    for (const auto& r : counted) {
        got += r;
    }
    BOOST_CHECK_MESSAGE(counted == expected, "replies: " << got);
}

// Task 4: the expiry family through the front end, from a follower so the
// writes forward and the reads may answer locally or forward.
BOOST_AUTO_TEST_CASE(expiry_family, *boost::unit_test::timeout(120)) {
    if constexpr (gateway_type::k_node_format_level < k_redis_typed_values_level) {
        return;
    }
    auto c = typed_cluster();
    resp_client r(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(r.auth("farm", "farm-secret"), "+OK\r\n");
    const auto call = [&](const std::vector<std::string>& argv) { return r.call(argv); };
    const auto integer = [](const std::string& reply) {
        BOOST_REQUIRE(reply.starts_with(':'));
        return std::stoll(reply.substr(1));
    };

    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "100"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"PTTL", "sccache/x"}), ":-2\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/x", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PTTL", "sccache/x"}), ":-1\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRETIME", "sccache/x"}), ":-1\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "100", "XX"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "100", "nx"}), ":1\r\n");
    const auto pttl = integer(call({"PTTL", "sccache/x"}));
    BOOST_CHECK(pttl > 90'000 && pttl <= 100'000);
    BOOST_CHECK_EQUAL(call({"PEXPIRE", "sccache/x", "50000", "GT"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRE", "sccache/x", "50000", "LT"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIREAT", "sccache/x", "4102444800"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRETIME", "sccache/x"}), ":4102444800\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIREAT", "sccache/x", "4102444800123"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRETIME", "sccache/x"}), ":4102444800123\r\n");
    BOOST_CHECK_EQUAL(call({"PERSIST", "sccache/x"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"PERSIST", "sccache/x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"TTL", "sccache/x"}), ":-1\r\n");

    // A deadline already past deletes the key and answers 1.
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "-1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"EXISTS", "sccache/x"}), ":0\r\n");
    BOOST_CHECK_EQUAL(call({"SET", "sccache/x", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIREAT", "sccache/x", "1"}), ":1\r\n");
    BOOST_CHECK_EQUAL(call({"GET", "sccache/x"}), "$-1\r\n");

    // Refusals the front end answers without a proposal.
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "10", "NX", "GT"}),
                      "-ERR NX and XX, GT or LT options at the same time are not compatible\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "10", "GT", "LT"}),
                      "-ERR GT and LT options at the same time are not compatible\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "10", "SOON"}),
                      "-ERR Unsupported option SOON\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "ten"}),
                      "-ERR value is not an integer or out of range\r\n");
    BOOST_CHECK_EQUAL(call({"EXPIRE", "sccache/x", "9223372036854775807"}),
                      "-ERR invalid expire time in 'expire' command\r\n");
    BOOST_CHECK_EQUAL(call({"PEXPIRE", "sccache/x", "9223372036854775807"}),
                      "-ERR invalid expire time in 'pexpire' command\r\n");
    BOOST_CHECK(call({"PERSIST"}).starts_with("-ERR wrong number of arguments"));
    BOOST_CHECK(call({"PTTL", "a", "b"}).starts_with("-ERR wrong number of arguments"));

    // The read-only role may read deadlines but not change them.
    resp_client ro(c->port(c->a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(ro.auth("reader", "reader-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(ro.call({"PTTL", "sccache/x"}), ":-2\r\n");
    BOOST_CHECK(ro.call({"PERSIST", "sccache/x"}).starts_with("-NOPERM"));
}

BOOST_AUTO_TEST_CASE(only_peer_gateways_may_advise, *boost::unit_test::timeout(120)) {
    auto log = std::make_shared<hook_log>();
    cluster c({}, true, hooks_into(log));
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    resp_client client(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(client.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"KYTHIRA.ADVISE", "node-9;0,0,0"}).rfind("-NOPERM", 0), 0U);
    BOOST_CHECK(log->payloads().empty());
}

// ── the authentication seam (redis-gateway-module task 6) ───────────────────

/// A credential verifier the test drives by the credential it is handed:
/// "good" is accepted for an hour, "short" for 1.5 s, "stale" with an expiry
/// already past, "slow" only when the test calls `release_slow()`, "never"
/// not at all, and anything else is denied.
struct test_verifier {
    using result_promise = kythira::promise_default<kythira::credential_result>;

    std::mutex _mu;
    std::vector<std::unique_ptr<result_promise>> _pending;
    std::unique_ptr<result_promise> _slow;
    std::vector<std::string> _users_asked;

    auto verify(const kythira::credential_request& r)
        -> kythira::future_default<kythira::credential_result> {
        using clock = std::chrono::system_clock;
        const std::lock_guard lock(_mu);
        _users_asked.emplace_back(r.user);
        auto p = std::make_unique<result_promise>();
        auto f = p->getFuture();
        const std::string cred(r.credential);
        if (cred == "good") {
            p->setValue(kythira::credential_accepted{"principal-good",
                                                     clock::now() + std::chrono::hours{1}});
        } else if (cred == "short") {
            p->setValue(kythira::credential_accepted{
                "principal-short", clock::now() + std::chrono::milliseconds{1500}});
        } else if (cred == "stale") {
            p->setValue(kythira::credential_accepted{"principal-stale",
                                                     clock::now() - std::chrono::seconds{1}});
        } else if (cred == "slow") {
            _slow = std::move(p);
            return f;
        } else if (cred == "never") {
            _pending.push_back(std::move(p));
            return f;
        } else {
            p->setValue(kythira::credential_denied{"test verifier: unknown credential"});
        }
        return f;
    }

    auto slow_asked() -> bool {
        const std::lock_guard lock(_mu);
        return _slow != nullptr;
    }

    auto release_slow() -> bool {
        const std::lock_guard lock(_mu);
        if (!_slow) {
            return false;
        }
        _slow->setValue(kythira::credential_accepted{
            "principal-slow", std::chrono::system_clock::now() + std::chrono::hours{1}});
        _slow.reset();
        return true;
    }

    auto users_asked() -> std::vector<std::string> {
        const std::lock_guard lock(_mu);
        return _users_asked;
    }
};
static_assert(kythira::credential_verifier<test_verifier>);

BOOST_AUTO_TEST_CASE(a_credential_verifier_vouches_only_for_selected_users,
                     *boost::unit_test::timeout(120)) {
    test_verifier verifier;
    redis_gateway_config cfg;
    cfg._credential_verifier = kythira::erase_credential_verifier(verifier);
    // What IAM task 21's `auth=` attribute will decide; "reader" stays on
    // its password.
    cfg._credential_verifier_users = [](std::string_view user) {
        return user == "farm" || user == "kythira-internal" || user == "ghost";
    };
    // Short enough that "never" times out inside the test.
    cfg._command_timeout = std::chrono::milliseconds{3000};
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto port = c.port(c.leader_of(k_sccache_group));
    auto& gw = c.gateway(c.leader_of(k_sccache_group));
    const std::string wrongpass =
        "-WRONGPASS invalid username-password pair or user is disabled.\r\n";

    // A selected user is the verifier's to vouch for, and only the
    // verifier's: its ACL password no longer works.
    {
        resp_client farm(port);
        BOOST_CHECK_EQUAL(farm.auth("farm", "farm-secret"), wrongpass);
        BOOST_CHECK_EQUAL(farm.auth("farm", "nope"), wrongpass);
        BOOST_CHECK_EQUAL(farm.auth("farm", "stale"), wrongpass);
        BOOST_CHECK_EQUAL(farm.auth("farm", "good"), "+OK\r\n");
        // Once in, the ACL user's role and key prefixes apply.
        BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/seam", "v"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(farm.call({"SET", "other/seam", "v"}),
                          "-NOPERM No permissions to access a key\r\n");
        BOOST_CHECK_EQUAL(farm.call({"INFO"}),
                          "-NOPERM User farm has no permissions to run the 'INFO' command\r\n");
    }
    // HELLO ... AUTH takes the same path.
    {
        resp_client farm(port);
        auto hello = farm.call({"HELLO", "3", "AUTH", "farm", "good"});
        BOOST_CHECK_EQUAL(hello.rfind("%8\r\n", 0), 0U);
        BOOST_CHECK_EQUAL(farm.call({"GET", "sccache/seam"}), bulk("v"));
    }
    // The internal user is never vouched for from outside, and a user the
    // ACL does not have is refused before the verifier is asked.
    {
        resp_client other(port);
        const auto asked_before = verifier.users_asked().size();
        BOOST_CHECK_EQUAL(other.auth("kythira-internal", "good"), wrongpass);
        BOOST_CHECK_EQUAL(other.auth("ghost", "good"), wrongpass);
        BOOST_CHECK_EQUAL(verifier.users_asked().size(), asked_before);
    }
    // A user the predicate does not select authenticates as before.
    {
        resp_client reader(port);
        BOOST_CHECK_EQUAL(reader.auth("reader", "good"), wrongpass);
        BOOST_CHECK_EQUAL(reader.auth("reader", "reader-secret"), "+OK\r\n");
    }
    for (const auto& u : verifier.users_asked()) {
        BOOST_CHECK_EQUAL(u, "farm");
    }

    // A verifier that is slow to answer holds its own connection and no
    // other: while one AUTH waits, another client authenticates and is
    // served.
    {
        resp_client slow(port);
        slow.send_raw(resp_client::encode({"AUTH", "farm", "slow"}));
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        while (!verifier.slow_asked()) {
            BOOST_REQUIRE(std::chrono::steady_clock::now() < deadline);
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
        resp_client reader(port);
        BOOST_CHECK_EQUAL(reader.auth("reader", "reader-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(reader.call({"GET", "sccache/seam"}), bulk("v"));
        BOOST_REQUIRE(verifier.release_slow());
        BOOST_CHECK_EQUAL(slow.read_reply(), "+OK\r\n");
        BOOST_CHECK_EQUAL(slow.call({"GET", "sccache/seam"}), bulk("v"));
    }
    // One that never answers costs the command timeout and a retryable
    // error, not the connection.
    {
        resp_client never(port);
        BOOST_CHECK_EQUAL(never.auth("farm", "never"),
                          "-ERR authentication timed out, retry later\r\n");
        BOOST_CHECK_EQUAL(never.auth("farm", "good"), "+OK\r\n");
    }
    // The credential's expiry closes the connection, even a busy one.
    {
        resp_client brief(port);
        const auto expired_before = gw.stats()._credential_expiries.load();
        BOOST_CHECK_EQUAL(brief.auth("farm", "short"), "+OK\r\n");
        BOOST_CHECK_EQUAL(brief.call({"GET", "sccache/seam"}), bulk("v"));
        auto start = std::chrono::steady_clock::now();
        BOOST_CHECK(brief.wait_closed());
        auto waited = std::chrono::steady_clock::now() - start;
        BOOST_CHECK_LT(waited, std::chrono::seconds{10});
        BOOST_CHECK_GT(gw.stats()._credential_expiries.load(), expired_before);
    }
    // A password AUTH clears a verifier's deadline: the connection outlives it.
    {
        resp_client back(port);
        BOOST_CHECK_EQUAL(back.auth("farm", "short"), "+OK\r\n");
        BOOST_CHECK_EQUAL(back.auth("reader", "reader-secret"), "+OK\r\n");
        std::this_thread::sleep_for(std::chrono::milliseconds{2500});
        BOOST_CHECK_EQUAL(back.call({"GET", "sccache/seam"}), bulk("v"));
    }
}

// IAM task 21: the composition root selects the verifier's users from the
// ACL's `auth=` attribute. An `auth=iam` user logs in only through the
// verifier; an `auth=both` user through the verifier or, when the verifier
// refuses, its password.
BOOST_AUTO_TEST_CASE(auth_attribute_selects_the_verifier_and_both_falls_back_to_the_password,
                     *boost::unit_test::timeout(120)) {
    test_verifier verifier;
    redis_gateway_config cfg;
    cfg._credential_verifier = kythira::erase_credential_verifier(verifier);
    auto modes = std::make_shared<redis_acl>();
    modes->reload(acl_text());
    cfg._credential_verifier_users = [modes](std::string_view user) {
        const auto mode = modes->auth_mode_of(user);
        return mode == kythira::redis_auth_mode::iam || mode == kythira::redis_auth_mode::both;
    };
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto port = c.port(c.leader_of(k_sccache_group));
    const std::string wrongpass =
        "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
    {
        resp_client iam(port);
        BOOST_CHECK_EQUAL(iam.auth("iamfarm", "nope"), wrongpass);
        BOOST_CHECK_EQUAL(iam.auth("iamfarm", "good"), "+OK\r\n");
        BOOST_CHECK_EQUAL(iam.call({"SET", "sccache/iam", "v"}), "+OK\r\n");
    }
    {
        resp_client both(port);
        BOOST_CHECK_EQUAL(both.auth("bothfarm", "good"), "+OK\r\n");
        BOOST_CHECK_EQUAL(both.auth("bothfarm", "both-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(both.call({"GET", "sccache/iam"}), bulk("v"));
        BOOST_CHECK_EQUAL(both.auth("bothfarm", "wrong"), wrongpass);
    }
    // A password user is not the verifier's.
    {
        resp_client farm(port);
        const auto asked_before = verifier.users_asked().size();
        BOOST_CHECK_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(verifier.users_asked().size(), asked_before);
    }
}

// IAM task 22 (Requirements 13.5, 13.7, 3.8): a verifier's deadline is
// extended by re-AUTH on the open connection; refused tokens spend the
// source's failure budget like wrong passwords; and the forward links an
// IAM user's commands travel over still authenticate as the internal user
// with its secret, never through the verifier.
BOOST_AUTO_TEST_CASE(reauth_extends_a_verified_connection_and_denials_spend_the_budget,
                     *boost::unit_test::timeout(120)) {
    test_verifier verifier;
    redis_gateway_config cfg;
    cfg._credential_verifier = kythira::erase_credential_verifier(verifier);
    auto modes = std::make_shared<redis_acl>();
    modes->reload(acl_text());
    cfg._credential_verifier_users = [modes](std::string_view user) {
        const auto mode = modes->auth_mode_of(user);
        return mode == kythira::redis_auth_mode::iam || mode == kythira::redis_auth_mode::both;
    };
    cfg._auth_failure_limit = 3;
    cfg._auth_failure_window = std::chrono::seconds{3};
    cluster c(cfg);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    // Re-AUTH with a fresh credential moves the deadline: "short" lapses
    // in 1.5 s, but the connection that re-AUTHs with "good" outlives it.
    auto follower = c.a_follower_of(2);
    BOOST_REQUIRE_NE(follower, 0u);
    auto& gw = c.gateway(follower);
    {
        resp_client iam(c.port(follower));
        const auto expired_before = gw.stats()._credential_expiries.load();
        BOOST_REQUIRE_EQUAL(iam.auth("iamfarm", "short"), "+OK\r\n");
        BOOST_REQUIRE_EQUAL(iam.auth("iamfarm", "good"), "+OK\r\n");
        std::this_thread::sleep_for(std::chrono::milliseconds{2500});
        // A shard-2 key from a shard-2 follower: forwarded to the leader's
        // gateway over the internal link.
        const auto forwards_before = gw.stats()._forwards.load();
        BOOST_CHECK_EQUAL(iam.call({"SET", "sccache/zzz-iam", "v"}), "+OK\r\n");
        BOOST_CHECK_EQUAL(iam.call({"GET", "sccache/zzz-iam"}), bulk("v"));
        BOOST_CHECK_GT(gw.stats()._forwards.load(), forwards_before);
        BOOST_CHECK_EQUAL(gw.stats()._forward_failures.load(), 0u);
        BOOST_CHECK_EQUAL(gw.stats()._credential_expiries.load(), expired_before);
        // The forward link never asked the verifier: only the IAM user did.
        for (const auto& u : verifier.users_asked()) {
            BOOST_CHECK_EQUAL(u, "iamfarm");
        }
    }
    // Without the re-AUTH the same credential closes the connection.
    {
        resp_client brief(c.port(follower));
        BOOST_REQUIRE_EQUAL(brief.auth("iamfarm", "short"), "+OK\r\n");
        BOOST_CHECK(brief.wait_closed());
    }

    // Three refused tokens from one address use up its budget: the fourth
    // AUTH is refused before the verifier is asked, even with a good token
    // and on a fresh connection.
    const auto leader_port = c.port(c.leader_of(k_sccache_group));
    const std::string wrongpass =
        "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
    {
        resp_client guess(leader_port);
        BOOST_CHECK_EQUAL(guess.auth("iamfarm", "forged-1"), wrongpass);
        BOOST_CHECK_EQUAL(guess.auth("iamfarm", "forged-2"), wrongpass);
        BOOST_CHECK_EQUAL(guess.auth("bothfarm", "forged-3"), wrongpass);
        const auto asked_before = verifier.users_asked().size();
        resp_client again(leader_port);
        auto limited = again.auth("iamfarm", "good");
        BOOST_CHECK(limited.rfind("-ERR too many authentication failures", 0) == 0);
        BOOST_CHECK_EQUAL(verifier.users_asked().size(), asked_before);
    }
    std::this_thread::sleep_for(cfg._auth_failure_window + std::chrono::milliseconds{500});
    {
        resp_client later(leader_port);
        BOOST_CHECK_EQUAL(later.auth("iamfarm", "good"), "+OK\r\n");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// The co-located latency and throughput measurement of
// .kiro/specs/redis-general-data-types/ Requirement 24.4: the layer work must
// not slow a node that runs every layer. Disabled, as it asserts nothing and
// takes about a minute; run it by name on the build before and after a
// change, alternating, and compare (doc/redis-layers.md has the baseline):
//   redis_gateway_integration_test --run_test=colocated_measurement
// Per round and per entry node (the shard's leader, then a follower, which
// forwards): sequential 1 KiB SET and GET latency over 2000 keys, then the
// ops/s of 8 clients doing 25% SET for 3 s.
namespace {
auto pct(std::vector<double> v, double p) -> double {
    std::sort(v.begin(), v.end());
    return v[std::min(v.size() - 1, static_cast<std::size_t>(p * static_cast<double>(v.size())))];
}
}  // namespace
BOOST_AUTO_TEST_CASE(colocated_measurement,
                     *boost::unit_test::disabled() * boost::unit_test::timeout(600)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    for (int round = 0; round < 3; ++round) {
        for (auto [id, where] : {std::pair{leader, "leader"}, std::pair{follower, "follower"}}) {
            const std::string value(1024, 'v');
            {
                resp_client k(c.port(id));
                BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
                std::vector<double> set_us, get_us;
                for (int i = 0; i < 2000; ++i) {
                    const auto key =
                        "sccache/m" + std::to_string(round) + where + std::to_string(i);
                    auto t0 = std::chrono::steady_clock::now();
                    BOOST_REQUIRE_EQUAL(k.call({"SET", key, value}), "+OK\r\n");
                    auto t1 = std::chrono::steady_clock::now();
                    (void)k.call({"GET", key});
                    auto t2 = std::chrono::steady_clock::now();
                    set_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
                    get_us.push_back(std::chrono::duration<double, std::micro>(t2 - t1).count());
                }
                std::printf(
                    "MEASURE round=%d via=%s SET p50=%.0fus p99=%.0fus GET p50=%.0fus p99=%.0fus\n",
                    round, where, pct(set_us, .5), pct(set_us, .99), pct(get_us, .5),
                    pct(get_us, .99));
            }
            std::atomic<bool> stop{false};
            std::atomic<std::uint64_t> ops{0};
            std::vector<std::thread> ts;
            for (int t = 0; t < 8; ++t) {
                ts.emplace_back([&, t] {
                    resp_client k(c.port(id));
                    (void)k.auth("farm", "farm-secret");
                    std::uint64_t n = 0;
                    while (!stop.load()) {
                        const auto key =
                            "sccache/t" + std::to_string(t) + "/" + std::to_string(n % 512);
                        if (n % 4 == 0) {
                            (void)k.call({"SET", key, value});
                        } else {
                            (void)k.call({"GET", key});
                        }
                        ++n;
                    }
                    ops += n;
                });
            }
            std::this_thread::sleep_for(std::chrono::seconds{3});
            stop = true;
            for (auto& t : ts) {
                t.join();
            }
            std::printf("MEASURE round=%d via=%s 8 clients 25%% SET: %.0f ops/s\n", round, where,
                        static_cast<double>(ops.load()) / 3.0);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The data-layer API (.kiro/specs/redis-general-data-types/ task 16): a
// node's routes and proposals over `KYTHIRA.DATA`, as a front end with no
// replica of the key's group reaches them.
// ─────────────────────────────────────────────────────────────────────────────

namespace {

auto set_entry(const std::string& key, const std::string& value) -> std::vector<std::byte> {
    kythira::redis_kv_set_command set;
    set._key = key;
    set._value.resize(value.size());
    std::memcpy(set._value.data(), value.data(), value.size());
    return kythira::encode_redis_kv_command(set);
}

auto propose_answer(const std::optional<std::string>& reply)
    -> std::optional<kythira::redis_data_wire::propose_outcome<group_id_type, node_id_t>> {
    if (!reply) {
        return std::nullopt;
    }
    auto answer = kythira::parse_redis_peer_answer(*reply);
    if (answer._kind != kythira::redis_peer_answer::kind::bulk) {
        return std::nullopt;
    }
    return kythira::redis_data_wire::decode_propose<group_id_type, node_id_t>(answer._text);
}

}  // namespace

BOOST_AUTO_TEST_CASE(remote_data_access_routes_and_proposes_over_kythira_data,
                     *boost::unit_test::timeout(120)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    BOOST_REQUIRE(leader != 0 && follower != 0);
    auto address = [&](node_id_t id) { return "127.0.0.1:" + std::to_string(c.port(id)); };
    // The forward link of the follower's gateway stands in for a front end
    // with no data: every call below crosses it to a data node.
    auto& link = c.gateway(follower);
    kythira::redis_remote_data_access<group_id_type, node_id_t> remote(
        {address(follower)}, [&link](const std::string& to, const std::vector<std::string>& argv) {
            return link.data_call(to, argv);
        });

    // Routes come from the seed, with the leader its replica knows and an
    // address for every voter.
    const std::string key = "sccache/remote";
    auto route = remote.route(key);
    BOOST_REQUIRE(route.has_value());
    BOOST_CHECK_EQUAL(route->_group_id, k_sccache_group);
    BOOST_CHECK(route->_leader_hint == std::optional<node_id_t>{leader});
    for (node_id_t id = 1; id <= k_node_count; ++id) {
        BOOST_CHECK(remote.cache().address_of(id) == std::optional<std::string>{address(id)});
    }

    // A proposal reaches the leader and applies; a client reads it back.
    (void)remote.propose(key, set_entry(key, "v1"), std::chrono::seconds{3});
    resp_client client(c.port(leader));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(client.call({"GET", key}), "$2\r\nv1\r\n");

    // A wrong leader hint costs one refusal that names the real leader.
    remote.cache().on_not_leader(k_sccache_group, follower);
    (void)remote.propose(key, set_entry(key, "v2"), std::chrono::seconds{3});
    BOOST_CHECK_EQUAL(client.call({"GET", key}), "$2\r\nv2\r\n");
    BOOST_CHECK_GE(remote.cache().stats().not_leader, 2u);
    BOOST_CHECK(remote.leader_of(key) == std::optional<node_id_t>{leader});

    // The refusals themselves, straight off the wire. A follower answers
    // with the leader and never forwards (Requirement 18.3).
    const auto entry = set_entry(key, "v3");
    const std::string entry_text(reinterpret_cast<const char*>(entry.data()), entry.size());
    auto propose_to = [&](node_id_t at, group_id_type group, std::uint64_t version) {
        return propose_answer(link.data_call(
            address(at), {"KYTHIRA.DATA", "PROPOSE", std::to_string(group), std::to_string(version),
                          std::to_string(route->_epoch._conf_version), entry_text}));
    };
    using kythira::redis_data_wire::propose_status;
    auto refused = propose_to(follower, k_sccache_group, route->_epoch._version);
    BOOST_REQUIRE(refused.has_value());
    BOOST_CHECK(refused->status == propose_status::not_leader);
    BOOST_CHECK(refused->leader == std::optional<node_id_t>{leader});
    BOOST_CHECK_EQUAL(client.call({"GET", key}), "$2\r\nv2\r\n");

    // An epoch the group is not at gets the current route back.
    auto stale = propose_to(leader, k_sccache_group, route->_epoch._version + 5);
    BOOST_REQUIRE(stale.has_value());
    BOOST_CHECK(stale->status == propose_status::stale_route);
    BOOST_REQUIRE_EQUAL(stale->routes.routes.size(), 1u);
    BOOST_CHECK(stale->routes.routes[0]._epoch == route->_epoch);
    BOOST_CHECK(!stale->routes.addresses.empty());

    // A group nobody has.
    auto unknown = propose_to(leader, 99, 0);
    BOOST_REQUIRE(unknown.has_value());
    BOOST_CHECK(unknown->status == propose_status::unknown_group);

    // The entry's key is outside the named group: the route that owns it.
    auto elsewhere = propose_to(leader, 1, 0);
    BOOST_REQUIRE(elsewhere.has_value());
    BOOST_CHECK(elsewhere->status == propose_status::stale_route ||
                elsewhere->status == propose_status::not_leader);

    // ROUTE for one key, and malformed calls.
    auto one = kythira::parse_redis_peer_answer(
        *link.data_call(address(leader), {"KYTHIRA.DATA", "ROUTE", "a"}));
    BOOST_REQUIRE(one._kind == kythira::redis_peer_answer::kind::bulk);
    auto rows = kythira::redis_data_wire::decode_routes<group_id_type, node_id_t>(one._text);
    BOOST_REQUIRE(rows.has_value());
    BOOST_REQUIRE_EQUAL(rows->routes.size(), 1u);
    BOOST_CHECK_EQUAL(rows->routes[0]._group_id, 1u);
    BOOST_CHECK(link.data_call(address(leader), {"KYTHIRA.DATA", "ROUTES", "\xff"})
                    ->rfind("-ERR malformed range", 0) == 0);
    BOOST_CHECK(link.data_call(address(leader), {"KYTHIRA.DATA", "NOPE", "x"})
                    ->rfind("-ERR unknown KYTHIRA.DATA subcommand", 0) == 0);

    // Never from a client, whatever its role.
    resp_client ops(c.port(leader));
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(ops.call({"KYTHIRA.DATA", "ROUTE", key}).rfind("-NOPERM", 0) == 0);
}

// ─────────────────────────────────────────────────────────────────────────────
// Front ends without data (.kiro/specs/redis-general-data-types/ task 16,
// Requirements 18.1-18.6): a node whose host holds no group serves every
// command through `KYTHIRA.DATA READ|PROPOSE` and the `KYTHIRA.TXN` hop, with
// the bytes a co-located node gives.
// ─────────────────────────────────────────────────────────────────────────────

namespace {

/// The same commands, in order, on two nodes (each on its own keys): every
/// reply byte-for-byte (Requirement 18.6).
[[maybe_unused]] void check_same_replies(resp_client& a, resp_client& b, const std::string& tag) {
    const std::vector<std::vector<std::string>> script{
        {"SET", tag + "/a", "alpha"},
        {"GET", tag + "/a"},
        {"EXISTS", tag + "/a"},
        {"STRLEN", tag + "/a"},
        {"GETRANGE", tag + "/a", "1", "3"},
        {"TTL", tag + "/a"},
        {"SETEX", tag + "/b", "100", "beta"},
        {"GET", tag + "/b"},
        {"GET", tag + "/missing"},
        {"EXISTS", tag + "/missing"},
        {"TTL", tag + "/missing"},
        {"DEL", tag + "/a"},
        {"DEL", tag + "/a"},
        {"GET", tag + "/a"},
    };
    for (const auto& argv : script) {
        auto left = argv;
        auto right = argv;
        for (std::size_t i = 1; i < argv.size(); ++i) {
            if (argv[i].rfind(tag, 0) == 0) {
                left[i] = "x" + argv[i];
                right[i] = "y" + argv[i];
            }
        }
        BOOST_TEST_CONTEXT(argv[0] << " " << argv[1]) {
            BOOST_CHECK_EQUAL(a.call(left), b.call(right));
        }
    }
}

}  // namespace

// The disk-backed store keeps a value's chunks on its data nodes, which a
// front end without data cannot read, so it refuses to start (see the next
// case); these run on the in-memory and engine stores.
#if !defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
BOOST_AUTO_TEST_CASE(front_end_without_data_serves_commands_from_the_data_nodes,
                     *boost::unit_test::timeout(180)) {
    cluster c;
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto& fe = c.add_front_end();

    resp_client remote(fe.port());
    BOOST_REQUIRE_EQUAL(remote.auth("farm", "farm-secret"), "+OK\r\n");
    resp_client local(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(local.auth("farm", "farm-secret"), "+OK\r\n");

    // Both shards, through the leader and (for the co-located side) not.
    check_same_replies(remote, local, "sccache/fe");
    check_same_replies(remote, local, "a/fe");

    // A write through the front end is a write on the data layer, and the
    // reverse: no copy lives on the front end.
    BOOST_CHECK_EQUAL(remote.call({"SET", "sccache/fe/shared", "one"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(local.call({"GET", "sccache/fe/shared"}), "$3\r\none\r\n");
    BOOST_CHECK_EQUAL(local.call({"SET", "sccache/fe/back", "two"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(remote.call({"GET", "sccache/fe/back"}), "$3\r\ntwo\r\n");
    // DBSIZE counts the whole keyspace (task 13), read from the data nodes.
    BOOST_CHECK_EQUAL(remote.call({"DBSIZE"}), local.call({"DBSIZE"}));

    resp_client ops(fe.port());
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    auto info = ops.call({"INFO"});
    BOOST_CHECK(info.find("kythira_roles:gateway,front_end\r\n") != std::string::npos);

    // The data layer's own leader moves: the front end follows the
    // refusals to the new one.
    const auto old_leader = c.leader_of(k_sccache_group);
    c.kill(old_leader);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    std::string reply;
    while (std::chrono::steady_clock::now() < deadline) {
        reply = remote.call({"SET", "sccache/fe/after", "three"});
        if (reply == "+OK\r\n") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    BOOST_REQUIRE_EQUAL(reply, "+OK\r\n");
    BOOST_CHECK_EQUAL(remote.call({"GET", "sccache/fe/after"}), "$5\r\nthree\r\n");
    BOOST_CHECK_EQUAL(remote.call({"GET", "sccache/fe/back"}), "$3\r\ntwo\r\n");
}

BOOST_AUTO_TEST_CASE(data_only_nodes_serve_front_ends_and_refuse_clients,
                     *boost::unit_test::timeout(180)) {
    redis_gateway_config data_only;
    data_only._layer_roles = {kythira::layers::role::data};
    data_only._insecure_plaintext = true;
    cluster c(data_only);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    // A client of a data node gets PING and nothing else.
    resp_client direct(c.port(1));
    BOOST_REQUIRE_EQUAL(direct.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(direct.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK(direct.call({"GET", "sccache/x"}).rfind("-ERR this node runs no gateway", 0) == 0);

    // Every read consistency through a front end.
    for (auto consistency : {redis_read_consistency::leader, redis_read_consistency::any_replica,
                             redis_read_consistency::linearizable}) {
        redis_gateway_config cfg;
        cfg._read_consistency = consistency;
        auto& fe = c.add_front_end(cfg);
        resp_client k(fe.port());
        BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
        const auto key = "sccache/split/" + std::to_string(static_cast<int>(consistency));
        BOOST_CHECK_EQUAL(k.call({"SET", key, "v"}), "+OK\r\n");
        // A replica may lag by a moment.
        std::string got;
        for (int i = 0; i < 50 && got != "$1\r\nv\r\n"; ++i) {
            got = k.call({"GET", key});
            if (got != "$1\r\nv\r\n") {
                std::this_thread::sleep_for(std::chrono::milliseconds{20});
            }
        }
        BOOST_CHECK_EQUAL(got, "$1\r\nv\r\n");
        BOOST_CHECK_EQUAL(k.call({"DEL", key}), ":1\r\n");
        for (int i = 0; i < 50 && got != ":0\r\n"; ++i) {
            got = k.call({"EXISTS", key});
            if (got != ":0\r\n") {
                std::this_thread::sleep_for(std::chrono::milliseconds{20});
            }
        }
        BOOST_CHECK_EQUAL(got, ":0\r\n");
    }

    // READ off the wire: a follower refuses a leader read with the leader's
    // name, and never forwards it (Requirement 18.3).
    const auto leader = c.leader_of(k_sccache_group);
    const auto follower = c.a_follower_of(k_sccache_group);
    auto& link = c.gateway(follower);
    auto address = [&](node_id_t id) { return "127.0.0.1:" + std::to_string(c.port(id)); };
    auto read = [&](node_id_t at, const std::string& mode, const std::string& key) {
        auto answer = kythira::parse_redis_peer_answer(
            *link.data_call(address(at), {"KYTHIRA.DATA", "READ", mode, key}));
        BOOST_REQUIRE(answer._kind == kythira::redis_peer_answer::kind::bulk);
        auto out = kythira::redis_data_wire::decode_read<node_id_t>(answer._text);
        BOOST_REQUIRE(out.has_value());
        return *out;
    };
    using kythira::redis_data_wire::read_status;
    auto& fe = c.add_front_end();
    resp_client k(fe.port());
    BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(k.call({"SETEX", "sccache/split/ttl", "100", "w"}), "+OK\r\n");
    auto refused = read(follower, "LEADER", "sccache/split/ttl");
    BOOST_CHECK(refused.status == read_status::not_leader);
    BOOST_CHECK(refused.leader == std::optional<node_id_t>{leader});
    auto served = read(leader, "LEADER", "sccache/split/ttl");
    BOOST_CHECK(served.status == read_status::ok);
    BOOST_CHECK(served.found);
    BOOST_CHECK_EQUAL(served.value, "w");
    BOOST_CHECK_GT(served.expire_at_ms, 0u);
    auto missing = read(leader, "LINEARIZABLE", "sccache/split/none");
    BOOST_CHECK(missing.status == read_status::ok);
    BOOST_CHECK(!missing.found);
    BOOST_CHECK(link.data_call(address(leader), {"KYTHIRA.DATA", "READ", "SOMETIMES", "k"})
                    ->rfind("-ERR unknown read mode", 0) == 0);
}

#endif  // !KYTHIRA_GATEWAY_TEST_DISK_STORE

BOOST_AUTO_TEST_CASE(front_end_without_data_refuses_to_start_without_a_way_to_reach_it,
                     *boost::unit_test::timeout(60)) {
    redis_acl acl;
    acl.reload(acl_text());
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    message_fabric fabric{2};
    config_type hc{
        .node_id = 1,
        .network_client = fabric_client{fabric, 1},
        .network_server = fabric_server{fabric, 1},
        .store_factory = [](const group_id_type&) { return host_types::persistence_engine_type{}; },
    };
    hc.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
    with_state_machines(hc);
    host_type host(std::move(hc));
    auto attempt = [&](redis_gateway_config cfg) -> std::string {
        cfg._listen = "127.0.0.1:0";
        cfg._layer_roles = {kythira::layers::role::gateway, kythira::layers::role::front_end};
        gateway_type gw(host, acl, logger, metrics, cfg, {});
        try {
            gw.start();
        } catch (const std::exception& e) {
            return e.what();
        }
        gw.stop();
        return {};
    };
    redis_gateway_config none;
    none._internal_secret = "s";
    none._insecure_plaintext = true;
    BOOST_CHECK(attempt(none).find("KYTHIRA_REDIS_DATA_NODES") != std::string::npos);
    redis_gateway_config no_secret;
    no_secret._data_nodes = {"127.0.0.1:1"};
    no_secret._insecure_plaintext = true;
#if defined(KYTHIRA_GATEWAY_TEST_DISK_STORE)
    // The disk-backed store is refused before anything else is checked.
    BOOST_CHECK(attempt(no_secret).find("disk-backed store") != std::string::npos);
#else
    BOOST_CHECK(attempt(no_secret).find("internal secret") != std::string::npos);
    // Without insecure plaintext a node apart needs layer identities
    // (Requirement 19.4).
    redis_gateway_config no_identity = no_secret;
    no_identity._internal_secret = "s";
    no_identity._insecure_plaintext = false;
    no_identity._allow_plaintext_forwarding = true;
    BOOST_CHECK(attempt(no_identity).find("mutual TLS") != std::string::npos);
    redis_gateway_config ok = no_secret;
    ok._internal_secret = "s";
    BOOST_CHECK_EQUAL(attempt(ok), "");
#endif
}

// ── task 17: a gateway apart from its front ends, and layer identities ──────

namespace {

/// Co-located nodes carrying a layer identity with every role, so nodes
/// apart can call them and they accept those calls by identity.
auto layer_tls_config(test_pki& pki) -> redis_gateway_config {
    pki.layer_leaf("colo", "colo", "gateway,front_end,data");
    auto cfg = tls_config(pki, "colo");
    cfg._layer_cluster = "test";
    return cfg;
}

/// A gateway-only node's credentials: a client certificate naming the
/// `gateway` role, and the CA the front ends' listeners chain to.
auto gateway_apart_config(test_pki& pki) -> redis_gateway_config {
    pki.layer_leaf("gw", "gw1", "gateway");
    redis_gateway_config cfg;
    cfg._forward_tls = true;
    cfg._forward_tls_cert_path = pki.cert("gw");
    cfg._forward_tls_key_path = pki.key("gw");
    cfg._tls_ca_path = pki.cert("ca");
    cfg._layer_cluster = "test";
    return cfg;
}

/// A gateway-only node that reaches its front ends with the internal secret
/// over plaintext loopback (insecure plaintext).
auto insecure_gateway_config(std::vector<std::string> front_ends = {}) -> redis_gateway_config {
    redis_gateway_config cfg;
    cfg._insecure_plaintext = true;
    cfg._internal_secret = "internal-secret";
    cfg._front_ends = std::move(front_ends);
    return cfg;
}

/// The answer bytes inside a `KYTHIRA.CALL` reply.
auto call_answer_of(const std::string& reply)
    -> std::optional<kythira::redis_call_wire::call_answer> {
    if (reply.empty() || reply.front() != '$') {
        return std::nullopt;
    }
    const auto eol = reply.find("\r\n");
    return kythira::redis_call_wire::decode_answer(
        std::string_view(reply).substr(eol + 2, reply.size() - eol - 4));
}

/// A stand-in front end for the cases about what a gateway does when its
/// front end misbehaves. It answers AUTH with +OK, and each `KYTHIRA.CALL`
/// after `delay` either with `reply` inside a well-formed answer or, when
/// `reply` is empty, by closing the connection without a word.
class fake_front_end {
public:
    /// `transactions`: answer MULTI and queue what follows it, as a front
    /// end does, and vanish at EXEC (a front end lost mid-transaction).
    fake_front_end(std::chrono::milliseconds delay, std::string reply, bool transactions = false)
        : _delay(delay), _reply(std::move(reply)), _transactions(transactions), _acceptor(_io) {
        boost::asio::ip::tcp::endpoint ep(boost::asio::ip::make_address("127.0.0.1"), 0);
        _acceptor.open(ep.protocol());
        _acceptor.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true));
        _acceptor.bind(ep);
        _acceptor.listen();
        _acceptor.non_blocking(true);
        _port = _acceptor.local_endpoint().port();
        _accepting = std::thread([this] { accept_loop(); });
    }
    ~fake_front_end() {
        _stop = true;
        if (_accepting.joinable()) {
            _accepting.join();
        }
        for (auto& t : _serving) {
            if (t.joinable()) {
                t.join();
            }
        }
    }
    fake_front_end(const fake_front_end&) = delete;
    auto operator=(const fake_front_end&) -> fake_front_end& = delete;

    [[nodiscard]] auto endpoint() const -> std::string {
        return "127.0.0.1:" + std::to_string(_port);
    }
    [[nodiscard]] auto calls() const -> int { return _calls.load(); }

private:
    auto accept_loop() -> void {
        while (!_stop) {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket s(_io);
            (void)_acceptor.accept(s, ec);
            if (ec) {
                std::this_thread::sleep_for(std::chrono::milliseconds{5});
                continue;
            }
            _serving.emplace_back([this, sock = std::move(s)]() mutable { serve(sock); });
        }
    }

    auto serve(boost::asio::ip::tcp::socket& sock) -> void {
        kythira::resp_parser parser;
        std::array<char, 4096> chunk{};
        while (!_stop) {
            boost::system::error_code ec;
            const auto n = sock.read_some(boost::asio::buffer(chunk), ec);
            if (ec) {
                return;
            }
            parser.feed(
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(chunk.data()), n));
            while (auto cmd = parser.next()) {
                const auto upper = kythira::resp_to_upper(cmd->_argv[0]);
                if (upper == "AUTH") {
                    boost::asio::write(sock, boost::asio::buffer(std::string("+OK\r\n")), ec);
                    continue;
                }
                ++_calls;
                std::this_thread::sleep_for(_delay);
                if (_reply.empty() || upper != "KYTHIRA.CALL") {
                    (void)sock.close(ec);
                    return;
                }
                auto state = kythira::redis_call_wire::decode_state(cmd->_argv.at(1));
                kythira::redis_call_wire::call_answer answer{
                    state.value_or(kythira::redis_call_wire::call_state{}), false, _reply};
                if (_transactions && cmd->_argv.size() > 2) {
                    const auto inner = kythira::resp_to_upper(cmd->_argv[2]);
                    if (inner == "EXEC") {
                        (void)sock.close(ec);
                        return;
                    }
                    if (inner == "MULTI") {
                        answer.state.in_multi = true;
                        answer.reply = "+OK\r\n";
                    } else if (answer.state.in_multi) {
                        answer.queued = true;
                        answer.reply = "+QUEUED\r\n";
                    }
                }
                boost::asio::write(
                    sock,
                    boost::asio::buffer(bulk(kythira::redis_call_wire::encode_answer(answer))), ec);
            }
        }
    }

    std::chrono::milliseconds _delay;
    std::string _reply;
    bool _transactions = false;
    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    std::uint16_t _port = 0;
    std::atomic<bool> _stop{false};
    std::atomic<int> _calls{0};
    std::thread _accepting;
    std::vector<std::thread> _serving;
};

/// One host in no group, for gateways that only start or refuse to.
struct lone_host {
    lone_host()
        : fabric{2}, host([this] {
              config_type hc{
                  .node_id = 1,
                  .network_client = fabric_client{fabric, 1},
                  .network_server = fabric_server{fabric, 1},
                  .store_factory =
                      [](const group_id_type&) { return host_types::persistence_engine_type{}; },
              };
              hc.partitioner = kythira::make_partitioner<key_type>(kythira::redis_kv_partitioner{});
              with_state_machines(hc);
              return hc;
          }()) {
        acl.reload(acl_text());
    }
    /// "" when a gateway with `cfg` starts, else why it refused.
    auto attempt(redis_gateway_config cfg) -> std::string {
        cfg._listen = "127.0.0.1:0";
        gateway_type gw(host, acl, logger, metrics, std::move(cfg), {});
        try {
            gw.start();
        } catch (const std::exception& e) {
            return e.what();
        }
        gw.stop();
        return {};
    }

    redis_acl acl;
    kythira::console_logger logger{kythira::log_level::error};
    kythira::noop_metrics metrics;
    message_fabric fabric;
    host_type host;
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_gateway_apart_serves_clients_through_the_front_ends,
                     *boost::unit_test::timeout(180)) {
    test_pki pki;
    cluster c(layer_tls_config(pki), false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto& gw = c.add_gateway(gateway_apart_config(pki));

    resp_client remote(gw.port());
    BOOST_REQUIRE_EQUAL(remote.auth("farm", "farm-secret"), "+OK\r\n");
    resp_client local(c.port(c.leader_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(local.auth("farm", "farm-secret"), "+OK\r\n");
    // The same bytes as a co-located node, on both shards.
    check_same_replies(remote, local, "sccache/gw");
    check_same_replies(remote, local, "a/gw");
    // The ACL decides on the front end, for the gateway's user.
    resp_client reader(gw.port());
    BOOST_REQUIRE_EQUAL(reader.auth("reader", "reader-secret"), "+OK\r\n");
    resp_client local_reader(c.port(1));
    BOOST_REQUIRE_EQUAL(local_reader.auth("reader", "reader-secret"), "+OK\r\n");
    const auto refused = reader.call({"SET", "sccache/gw/ro", "v"});
    BOOST_CHECK(refused.rfind("-NOPERM", 0) == 0);
    BOOST_CHECK_EQUAL(refused, local_reader.call({"SET", "sccache/gw/ro", "v"}));
    // The protocol is connection state the gateway holds.
    resp_client r3(gw.port());
    BOOST_CHECK(r3.call({"HELLO", "3", "AUTH", "farm", "farm-secret"}).front() == '%');
    BOOST_CHECK_EQUAL(r3.call({"GET", "sccache/gw/none"}), "_\r\n");
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);
    BOOST_CHECK_GT(gw.stats()._front_end_calls.load(), 0u);

    // A front end goes away: the connections pinned to it move to another
    // before their next command, and nothing is ambiguous because nothing
    // was in flight.
    c.kill(1);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    std::string reply;
    for (int i = 0; std::chrono::steady_clock::now() < deadline; ++i) {
        reply = remote.call({"SET", "sccache/gw/after/" + std::to_string(i), "v"});
        if (reply == "+OK\r\n") {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    BOOST_REQUIRE_EQUAL(reply, "+OK\r\n");
    for (int i = 0; i < 10; ++i) {
        resp_client k(gw.port());
        BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(k.call({"PING"}), "+PONG\r\n");
    }
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);
}

BOOST_AUTO_TEST_CASE(a_gateway_apart_never_replays_a_call_its_front_end_may_have_run,
                     *boost::unit_test::timeout(120)) {
    fake_front_end lost(std::chrono::milliseconds{0}, "");
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    // The front end read the call and vanished: it may have run it.
    auto& gw = c.add_gateway(insecure_gateway_config({lost.endpoint()}));
    resp_client k(gw.port());
    BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(k.call({"SET", "sccache/amb", "v"}),
                      "-ERR outcome unknown, front end lost; it may have applied\r\n");
    BOOST_CHECK_EQUAL(lost.calls(), 1);
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 1u);

    // A front end that cannot be reached never got the call: the next one
    // runs it, for every connection.
    const auto closed = "127.0.0.1:" + std::to_string(kythira::testing::free_port());
    auto& gw2 =
        c.add_gateway(insecure_gateway_config({closed, "127.0.0.1:" + std::to_string(c.port(1))}));
    for (int i = 0; i < 20; ++i) {
        resp_client one(gw2.port());
        BOOST_REQUIRE_EQUAL(one.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(one.call({"PING"}), "+PONG\r\n");
    }
    BOOST_CHECK_EQUAL(gw2.stats()._front_end_lost.load(), 0u);
}

// EXEC ends the transaction even when its front end is lost under it. The
// gateway used to keep the connection in MULTI, so every later command
// answered +QUEUED (redis_layer_paths_test caught a writer doing that for
// a whole step after a front end restarted).
BOOST_AUTO_TEST_CASE(a_lost_exec_ends_the_transaction, *boost::unit_test::timeout(120)) {
    fake_front_end lost(std::chrono::milliseconds{0}, "+OK\r\n", true);
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));

    auto& gw = c.add_gateway(insecure_gateway_config({lost.endpoint()}));
    resp_client k(gw.port());
    BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(k.call({"MULTI"}), "+OK\r\n");
    BOOST_REQUIRE_EQUAL(k.call({"SET", "sccache/tx/1", "v"}), "+QUEUED\r\n");
    BOOST_CHECK_EQUAL(k.call({"EXEC"}),
                      "-ERR outcome unknown, front end lost; it may have applied\r\n");
    // Out of the transaction: the next command runs, it is not queued.
    BOOST_CHECK_EQUAL(k.call({"SET", "sccache/tx/2", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 1u);
}

BOOST_AUTO_TEST_CASE(a_draining_gateway_finishes_what_it_received,
                     *boost::unit_test::timeout(120)) {
    fake_front_end slow(std::chrono::milliseconds{400}, "+OK\r\n");
    fake_front_end stuck(std::chrono::milliseconds{2000}, "+OK\r\n");
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);

    auto cfg = insecure_gateway_config({slow.endpoint()});
    cfg._drain_timeout = std::chrono::milliseconds{5000};
    auto& gw = c.add_gateway(cfg);
    const auto port = gw.port();
    resp_client k(port);
    BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
    k.send_raw(resp_client::encode({"SET", "sccache/drain", "v"}));
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    std::thread drainer([&] { gw.drain(); });
    // In flight when the drain began: it finishes and is answered.
    BOOST_CHECK_EQUAL(k.read_reply(), "+OK\r\n");
    drainer.join();
    BOOST_CHECK(!gw.is_running());
    BOOST_CHECK(k.wait_closed());
    BOOST_CHECK_THROW(resp_client late(port), std::exception);

    // The bound: a command that outlives it does not hold the drain.
    auto bounded = insecure_gateway_config({stuck.endpoint()});
    bounded._drain_timeout = std::chrono::milliseconds{200};
    auto& gw2 = c.add_gateway(bounded);
    resp_client k2(gw2.port());
    BOOST_REQUIRE_EQUAL(k2.auth("farm", "farm-secret"), "+OK\r\n");
    k2.send_raw(resp_client::encode({"SET", "sccache/drain2", "v"}));
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    gw2.drain();
    BOOST_CHECK(!gw2.is_running());
    BOOST_CHECK(k2.wait_closed());
}

// stop() closes every connection, not only the ones its I/O thread reached
// first. It used to post each close to the connection's strand and then
// stop the I/O context, which drops the handlers it has not run: those
// connections kept their sockets open until the gateway was destroyed. A
// drained client then waited for an EOF that never came (the drain case
// above hung so on a loaded runner). Many idle connections and one I/O
// thread make the old race all but certain.
BOOST_AUTO_TEST_CASE(a_stopped_gateway_closes_every_connection, *boost::unit_test::timeout(120)) {
    fake_front_end front(std::chrono::milliseconds{0}, "+OK\r\n");
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);

    auto& gw = c.add_gateway(insecure_gateway_config({front.endpoint()}));
    std::vector<std::unique_ptr<resp_client>> clients;
    for (int i = 0; i < 64; ++i) {
        clients.push_back(std::make_unique<resp_client>(gw.port()));
        BOOST_REQUIRE_EQUAL(clients.back()->auth("farm", "farm-secret"), "+OK\r\n");
    }
    gw.stop();
    BOOST_CHECK(!gw.is_running());
    // One bound for all of them: a closed socket answers at once.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    int open = 0;
    for (auto& k : clients) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (!k->wait_closed(std::max(left, std::chrono::milliseconds{0}))) {
            ++open;
        }
    }
    BOOST_CHECK_EQUAL(open, 0);
}

BOOST_AUTO_TEST_CASE(internal_commands_check_the_callers_layer_roles,
                     *boost::unit_test::timeout(120)) {
    test_pki pki;
    cluster c(layer_tls_config(pki), false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    pki.layer_leaf("as-data", "d1", "data");
    pki.layer_leaf("as-gateway", "g1", "gateway");
    pki.layer_leaf("elsewhere", "g2", "gateway", "another-cluster");
    using kythira::redis_call_wire::call_state;
    using kythira::redis_call_wire::encode_state;
    const auto farm = encode_state(call_state{.user = "farm"});
    const auto n = c.leader_of(k_sccache_group);

    // A data node's identity may use the data-layer API, never call a
    // front end (Requirement 19.2).
    resp_client data(c.tls_port(n), client_tls(pki, "as-data"));
    BOOST_CHECK(
        data.call({"KYTHIRA.CALL", farm, "PING"})
            .rfind("-NOPERM a caller with the layer roles data may not send KYTHIRA.CALL", 0) == 0);
    BOOST_CHECK(data.call({"KYTHIRA.DATA", "ROUTE", "sccache/x"}).front() == '$');

    // So may a migration node's (redis-migration-tooling Requirement 8.2):
    // its workers use the data-layer API, and it runs no front end.
    pki.layer_leaf("as-migration", "m1", "migration");
    resp_client migration(c.tls_port(n), client_tls(pki, "as-migration"));
    BOOST_CHECK(migration.call({"KYTHIRA.CALL", farm, "PING"})
                    .rfind("-NOPERM a caller with the layer roles migration may not send "
                           "KYTHIRA.CALL",
                           0) == 0);
    const auto route = migration.call({"KYTHIRA.DATA", "ROUTE", "sccache/x"});
    BOOST_TEST(route.front() == '$', route);

    // A gateway's may call, as the connection's user, and nothing else.
    resp_client gw(c.tls_port(n), client_tls(pki, "as-gateway"));
    auto answer = call_answer_of(gw.call({"KYTHIRA.CALL", farm, "SET", "sccache/roles", "v"}));
    BOOST_REQUIRE(answer.has_value());
    BOOST_CHECK_EQUAL(answer->reply, "+OK\r\n");
    auto denied =
        call_answer_of(gw.call({"KYTHIRA.CALL", encode_state(call_state{.user = "reader"}), "SET",
                                "sccache/roles2", "v"}));
    BOOST_REQUIRE(denied.has_value());
    BOOST_CHECK(denied->reply.rfind("-NOPERM", 0) == 0);
    BOOST_CHECK(gw.call({"KYTHIRA.DATA", "ROUTE", "sccache/x"})
                    .rfind("-NOPERM a caller with the layer roles gateway", 0) == 0);
    BOOST_CHECK(gw.call({"KYTHIRA.CALL", encode_state(call_state{.user = "nobody"}), "PING"})
                    .rfind("-NOAUTH", 0) == 0);
    BOOST_CHECK(
        gw.call({"KYTHIRA.CALL", "junk", "PING"}).rfind("-ERR malformed connection state", 0) == 0);
    // The internal secret is no way around it (Requirement 19.3).
    BOOST_CHECK(gw.auth("kythira-internal", "internal-secret")
                    .rfind("-NOPERM the caller's layer identity names roles=gateway", 0) == 0);
    BOOST_CHECK(gw.call({"KYTHIRA.DATA", "ROUTE", "sccache/x"}).rfind("-NOPERM", 0) == 0);

    // Another cluster's identity is no identity here.
    resp_client stranger(c.tls_port(n), client_tls(pki, "elsewhere"));
    BOOST_CHECK(stranger.call({"KYTHIRA.CALL", farm, "PING"}).rfind("-NOAUTH", 0) == 0);

    // The secret alone implies the data role: no authenticated calls.
    resp_client secret(c.port(n));
    BOOST_REQUIRE_EQUAL(secret.auth("kythira-internal", "internal-secret"), "+OK\r\n");
    BOOST_CHECK(secret.call({"KYTHIRA.CALL", farm, "PING"})
                    .rfind("-NOPERM a caller with the layer roles data", 0) == 0);
    BOOST_CHECK(secret.call({"KYTHIRA.DATA", "ROUTE", "sccache/x"}).front() == '$');

    // A client may not call at all.
    resp_client client(c.port(n));
    BOOST_REQUIRE_EQUAL(client.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(
        client.call({"KYTHIRA.CALL", farm, "PING"}).rfind("-NOPERM KYTHIRA.CALL is internal", 0) ==
        0);
}

BOOST_AUTO_TEST_CASE(nodes_apart_need_layer_identities_and_refuse_the_secret,
                     *boost::unit_test::timeout(60)) {
    test_pki pki;
    lone_host h;
    const kythira::layers::role_set gateway_only{kythira::layers::role::gateway};

    // A gateway without the front end needs front ends, then a way to
    // reach them: an identity naming its roles (Requirement 19.4).
    redis_gateway_config gw;
    gw._layer_roles = gateway_only;
    BOOST_CHECK(h.attempt(gw).find("KYTHIRA_REDIS_FRONT_ENDS") != std::string::npos);
    gw._front_ends = {"127.0.0.1:1"};
    BOOST_CHECK(h.attempt(gw).find("mutual TLS") != std::string::npos);
    gw._forward_tls = true;
    gw._tls_ca_path = pki.cert("ca");
    gw._forward_tls_cert_path = pki.cert("farm");
    gw._forward_tls_key_path = pki.key("farm");
    gw._layer_cluster = "test";
    BOOST_CHECK(h.attempt(gw).find("carries no layer identity") != std::string::npos);
    pki.layer_leaf("wrong-roles", "g1", "front_end");
    gw._forward_tls_cert_path = pki.cert("wrong-roles");
    gw._forward_tls_key_path = pki.key("wrong-roles");
    BOOST_CHECK(h.attempt(gw).find("names other roles") != std::string::npos);
    pki.layer_leaf("gw", "g1", "gateway");
    gw._forward_tls_cert_path = pki.cert("gw");
    gw._forward_tls_key_path = pki.key("gw");
    BOOST_CHECK_EQUAL(h.attempt(gw), "");
    // ... or insecure plaintext, with the secret standing in.
    redis_gateway_config insecure;
    insecure._layer_roles = gateway_only;
    insecure._front_ends = {"127.0.0.1:1"};
    insecure._insecure_plaintext = true;
    BOOST_CHECK(h.attempt(insecure).find("internal secret") != std::string::npos);
    insecure._internal_secret = "s";
    BOOST_CHECK_EQUAL(h.attempt(insecure), "");

    // A front end with data and no gateway is called on its TLS listener.
    pki.layer_leaf("fe", "f1", "front_end,data");
    redis_gateway_config fe;
    fe._layer_roles = {kythira::layers::role::front_end, kythira::layers::role::data};
    fe._forward_tls = true;
    fe._tls_cert_path = pki.cert("fe");
    fe._tls_key_path = pki.key("fe");
    fe._tls_ca_path = pki.cert("ca");
    fe._layer_cluster = "test";
    BOOST_CHECK(h.attempt(fe).find("TLS listener") != std::string::npos);
    fe._tls_listen = "127.0.0.1:0";
    fe._internal_secret = "internal-secret";
    fe._listen = "127.0.0.1:0";
    gateway_type node(h.host, h.acl, h.logger, h.metrics, fe, {});
    node.start();
    // It is not co-located, so the secret is refused (Requirement 19.3),
    // and it serves no clients.
    resp_client k(node.port());
    BOOST_CHECK(k.auth("kythira-internal", "internal-secret")
                    .rfind("-NOPERM this node is not co-located", 0) == 0);
    BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(k.call({"GET", "sccache/x"}).rfind("-ERR this node runs no gateway", 0) == 0);
    node.stop();
}

BOOST_AUTO_TEST_CASE(certificates_rotate_without_a_restart, *boost::unit_test::timeout(120)) {
    test_pki pki;
    auto cfg = layer_tls_config(pki);
    cfg._tls_reload_interval = std::chrono::milliseconds{0};
    cluster c(cfg, false);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto gcfg = gateway_apart_config(pki);
    gcfg._tls_reload_interval = std::chrono::milliseconds{0};
    auto& gw = c.add_gateway(gcfg);
    resp_client through(gw.port());
    BOOST_REQUIRE_EQUAL(through.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(through.call({"SET", "sccache/rot/1", "v"}), "+OK\r\n");

    resp_client before(c.tls_port(1), client_tls(pki, "farm"));
    const auto old_serial = before.peer_serial();
    // Every node's certificate, and the gateway's, are reissued in place.
    pki.layer_leaf("colo", "colo", "gateway,front_end,data");
    pki.layer_leaf("gw", "gw1", "gateway");
    resp_client after(c.tls_port(1), client_tls(pki, "farm"));
    BOOST_CHECK_NE(after.peer_serial(), old_serial);
    // Open connections keep working; new ones use the new certificates.
    BOOST_CHECK_EQUAL(before.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK_EQUAL(after.call({"PING"}), "+PONG\r\n");
    BOOST_CHECK_EQUAL(through.call({"SET", "sccache/rot/2", "v"}), "+OK\r\n");
    resp_client follower(c.port(c.a_follower_of(k_sccache_group)));
    BOOST_REQUIRE_EQUAL(follower.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(follower.call({"SET", "sccache/rot/3", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);
}

// ── task 18: layer membership ────────────────────────────────────────────────

namespace {

/// One replica of the layer membership group, shared by the nodes that are
/// its voters in these cases. The group's Raft replication is
/// layer_membership_test's; here it is what the gateways do with the list.
class shared_membership {
public:
    auto replica() -> redis_gateway_config::membership_replica {
        return {
            ._propose =
                [this](std::vector<std::byte> command) -> std::optional<std::vector<std::byte>> {
                std::lock_guard lock(_mu);
                return std::vector<std::byte>{_core.apply_command(command) ? std::byte{1}
                                                                           : std::byte{0}};
            },
            ._read = [this] { return members(); },
        };
    }
    auto members() -> std::vector<kythira::layers::layer_member> {
        std::lock_guard lock(_mu);
        return _core.members();
    }
    auto find(const std::string& id) -> std::optional<kythira::layers::layer_member> {
        std::lock_guard lock(_mu);
        return _core.find(id);
    }

private:
    std::mutex _mu;
    kythira::layers::layer_membership_core _core;
};

template<typename Pred> auto eventually(Pred pred, std::chrono::milliseconds budget) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return pred();
}

/// The value of `field` in an INFO reply.
auto info_field(const std::string& info, const std::string& field) -> std::string {
    const auto at = info.find("\r\n" + field + ":");
    if (at == std::string::npos) {
        return {};
    }
    const auto start = at + 2 + field.size() + 1;
    return info.substr(start, info.find("\r\n", start) - start);
}

auto calls_served(cluster& c, node_id_t id) -> std::uint64_t {
    return c.gateway(id).stats()._front_end_calls_served.load();
}

auto connect_refused(std::uint16_t port) -> bool {
    boost::asio::io_context io;
    boost::asio::ip::tcp::socket sock(io);
    boost::system::error_code ec;
    (void)sock.connect({boost::asio::ip::make_address("127.0.0.1"), port}, ec);
    return static_cast<bool>(ec);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_gateway_finds_its_front_ends_in_the_layer_membership_group,
                     *boost::unit_test::timeout(180)) {
    // Requirement 20.1: the co-located nodes hold the group (one shared
    // replica here) and announce themselves; the gateway apart reaches it
    // through node 1's KYTHIRA.MEMBERS and calls whoever is serving.
    shared_membership group;
    redis_gateway_config base;
    base._insecure_plaintext = true;
    base._membership_local = group.replica();
    base._membership_interval = std::chrono::milliseconds{100};
    cluster c(base);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    BOOST_REQUIRE(
        eventually([&] { return group.members().size() == 3U; }, std::chrono::seconds{10}));
    for (node_id_t n = 1; n <= k_node_count; ++n) {
        const auto m = group.find(std::to_string(n));
        BOOST_REQUIRE(m.has_value());
        BOOST_CHECK_EQUAL(m->address, "127.0.0.1:" + std::to_string(c.port(n)));
        BOOST_CHECK_EQUAL(m->roles.to_string(), "gateway,front_end,data");
        BOOST_CHECK_EQUAL(m->index, 0u);  // no index configured
    }

    auto cfg = insecure_gateway_config();
    cfg._membership_voters = {"127.0.0.1:" + std::to_string(c.port(1))};
    cfg._membership_interval = std::chrono::milliseconds{100};
    cfg._member_id = "gw-apart";
    cfg._drain_timeout = std::chrono::milliseconds{2000};
    auto& gw = c.add_gateway(cfg);
    BOOST_REQUIRE(
        eventually([&] { return group.find("gw-apart").has_value(); }, std::chrono::seconds{10}));
    BOOST_CHECK_EQUAL(group.find("gw-apart")->roles.to_string(), "gateway");

    resp_client ops(gw.port());
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    // The list as the gateway read it on its last round. (INFO here would
    // be a front end's: the gateway sends it on like any command.)
    std::string list;
    BOOST_CHECK(eventually(
        [&] {
            list = ops.call({"KYTHIRA.LAYERS", "LIST"});
            return list.rfind("*4\r\n", 0) == 0;
        },
        std::chrono::seconds{5}));
    BOOST_CHECK(list.find("gw-apart 127.0.0.1:" + std::to_string(gw.port()) + " roles=gateway") !=
                std::string::npos);
    resp_client farm(gw.port());
    BOOST_REQUIRE_EQUAL(farm.auth("farm", "farm-secret"), "+OK\r\n");
    BOOST_CHECK(farm.call({"KYTHIRA.LAYERS"}).rfind("-NOPERM", 0) == 0);
    BOOST_CHECK(farm.call({"KYTHIRA.MEMBERS", "LIST"}).rfind("-NOPERM", 0) == 0);
    BOOST_CHECK_EQUAL(farm.call({"SET", "sccache/mg/1", "v"}), "+OK\r\n");
    BOOST_CHECK_EQUAL(farm.call({"GET", "sccache/mg/1"}), "$1\r\nv\r\n");

    // Requirement 20.3: a drained front end gets no new calls. Node 1 holds
    // data, so it keeps its listener and only stops being chosen.
    BOOST_CHECK_EQUAL(ops.call({"KYTHIRA.LAYERS", "DRAIN", "nobody"}),
                      "-ERR no member 'nobody' in the layer membership group\r\n");
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.LAYERS", "DRAIN", "1"}), "+OK\r\n");
    BOOST_REQUIRE(
        eventually([&] { return group.find("1")->drain == kythira::layers::drain_state::drained; },
                   std::chrono::seconds{10}));
    resp_client node1(c.port(1));
    BOOST_REQUIRE_EQUAL(node1.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK_EQUAL(info_field(node1.call({"INFO"}), "kythira_member_drain"), "drained");
    const auto served_by_1 = calls_served(c, 1);
    const auto served_by_others = calls_served(c, 2) + calls_served(c, 3);
    for (int i = 0; i < 30; ++i) {
        resp_client k(gw.port());
        BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(k.call({"SET", "sccache/mg/d/" + std::to_string(i), "v"}), "+OK\r\n");
    }
    BOOST_CHECK_EQUAL(calls_served(c, 1), served_by_1);
    BOOST_CHECK_GE(calls_served(c, 2) + calls_served(c, 3), served_by_others + 30);

    // Back to serving: it takes calls again.
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.LAYERS", "SERVE", "1"}), "+OK\r\n");
    BOOST_REQUIRE(eventually(
        [&] {
            resp_client k(gw.port());
            (void)k.auth("farm", "farm-secret");
            (void)k.call({"PING"});
            return calls_served(c, 1) > served_by_1;
        },
        std::chrono::seconds{10}));
    BOOST_CHECK_EQUAL(gw.stats()._front_end_lost.load(), 0u);

    // A gateway apart that drains stops taking connections, closes its
    // clients once their commands are done, and reports itself drained.
    BOOST_REQUIRE_EQUAL(ops.call({"KYTHIRA.LAYERS", "DRAIN", "gw-apart"}), "+OK\r\n");
    BOOST_REQUIRE(eventually(
        [&] { return group.find("gw-apart")->drain == kythira::layers::drain_state::drained; },
        std::chrono::seconds{10}));
    BOOST_CHECK(connect_refused(gw.port()));
    BOOST_CHECK_GT(gw.stats()._membership_announces.load(), 0u);
    BOOST_CHECK_GT(gw.stats()._membership_reports.load(), 0u);
}

BOOST_AUTO_TEST_CASE(a_gateway_finds_its_front_ends_by_dns, *boost::unit_test::timeout(120)) {
    // Requirement 20.2: without the group, a name whose every address is a
    // front end, re-resolved on an interval.
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    auto cfg = insecure_gateway_config();
    cfg._front_ends_dns = "localhost:" + std::to_string(c.port(2));
    cfg._discovery_interval = std::chrono::milliseconds{200};
    auto& gw = c.add_gateway(cfg);
    resp_client ops(gw.port());
    BOOST_REQUIRE_EQUAL(ops.auth("ops", "ops-secret"), "+OK\r\n");
    BOOST_CHECK(
        ops.call({"KYTHIRA.LAYERS", "LIST"}).find("127.0.0.1:" + std::to_string(c.port(2))) !=
        std::string::npos);
    // Drain needs the group.
    BOOST_CHECK(
        ops.call({"KYTHIRA.LAYERS", "DRAIN", "x"}).rfind("-ERR draining a member needs", 0) == 0);
    const auto before = calls_served(c, 2);
    for (int i = 0; i < 5; ++i) {
        resp_client k(gw.port());
        BOOST_REQUIRE_EQUAL(k.auth("farm", "farm-secret"), "+OK\r\n");
        BOOST_CHECK_EQUAL(k.call({"SET", "sccache/dns/" + std::to_string(i), "v"}), "+OK\r\n");
    }
    BOOST_CHECK_GE(calls_served(c, 2), before + 5);
}

BOOST_AUTO_TEST_CASE(only_a_replica_of_the_group_answers_members_calls,
                     *boost::unit_test::timeout(120)) {
    redis_gateway_config base;
    base._insecure_plaintext = true;
    cluster c(base);
    BOOST_REQUIRE(c.await_all_leaders(std::chrono::seconds{20}));
    // A node that holds no replica points the caller elsewhere.
    resp_client internal(c.port(1));
    BOOST_REQUIRE_EQUAL(internal.auth("kythira-internal", "internal-secret"), "+OK\r\n");
    BOOST_CHECK(internal.call({"KYTHIRA.MEMBERS", "LIST"}).rfind("-TRYAGAIN", 0) == 0);
}
