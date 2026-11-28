// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Consumers in split layouts (.kiro/specs/hsm-independent-layers/ task 5,
// Requirements 8.1, 8.2 and 10.1). The CA, IAM's OIDC issuer, Kinesis and
// the KMS reach a token only through core's kythira::pkcs11::module, so
// the wrapper's consumer scenario (hsm_test_consumers.hpp: key pairs of
// every common-subset spec, every signature scheme, RSA-OAEP and envelope
// sealing of data keys, a CA whose root key is on the token, RS256 and
// ES256 JWS) is what each of them does with the HSM. It runs here against
// a layout with every layer apart: three store-only hsm_node members, a
// crypto-only hsm_node over their store API, and an endpoint relaying to
// it.
//
//   * remote crypto through the endpoint: libkythira_pkcs11.so dialling
//     the relay, its TLS session passing through to the crypto node;
//   * remote crypto direct: libkythira_pkcs11.so on the crypto node's own
//     listener;
//   * co-located crypto: a crypto layer in this process (a session layer
//     over remote_hsm_store, as a crypto-only node is built), the consumer
//     on pkcs11_native_backend, as a module beside the HSM in kythira_node
//     uses `hsm.pkcs11`.
//
// Each run has its own token, so its keys are the only ones under their
// labels, and each ends with the per-role plaintext scan
// (hsm_role_scan.hpp). After each run every store member holds what the consumer made,
// and only a crypto node publishes the in-process client
// (hsm_role_plan::publishes_in_process_client; hsm_roles_test checks it
// for every role set).

#define BOOST_TEST_MODULE hsm_split_consumers_test
#include "hsm_process_cluster.hpp"
#include "hsm_role_scan.hpp"
#include "hsm_test_consumers.hpp"

#include <kythira/hsm/hsm_admin.hpp>
#include <kythira/hsm/hsm_peer.hpp>
#include <kythira/hsm/key_vault.hpp>
#include <kythira/hsm/pkcs11_native_backend.hpp>
#include <kythira/hsm/remote_hsm_store.hpp>
#include <kythira/hsm/session_layer.hpp>

#include <boost/json.hpp>
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#ifndef KYTHIRA_PKCS11_LIBRARY
#define KYTHIRA_PKCS11_LIBRARY "libkythira_pkcs11.so"
#endif

namespace hsm = kythira::hsm;
namespace p11 = kythira::pkcs11;
namespace t = kythira::hsm::test;

namespace {

/// Escapes an identity for a binding path.
auto escaped(std::string_view identity) -> std::string {
    std::string out;
    for (const char c : identity) {
        if (c == ':' || c == '/') {
            out += c == ':' ? "%3A" : "%2F";
        } else {
            out += c;
        }
    }
    return out;
}

/// Three store-only members, a crypto-only node over them (initialized and
/// unsealed through it), and an endpoint relaying to the crypto node.
struct split_layout : t::process_cluster {
    std::size_t crypto_node;
    std::size_t relay = 0;

    split_layout()
        : process_cluster({"store", "store", "store"}, 0, false), crypto_node(start_crypto()) {
        BOOST_REQUIRE(t::eventually([&] { return ready(crypto_node); }, std::chrono::seconds{60}));
        initialize(std::chrono::seconds{120}, crypto_node);
        relay = start_endpoint({crypto_node});
        BOOST_REQUIRE(t::eventually([&] { return ready(relay); }, std::chrono::seconds{60}));
        BOOST_TEST(log(relay).find("roles=endpoint") != std::string::npos);
        BOOST_TEST(log(crypto_node).find("roles=crypto") != std::string::npos);
    }

    /// Token `id` labelled `label`, bound to the application and to
    /// `others`, with the cluster's PINs set.
    void make_token(std::uint64_t id, const std::string& label,
                    const std::vector<std::string>& others = {}) {
        BOOST_REQUIRE(t::eventually(
            [&] {
                auto r = admin(crypto_node, "POST", "/v1/tokens",
                               R"({"id":)" + std::to_string(id) + R"(,"label":")" + label + "\"}");
                return r && (r->status == 200 || r->status == 201);
            },
            std::chrono::seconds{60}));
        const auto bindings = std::string("/v1/tokens/") + std::to_string(id) + "/bindings/";
        for (const auto& who : others) {
            BOOST_REQUIRE(t::eventually(
                [&] {
                    auto r = admin(crypto_node, "PUT", bindings + escaped(who));
                    return r && r->status == 200;
                },
                std::chrono::seconds{60}));
        }
        BOOST_REQUIRE(t::eventually(
            [&] {
                auto r = admin(crypto_node, "PUT", bindings + t::k_cluster_app_escaped);
                return r && r->status == 200;
            },
            std::chrono::seconds{60}));
        BOOST_REQUIRE(t::eventually(
            [&] {
                auto c = client(crypto_node);
                if (!c || t::cluster_rv(c->init_token(id, t::k_cluster_so_pin, label)) != CKR_OK) {
                    return false;
                }
                auto s = c->open_session(id, CKF_SERIAL_SESSION | CKF_RW_SESSION);
                return s && t::cluster_rv(c->login(*s, CKU_SO, t::k_cluster_so_pin)) == CKR_OK &&
                       t::cluster_rv(c->init_pin(*s, t::k_cluster_user_pin)) == CKR_OK;
            },
            std::chrono::seconds{60}));
    }

    /// A libkythira_pkcs11.so configuration dialling `at` as the
    /// application.
    [[nodiscard]] auto library_conf(std::size_t at) const -> std::string {
        const auto conf = (dir() / ("pkcs11-" + std::to_string(at) + ".conf")).string();
        std::ofstream(conf) << "endpoint = 127.0.0.1:" << client_at(at).port << "\n"
                            << "cert = " << app_files().cert << "\n"
                            << "key = " << app_files().key << "\n"
                            << "ca = " << ca_path() << "\n"
                            << "timeout_s = 30\n";
        return conf;
    }

    /// Every store member lists `token`'s objects, the consumer's keys
    /// among them: they reached the store layer, though no store member
    /// was ever unsealed.
    void stored_on_every_member(std::uint64_t token) const {
        for (const auto i : store_set()) {
            BOOST_TEST_CONTEXT("store member " << i + 1) {
                const auto s = status(i);
                BOOST_REQUIRE(s.has_value());
                BOOST_TEST(s->flag("sealed"), "a store member is never unsealed");
                BOOST_TEST(t::eventually(
                    [&] {
                        auto r = admin(i, "GET", "/v1/tokens");
                        if (!r || r->status != 200 || !r->body.is_object()) {
                            return false;
                        }
                        for (const auto& e : r->obj().at("tokens").as_array()) {
                            const auto& o = e.as_object();
                            if (o.at("id").to_number<std::uint64_t>() == token &&
                                o.at("hosted").as_bool()) {
                                return true;
                            }
                        }
                        return false;
                    },
                    std::chrono::seconds{30}));
            }
        }
    }
};

/// Task 7, Requirement 10.4: a key of known value imported through the
/// crypto node, then every node stopped and scanned by its role.
void scan_roles(split_layout& l) {
    auto needles = t::cluster_needles({l.current});
    needles.push_back(t::import_known_key(l, l.crypto_node));
    t::scan_by_role(l, needles);
}

/// The consumer through libkythira_pkcs11.so with `conf`, on token
/// `label`.
void library_consumer(const std::string& conf, const std::string& label, std::string_view tag) {
    ::setenv("KYTHIRA_PKCS11_CONF", conf.c_str(), 1);  // NOLINT(concurrency-mt-unsafe)
    const auto uri = p11::uri::parse("pkcs11:token=" + label +
                                     "?module-path=" + std::string(KYTHIRA_PKCS11_LIBRARY));
    const auto m = p11::module::load(uri);
    BOOST_TEST(m.library().description == "Kythira virtual HSM client");
    t::consumer_scenario(m, t::full_token_uri(m, label), t::k_cluster_user_pin, tag);
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(remote_crypto_through_an_endpoint, split_layout) {
    // Token 1 (alpha) is initialize()'s.
    library_consumer(library_conf(relay), "alpha", "endpoint, then the crypto node");
    stored_on_every_member(1);
    scan_roles(*this);
}

BOOST_FIXTURE_TEST_CASE(remote_crypto_on_its_own_listener, split_layout) {
    make_token(2, "beta");
    library_consumer(library_conf(crypto_node), "beta", "the crypto node's listener");
    stored_on_every_member(2);
    scan_roles(*this);
}

BOOST_FIXTURE_TEST_CASE(co_located_crypto_over_the_split_store, split_layout) {
    make_token(3, "gamma", {t::k_colocated_identity});

    // The crypto layer a crypto-only node builds, in this process: its
    // store is the members' store API under a store client's certificate.
    const auto tls = issue("colocated", t::k_colocated_identity);
    hsm::peer_client_config pc;
    pc.cert_path = tls.cert;
    pc.key_path = tls.key;
    pc.ca_path = ca_path();
    pc.timeout = std::chrono::seconds{10};
    const hsm::peer_client peers(pc);
    hsm::remote_store_options ro;
    for (const auto i : store_set()) {
        ro.store_urls.push_back(api_url(i));
    }
    ro.url_of = [this](std::string_view leader) -> std::optional<std::string> {
        for (const auto i : store_set()) {
            if (leader == std::to_string(i + 1)) {
                return api_url(i);
            }
        }
        return std::nullopt;
    };
    hsm::key_vault vault;
    hsm::remote_hsm_store store(hsm::make_store_link(peers), ro, &vault);
    hsm::session_options so;
    so.pin_log2_n = 10;
    hsm::session_layer layer(store, vault, so);
    store.set_on_seal([&layer] { layer.seal(); });
    store.start();

    // Unsealed with the cluster's shares, as an operator unseals a node.
    hsm::remote_admin_host host(store, 64);
    hsm::admin_policy policy;
    policy.operators = {t::k_cluster_operator};
    hsm::admin_api<hsm::remote_admin_host> admin_here(host, vault, policy);
    for (std::size_t k = 0; k < 2; ++k) {
        const auto r = admin_here.handle(
            {"POST",
             "/v1/unseal",
             boost::json::serialize(boost::json::object{{"share", current.shares[k]}}),
             {t::k_cluster_operator}});
        BOOST_REQUIRE_MESSAGE(r.status == 200U, r.body);
    }
    BOOST_REQUIRE(!vault.sealed());

    {
        const p11::module m(
            std::make_shared<hsm::pkcs11_native_backend>(layer, t::k_colocated_identity));
        BOOST_TEST(m.library().manufacturer == "Kythira");
        t::consumer_scenario(m, t::full_token_uri(m, "gamma"), t::k_cluster_user_pin,
                             "a crypto layer in this process");
        // The consumer sees only the tokens its identity is bound to.
        BOOST_TEST(m.matching_tokens(p11::uri::parse("pkcs11:token=alpha")).empty());
    }
    stored_on_every_member(3);

    // What this layer made is the cluster's: the crypto-only node signs
    // with it.
    {
        auto u = t::user_session::open(*this, crypto_node);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(5, 0)) == CKR_OK);
    }
    store.stop();
    scan_roles(*this);
}
