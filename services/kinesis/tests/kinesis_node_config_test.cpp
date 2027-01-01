// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Kinesis module's settings in kythira_node
// (.kiro/specs/service-colocation/ task 5, Requirements 8.1 and 8.2): the
// node's KYTHIRA_NODE_* settings fill in what the module's own variables
// leave unset, the data directory is always the node's kinesis/, and the
// stand-alone daemon reads exactly what it always has.

#define BOOST_TEST_MODULE kinesis_node_config_test

#include <boost/test/unit_test.hpp>

#include "config.hpp"

#include <kythira/kinesis/kinesis_migration.hpp>

#include <raft/shard_types.hpp>

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <unistd.h>

namespace kn = kythira::kinesis_node;
namespace sn = kythira::service_node;

namespace {

auto lookup(std::map<std::string, std::string> vars) -> sn::env_lookup {
    return [vars = std::move(vars)](std::string_view name) -> std::optional<std::string> {
        const auto it = vars.find(std::string(name));
        if (it == vars.end() || it->second.empty()) {
            return std::nullopt;
        }
        return it->second;
    };
}

auto node_vars() -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", "2"},
        {"KYTHIRA_NODE_PEERS", "1=10.0.0.1:7400,2=10.0.0.2:7400,3=10.0.0.3:7400"},
        {"KYTHIRA_NODE_DATA_DIR", "/var/lib/kythira"},
        {"KYTHIRA_NODE_RAFT_BIND", "0.0.0.0"},
        {"KYTHIRA_NODE_TLS_CERT", "/etc/kythira/node.pem"},
        {"KYTHIRA_NODE_TLS_KEY", "/etc/kythira/node.key"},
        {"KYTHIRA_NODE_TLS_CA", "/etc/kythira/ca.pem"},
        {"KINESIS_STATIC_KEYS_FILE", "/etc/kythira/kinesis-keys"},
        {"KINESIS_FORWARD_SECRET", "0123456789abcdef0123"},
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_node_settings_fill_in) {
    const auto o = kn::from_env(kn::composite_env(lookup(node_vars())));
    BOOST_TEST(kythira::host_node_id_text(o._node_id) == "2");
    BOOST_TEST(o._data_dir.string() == "/var/lib/kythira/kinesis");
    BOOST_TEST(o._peers.size() == 3U);
    BOOST_TEST(o._peers.at(o._node_id) == "https://10.0.0.2:7400");
    BOOST_TEST(o._raft_port == 7400);
    // The node's mutual TLS: the API's certificate and the peers' CA.
    BOOST_TEST(o._tls_cert_path == "/etc/kythira/node.pem");
    BOOST_TEST(o._tls_key_path == "/etc/kythira/node.key");
    BOOST_TEST(o._peer_ca_path == "/etc/kythira/ca.pem");
    BOOST_TEST(!o._allow_plaintext);
    // Raft is the node's listener: the daemon's plaintext guard is off,
    // even bound off loopback.
    BOOST_TEST(o._allow_plaintext_raft);
    // The peer gateways default to each Raft host with this node's API port.
    BOOST_TEST(o._peer_gateways.size() == 3U);
    for (const auto& [id, gw] : o._peer_gateways) {
        BOOST_TEST(gw.ends_with(":4567"));
    }
}

BOOST_AUTO_TEST_CASE(the_module_variables_win) {
    auto vars = node_vars();
    vars["KINESIS_TLS_CERT"] = "/etc/kinesis/api.pem";
    vars["KINESIS_TLS_KEY"] = "/etc/kinesis/api.key";
    vars["KINESIS_PEER_CA"] = "/etc/kinesis/ca.pem";
    vars["KYTHIRA_PEERS"] = "1=https://k1:7400,2=https://k2:7400";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._tls_cert_path == "/etc/kinesis/api.pem");
    BOOST_TEST(o._peer_ca_path == "/etc/kinesis/ca.pem");
    BOOST_TEST(o._peers.size() == 2U);
}

BOOST_AUTO_TEST_CASE(the_data_directory_is_always_the_nodes) {
    auto vars = node_vars();
    vars["KINESIS_DATA_DIR"] = "/somewhere/else";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._data_dir.string() == "/var/lib/kythira/kinesis");
}

BOOST_AUTO_TEST_CASE(a_plaintext_node_serves_http) {
    auto vars = node_vars();
    vars.erase("KYTHIRA_NODE_TLS_CERT");
    vars.erase("KYTHIRA_NODE_TLS_KEY");
    vars.erase("KYTHIRA_NODE_TLS_CA");
    vars["KYTHIRA_NODE_INSECURE_PLAINTEXT"] = "1";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._allow_plaintext);
    BOOST_TEST(o._tls_cert_path.empty());
    for (const auto& [id, url] : o._peers) {
        BOOST_TEST(url.starts_with("http://"));
    }
}

BOOST_AUTO_TEST_CASE(stand_alone_reads_the_daemons_variables) {
    // The module interface's lookup over the daemon's own variables: no
    // KYTHIRA_NODE_* fallback, and KINESIS_DATA_DIR as given.
    const auto o = kn::from_env(lookup({
        {"KYTHIRA_NODE_ID", "1"},
        {"KYTHIRA_PEERS", "1=http://127.0.0.1:7001"},
        {"KYTHIRA_RAFT_BIND", "127.0.0.1"},
        {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"},
        {"KINESIS_DATA_DIR", "/data/kinesis-1"},
        {"KYTHIRA_NODE_TLS_CERT", "/ignored.pem"},
    }));
    BOOST_TEST(o._data_dir.string() == "/data/kinesis-1");
    BOOST_TEST(o._raft_port == 7000);
    BOOST_TEST(o._tls_cert_path.empty());
    BOOST_TEST(!o._allow_plaintext_raft);
    // Off loopback without the opt-in, the daemon still refuses plaintext
    // Raft.
    BOOST_CHECK_THROW(kn::from_env(lookup({{"KYTHIRA_NODE_ID", "1"},
                                           {"KYTHIRA_PEERS", "1=http://10.0.0.1:7001"},
                                           {"KINESIS_ALLOW_PLAINTEXT", "true"},
                                           {"KINESIS_STATIC_KEYS_FILE", "/k"},
                                           {"KINESIS_DATA_DIR", "/d"}})),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(a_composite_node_without_a_data_directory_is_refused) {
    auto vars = node_vars();
    vars.erase("KYTHIRA_NODE_DATA_DIR");
    BOOST_CHECK_EXCEPTION(kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument,
                          [](const std::invalid_argument& e) {
                              return std::string_view(e.what()).find("KINESIS_DATA_DIR") !=
                                     std::string_view::npos;
                          });
}

// The tier store's settings (.kiro/specs/kinesis-compatible-streams/ task
// 10): a provider per KINESIS_TIER_PROVIDER, the provider-neutral names
// beside the older S3 ones, and every refusal before anything starts.
namespace {

auto tier_vars() -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", "1"},           {"KYTHIRA_PEERS", "1=http://127.0.0.1:7001"},
        {"KYTHIRA_RAFT_BIND", "127.0.0.1"}, {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"}, {"KINESIS_DATA_DIR", "/d"},
        {"KINESIS_TIER_AFTER_HOURS", "1"},
    };
}

auto refused_naming(std::map<std::string, std::string> vars, std::string_view text) -> bool {
    try {
        (void)kn::from_env(lookup(std::move(vars)));
    } catch (const std::invalid_argument& e) {
        if (std::string_view(e.what()).find(text) != std::string_view::npos) {
            return true;
        }
        BOOST_TEST_MESSAGE("refused, but with: " << e.what());
        return false;
    }
    return false;
}

/// The same, for a composed environment (kythira_node's).
auto refused_naming(const sn::env_lookup& env, std::string_view text) -> bool {
    try {
        (void)kn::from_env(env);
    } catch (const std::invalid_argument& e) {
        if (std::string_view(e.what()).find(text) != std::string_view::npos) {
            return true;
        }
        BOOST_TEST_MESSAGE("refused, but with: " << e.what());
        return false;
    }
    return false;
}

}  // namespace

BOOST_AUTO_TEST_CASE(tiering_needs_a_bucket_and_names_the_provider_neutral_variable) {
    BOOST_TEST(refused_naming(tier_vars(), "needs KINESIS_TIER_BUCKET"));
}

BOOST_AUTO_TEST_CASE(an_unknown_tier_provider_is_refused_with_the_known_ones) {
    auto vars = tier_vars();
    vars["KINESIS_TIER_PROVIDER"] = "swift";
    vars["KINESIS_TIER_BUCKET"] = "b";
    BOOST_TEST(refused_naming(vars, "s3, azure-blob, gcs, oci-objectstorage, oss"));
    // Even with tiering off: a typo should not wait until someone turns it on.
    vars.erase("KINESIS_TIER_BUCKET");
    vars.erase("KINESIS_TIER_AFTER_HOURS");
    BOOST_TEST(refused_naming(vars, "KINESIS_TIER_PROVIDER"));
}

BOOST_AUTO_TEST_CASE(a_provider_missing_from_the_build_is_refused_naming_what_enables_it) {
    for (const char* provider : {"s3", "azure-blob", "gcs", "oci-objectstorage", "oss"}) {
        const auto support = kn::tier_provider_support(provider);
        BOOST_TEST_CONTEXT(provider) {
            if (support._available) {
                BOOST_TEST(support._needs.empty());
                continue;
            }
            BOOST_TEST(!support._needs.empty());
            auto vars = tier_vars();
            vars["KINESIS_TIER_PROVIDER"] = provider;
            vars["KINESIS_TIER_BUCKET"] = "b";
            vars["KINESIS_TIER_AZURE_ACCOUNT"] = "acct";
            BOOST_TEST(refused_naming(vars, std::string(support._needs)));
        }
    }
    BOOST_TEST(!kn::tier_provider_support("swift")._available);
    BOOST_TEST(kn::tier_provider_support("swift")._needs.empty());
}

BOOST_AUTO_TEST_CASE(the_older_s3_spellings_still_work_and_may_not_disagree) {
    if (!kn::tier_provider_support("s3")._available) {
        BOOST_TEST_MESSAGE("no S3 tier in this build; the spellings are checked where there is");
        return;
    }
    auto vars = tier_vars();
    vars["KINESIS_TIER_S3_BUCKET"] = "segments";
    vars["KINESIS_TIER_S3_PREFIX"] = "k/";
    vars["KINESIS_TIER_S3_ENDPOINT"] = "http://mock:9000";
    const auto o = kn::from_env(lookup(vars));
    BOOST_TEST(o._tier_provider == "s3");
    BOOST_TEST(o._tier_bucket == "segments");
    BOOST_TEST(o._tier_prefix == "k/");
    BOOST_TEST(o._tier_endpoint == "http://mock:9000");
    // The same value under both names is fine; different values are not.
    vars["KINESIS_TIER_BUCKET"] = "segments";
    BOOST_TEST(kn::from_env(lookup(vars))._tier_bucket == "segments");
    vars["KINESIS_TIER_BUCKET"] = "other";
    BOOST_TEST(refused_naming(vars, "KINESIS_TIER_BUCKET and KINESIS_TIER_S3_BUCKET"));
}

BOOST_AUTO_TEST_CASE(provider_specific_settings_are_refused_on_the_wrong_provider) {
    for (const char* provider : {"azure-blob", "gcs", "oci-objectstorage", "oss"}) {
        if (!kn::tier_provider_support(provider)._available) {
            continue;
        }
        BOOST_TEST_CONTEXT(provider) {
            auto vars = tier_vars();
            vars["KINESIS_TIER_PROVIDER"] = provider;
            vars["KINESIS_TIER_BUCKET"] = "b";
            vars["KINESIS_TIER_AZURE_ACCOUNT"] = "acct";
            vars["KINESIS_TIER_S3_REGION"] = "us-west-2";
            BOOST_TEST(refused_naming(vars, "applies only to KINESIS_TIER_PROVIDER=s3"));
        }
    }
    for (const char* provider : {"oci-objectstorage", "oss"}) {
        if (!kn::tier_provider_support(provider)._available) {
            continue;
        }
        BOOST_TEST_CONTEXT(provider) {
            auto vars = tier_vars();
            vars["KINESIS_TIER_PROVIDER"] = provider;
            vars["KINESIS_TIER_BUCKET"] = "b";
            vars["KINESIS_TIER_ENDPOINT"] = "https://elsewhere";
            BOOST_TEST(refused_naming(vars, "does not apply to"));
        }
    }
}

BOOST_AUTO_TEST_CASE(azure_needs_its_storage_account) {
    if (!kn::tier_provider_support("azure-blob")._available) {
        BOOST_TEST_MESSAGE("no Azure tier in this build");
        return;
    }
    auto vars = tier_vars();
    vars["KINESIS_TIER_PROVIDER"] = "azure-blob";
    vars["KINESIS_TIER_BUCKET"] = "container";
    BOOST_TEST(refused_naming(vars, "KINESIS_TIER_AZURE_ACCOUNT"));
    // The account the rest of Kythira reads serves as the default ...
    vars["KYTHIRA_AZURE_STORAGE_ACCOUNT"] = "shared";
    BOOST_TEST(kn::from_env(lookup(vars))._tier_azure_account == "shared");
    // ... the module's own wins ...
    vars["KINESIS_TIER_AZURE_ACCOUNT"] = "mine";
    BOOST_TEST(kn::from_env(lookup(vars))._tier_azure_account == "mine");
    // ... and an endpoint naming the whole origin (Azurite) needs neither.
    vars.erase("KINESIS_TIER_AZURE_ACCOUNT");
    vars.erase("KYTHIRA_AZURE_STORAGE_ACCOUNT");
    vars["KINESIS_TIER_ENDPOINT"] = "http://azurite:10000/devstoreaccount1";
    BOOST_TEST(kn::from_env(lookup(vars))._tier_endpoint ==
               "http://azurite:10000/devstoreaccount1");
}

// Virtual HSM task 13: KINESIS_KMS=pkcs11 names a token and its PIN; the
// library is the URI's module-path or the co-located HSM.
BOOST_AUTO_TEST_CASE(the_pkcs11_key_provider_settings) {
    auto vars = node_vars();
    vars["KINESIS_KMS"] = "pkcs11";
    vars["KINESIS_KMS_PKCS11_URI"] = "pkcs11:token=kinesis?pin-source=/run/secrets/pin";
    auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._kms == "pkcs11");
    BOOST_TEST(o._kms_pkcs11_identity == "kinesis");
    BOOST_TEST(o._kms_pkcs11_oaep == "sha256");

    vars["KINESIS_KMS_PKCS11_IDENTITY"] = "streams";
    vars["KINESIS_KMS_PKCS11_OAEP"] = "sha1";
    o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._kms_pkcs11_identity == "streams");
    BOOST_TEST(o._kms_pkcs11_oaep == "sha1");

    for (const std::string_view uri :
         {"", "pkcs11:object=key?pin-source=/p", "pkcs11:token=kinesis", "pkcs11:token=a;token=b",
          "not a uri"}) {
        BOOST_TEST_CONTEXT("URI '" << uri << "'") {
            vars["KINESIS_KMS_PKCS11_URI"] = std::string(uri);
            BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))),
                              std::invalid_argument);
        }
    }
    vars["KINESIS_KMS_PKCS11_URI"] = "pkcs11:token=kinesis?pin-value=1234";
    vars["KINESIS_KMS_PKCS11_OAEP"] = "sha512";
    BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);
}

// Channel delivery (task 19): on by default, toward AWS's S3 in the node's
// region, and a seconds-scale delay only from a second up to the model's
// 900 s ceiling.
BOOST_AUTO_TEST_CASE(channel_delivery_settings) {
    auto vars = tier_vars();
    vars.erase("KINESIS_TIER_AFTER_HOURS");
    auto o = kn::from_env(lookup(vars));
    BOOST_TEST(o._channel_delivery);
    BOOST_TEST(o._channel_s3_region == o._region);
    BOOST_TEST(o._channel_s3_endpoint.empty());
    BOOST_TEST(o._channel_max_delay_ms == 0);

    vars["KINESIS_CHANNEL_DELIVERY"] = "false";
    vars["KINESIS_CHANNEL_S3_REGION"] = "eu-west-1";
    vars["KINESIS_CHANNEL_S3_ENDPOINT"] = "http://s3mock:9000";
    vars["KINESIS_CHANNEL_MAX_DELAY_MS"] = "5000";
    o = kn::from_env(lookup(vars));
    BOOST_TEST(!o._channel_delivery);
    BOOST_TEST(o._channel_s3_region == "eu-west-1");
    BOOST_TEST(o._channel_s3_endpoint == "http://s3mock:9000");
    BOOST_TEST(o._channel_max_delay_ms == 5000);

    // Execution roles: the node's own credentials unless told to assume.
    BOOST_TEST(!o._channel_assume_role);
    BOOST_TEST(o._channel_sts_endpoint.empty());
    vars["KINESIS_CHANNEL_DELIVERY"] = "true";
    vars["KINESIS_CHANNEL_ROLE"] = "assume";
    vars["KINESIS_CHANNEL_STS_ENDPOINT"] = "https://iam:8443";
    vars["KINESIS_CHANNEL_CA_FILE"] = "/etc/kinesis/ca.pem";
    o = kn::from_env(lookup(vars));
    BOOST_TEST(o._channel_assume_role);
    BOOST_TEST(o._channel_sts_endpoint == "https://iam:8443");
    BOOST_TEST(o._channel_ca_file == "/etc/kinesis/ca.pem");
    BOOST_TEST(kn::describe(o).find("role=assume sts=https://iam:8443") != std::string::npos);
    vars["KINESIS_CHANNEL_ROLE"] = "service";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_ROLE"));
    vars["KINESIS_CHANNEL_ROLE"] = "assume";

    // Encrypted channels: sealed on the node unless told to ask S3.
    BOOST_TEST(!o._channel_sse_kms);
    BOOST_TEST(kn::describe(o).find("encryption=envelope") != std::string::npos);
    vars["KINESIS_CHANNEL_ENCRYPTION"] = "sse-kms";
    o = kn::from_env(lookup(vars));
    BOOST_TEST(o._channel_sse_kms);
    BOOST_TEST(kn::describe(o).find("encryption=sse-kms") != std::string::npos);
    vars["KINESIS_CHANNEL_ENCRYPTION"] = "client";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_ENCRYPTION"));
    vars.erase("KINESIS_CHANNEL_ENCRYPTION");
    vars["KINESIS_CHANNEL_ROLE"] = "assume";
    vars["KINESIS_CHANNEL_STS_ENDPOINT"] = "iam:8443";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_STS_ENDPOINT"));
    vars.erase("KINESIS_CHANNEL_STS_ENDPOINT");

    // S3 Tables: S3 Tables' own catalog, signed, unless pointed elsewhere.
    o = kn::from_env(lookup(vars));
    BOOST_TEST(o._channel_iceberg_uri.empty());
    BOOST_TEST(o._channel_iceberg_warehouse.empty());
    BOOST_TEST(o._channel_iceberg_sigv4);
    vars["KINESIS_CHANNEL_ICEBERG_URI"] = "http://iceberg-rest:8181";
    vars["KINESIS_CHANNEL_ICEBERG_WAREHOUSE"] = "s3://warehouse/";
    vars["KINESIS_CHANNEL_ICEBERG_SIGV4"] = "false";
    vars["KINESIS_CHANNEL_ICEBERG_TOKEN"] = "t0ken";
    o = kn::from_env(lookup(vars));
    BOOST_TEST(o._channel_iceberg_uri == "http://iceberg-rest:8181");
    BOOST_TEST(o._channel_iceberg_warehouse == "s3://warehouse/");
    BOOST_TEST(!o._channel_iceberg_sigv4);
    BOOST_TEST(o._channel_iceberg_token == "t0ken");
    BOOST_TEST(kn::describe(o).find("iceberg=http://iceberg-rest:8181") != std::string::npos);
    vars["KINESIS_CHANNEL_ICEBERG_URI"] = "iceberg-rest:8181";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_ICEBERG_URI"));
    for (const auto* k : {"KINESIS_CHANNEL_ICEBERG_URI", "KINESIS_CHANNEL_ICEBERG_WAREHOUSE",
                          "KINESIS_CHANNEL_ICEBERG_SIGV4", "KINESIS_CHANNEL_ICEBERG_TOKEN"}) {
        vars.erase(k);
    }

    vars["KINESIS_CHANNEL_MAX_DELAY_MS"] = "500";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_MAX_DELAY_MS"));
    vars["KINESIS_CHANNEL_MAX_DELAY_MS"] = "900001";
    BOOST_TEST(refused_naming(vars, "KINESIS_CHANNEL_MAX_DELAY_MS"));
}

// KMS task 15 (Requirements 11.1 and 11.7): KINESIS_KMS=kythira, and a
// previous provider whose data keys the node still opens after a move.
BOOST_AUTO_TEST_CASE(the_kythira_provider_and_a_previous_one) {
    auto vars = node_vars();
    vars["KINESIS_KMS"] = "kythira";
    auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._kms == "kythira");
    BOOST_TEST(o._kms_previous == "off");
    BOOST_TEST(o._kms_caller_ttl.count() == 300'000);

    // A move from local still needs local's passphrase.
    vars["KINESIS_KMS_PREVIOUS"] = "local";
    BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);
    vars["KINESIS_KMS_PASSPHRASE"] = "a passphrase of some length";
    o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._kms_previous == "local");
    BOOST_TEST(o._kms_passphrase == "a passphrase of some length");

    // The previous provider is another one, and a known one.
    for (const std::string_view bad : {"kythira", "vault"}) {
        BOOST_TEST_CONTEXT("previous '" << bad << "'") {
            vars["KINESIS_KMS_PREVIOUS"] = std::string(bad);
            BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))),
                              std::invalid_argument);
        }
    }

    // One KINESIS_KMS_ENDPOINT cannot name both AWS's KMS and a remote
    // Kythira one.
    vars["KINESIS_KMS_PREVIOUS"] = "aws";
    o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._kms_previous == "aws");
    vars["KINESIS_KMS_ENDPOINT"] = "kms.example.com:443";
    BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);

    vars.erase("KINESIS_KMS_ENDPOINT");
    vars["KINESIS_KMS_CALLER_TTL_MS"] = "0";
    BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);
}

// The layers a node runs (.kiro/specs/kinesis-independent-layers/ task 4,
// Requirements 2.1, 2.4 and 2.5): KINESIS_ROLES, all four by default, and
// every set this build cannot serve refused at start naming what is
// missing.
namespace {

auto role_vars(std::string roles) -> std::map<std::string, std::string> {
    std::map<std::string, std::string> vars{
        {"KYTHIRA_NODE_ID", "1"},           {"KYTHIRA_PEERS", "1=http://127.0.0.1:7001"},
        {"KYTHIRA_RAFT_BIND", "127.0.0.1"}, {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"}, {"KINESIS_DATA_DIR", "/d"},
    };
    if (!roles.empty()) {
        vars["KINESIS_ROLES"] = std::move(roles);
    }
    return vars;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_node_runs_every_layer_unless_told_otherwise) {
    const auto o = kn::from_env(lookup(role_vars("")));
    BOOST_TEST(o._roles.to_string() == "gateway,front_end,data,segments");
    BOOST_TEST(kn::describe(o).find("roles=gateway,front_end,data,segments") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(a_data_and_segments_node_is_served) {
    const auto o = kn::from_env(lookup(role_vars("data,segments")));
    BOOST_TEST(o._roles.to_string() == "data,segments");
    // Order in the setting does not matter.
    BOOST_TEST(kn::from_env(lookup(role_vars("segments,data")))._roles.to_string() ==
               "data,segments");
}

BOOST_AUTO_TEST_CASE(a_role_set_this_build_cannot_serve_is_refused_naming_what_is_missing) {
    // No data role and no data nodes to reach.
    BOOST_TEST(refused_naming(role_vars("gateway,front_end"), "KINESIS_DATA_NODES"));
    // segments without data is a segment node, which runs nothing else.
    BOOST_TEST(refused_naming(role_vars("gateway,front_end,segments"), "runs no other role"));
    // A segment node, or data without segments, needs a segment layer.
    BOOST_TEST(refused_naming(role_vars("segments"), "KINESIS_SEGMENT_NODES"));
    BOOST_TEST(refused_naming(role_vars("gateway,front_end,data"), "KINESIS_SEGMENT_NODES"));
    // A gateway apart from its front end needs front ends to hand calls
    // to; a front end apart from its data, data nodes to reach.
    BOOST_TEST(refused_naming(role_vars("gateway,data,segments"), "KINESIS_FRONT_ENDS"));
    BOOST_TEST(refused_naming(role_vars("gateway,segments"), "hands each call"));
    BOOST_TEST(refused_naming(role_vars("gateway"), "KINESIS_FRONT_ENDS, which is not set"));
    BOOST_TEST(refused_naming(role_vars("front_end"), "KINESIS_DATA_NODES"));
    // Every refusal names the setting and the value it was given.
    BOOST_TEST(refused_naming(role_vars("gateway,front_end"), "KINESIS_ROLES=gateway,front_end"));
}

BOOST_AUTO_TEST_CASE(a_malformed_role_list_is_refused) {
    BOOST_TEST(refused_naming(role_vars("gateway,frontend"), "unknown layer role \"frontend\""));
    BOOST_TEST(refused_naming(role_vars("data,data,segments"), "listed twice"));
    BOOST_TEST(refused_naming(role_vars("data,,segments"), "KINESIS_ROLES"));
}

BOOST_AUTO_TEST_CASE(kythira_node_never_fills_in_the_roles) {
    // Roles are per module: the node's settings say nothing about them, so
    // a Kinesis module in kythira_node runs every layer unless KINESIS_ROLES
    // itself says otherwise.
    auto vars = node_vars();
    BOOST_TEST(kn::from_env(kn::composite_env(lookup(vars)))._roles.to_string() ==
               "gateway,front_end,data,segments");
    vars["KINESIS_ROLES"] = "data,segments";
    vars["KINESIS_LAYER_CLUSTER"] = "prod";
    BOOST_TEST(kn::from_env(kn::composite_env(lookup(vars)))._roles.to_string() == "data,segments");
}

// A front end without the data role (kinesis-independent-layers task 7,
// Requirements 2.2 and 2.3): KINESIS_DATA_NODES names the data layer it
// reaches, KYTHIRA_PEERS may leave it out or be unset, and it opens no Raft
// port of its own, so it needs no loopback Raft bind.
namespace {

auto front_end_vars() -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", "21"},
        {"KYTHIRA_RAFT_BIND", "0.0.0.0"},
        {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"},
        {"KINESIS_FORWARD_SECRET", "0123456789abcdef0123"},
        {"KINESIS_ROLES", "gateway,front_end"},
        {"KINESIS_DATA_NODES", "data-1:4600,data-2:4600"},
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_front_end_without_data_names_its_data_nodes) {
    const auto o = kn::from_env(lookup(front_end_vars()));
    BOOST_TEST(kn::is_front_end_node(o._roles));
    BOOST_TEST(!kn::is_segment_node(o._roles));
    BOOST_REQUIRE_EQUAL(o._data_nodes.size(), 2U);
    BOOST_TEST(o._data_nodes[1] == "data-2:4600");
    BOOST_TEST(o._peers.empty());
    const auto text = kn::describe(o);
    BOOST_TEST(text.find("roles=gateway,front_end") != std::string::npos);
    BOOST_TEST(text.find("data_node data-1:4600") != std::string::npos);
    BOOST_TEST(text.find("voters=0") != std::string::npos);
    // Nothing on disk: KINESIS_DATA_DIR is not needed.
    BOOST_TEST(o._data_dir.empty());
    BOOST_TEST(!kn::is_front_end_node(kn::from_env(lookup(role_vars("")))._roles));

    // KYTHIRA_PEERS may be set (the same file on every node) and leave this
    // node out.
    auto vars = front_end_vars();
    vars["KYTHIRA_PEERS"] = "1=http://data-1:7001,2=http://data-2:7001";
    BOOST_TEST(kn::from_env(lookup(vars))._peers.size() == 2U);
}

BOOST_AUTO_TEST_CASE(a_front_end_without_data_is_refused_what_it_cannot_run_on) {
    // No data nodes.
    auto vars = front_end_vars();
    vars.erase("KINESIS_DATA_NODES");
    BOOST_TEST(refused_naming(vars, "KINESIS_DATA_NODES, which is not set"));
    // Data nodes must be host:port.
    vars = front_end_vars();
    vars["KINESIS_DATA_NODES"] = "data-1";
    BOOST_TEST(refused_naming(vars, "KINESIS_DATA_NODES: 'data-1' is not host:port"));
    // It signs every data-layer call, and its iterators must verify on the
    // data nodes' front ends too.
    vars = front_end_vars();
    vars.erase("KINESIS_FORWARD_SECRET");
    BOOST_TEST(refused_naming(vars, "signs its data-layer calls"));
    // A data node reaches its peers through KYTHIRA_PEERS, not this.
    vars = role_vars("");
    vars["KINESIS_DATA_NODES"] = "data-1:4600";
    BOOST_TEST(refused_naming(vars, "KINESIS_DATA_NODES is for a front end without the data role"));
}

BOOST_AUTO_TEST_CASE(kythira_node_runs_a_front_end_only_kinesis_module) {
    // Roles are per module (Requirement 2.5): the node's peers fill in
    // KYTHIRA_PEERS, which a front end does not need to be in.
    auto vars = node_vars();
    vars["KINESIS_ROLES"] = "gateway,front_end";
    vars["KINESIS_DATA_NODES"] = "data-1:4600";
    vars["KINESIS_FORWARD_SECRET"] = "0123456789abcdef0123";
    vars["KINESIS_LAYER_CLUSTER"] = "prod";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(kn::is_front_end_node(o._roles));
    BOOST_TEST(o._data_nodes == std::vector<std::string>{"data-1:4600"});

    // Nor in the node's peer list at all: a node that runs Kinesis as a
    // front end only is no voter of any module's groups, so the voters'
    // KYTHIRA_NODE_PEERS can leave it out (Requirement 2.5).
    vars["KYTHIRA_NODE_ID"] = "9";
    const auto outside = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(kn::is_front_end_node(outside._roles));
    BOOST_TEST(outside._peers.size() == 3U);
    BOOST_TEST(kn::describe(outside).find("voters=0") != std::string::npos);
    // A data node must be one of them.
    vars.erase("KINESIS_DATA_NODES");
    vars["KINESIS_ROLES"] = "gateway,front_end,data,segments";
    BOOST_CHECK_THROW((void)kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);
}

// The gateway apart from the front end (kinesis-independent-layers task 8,
// Requirements 2.1 and 4.1-4.4): a gateway alone names its front ends in
// KINESIS_FRONT_ENDS and keeps nothing on disk; a front end without the
// gateway role serves only gateways; both sign or check the handoff with
// the forward secret.
namespace {

auto gateway_vars() -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", "31"},
        {"KYTHIRA_RAFT_BIND", "0.0.0.0"},
        {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"},
        {"KINESIS_FORWARD_SECRET", "0123456789abcdef0123"},
        {"KINESIS_ROLES", "gateway"},
        {"KINESIS_FRONT_ENDS", "fe-1:4567,fe-2:4567"},
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_gateway_alone_names_its_front_ends) {
    const auto o = kn::from_env(lookup(gateway_vars()));
    BOOST_TEST(kn::is_gateway_node(o._roles));
    BOOST_TEST(!kn::is_front_end_node(o._roles));
    BOOST_TEST(!kn::is_segment_node(o._roles));
    BOOST_REQUIRE_EQUAL(o._front_ends.size(), 2U);
    BOOST_TEST(o._front_ends[0] == "fe-1:4567");
    // No Raft group, no data directory, no voters.
    BOOST_TEST(o._peers.empty());
    BOOST_TEST(o._data_dir.empty());
    const auto text = kn::describe(o);
    BOOST_TEST(text.find("roles=gateway\n") != std::string::npos);
    BOOST_TEST(text.find("front_end fe-2:4567") != std::string::npos);
    BOOST_TEST(text.find("drain_timeout_ms=10000") != std::string::npos);
    auto vars = gateway_vars();
    vars["KINESIS_DRAIN_TIMEOUT_MS"] = "2500";
    BOOST_TEST(kn::from_env(lookup(vars))._drain_timeout.count() == 2500);
    BOOST_TEST(!kn::is_gateway_node(kn::from_env(lookup(role_vars("")))._roles));
}

BOOST_AUTO_TEST_CASE(a_gateway_alone_is_refused_what_it_cannot_run_on) {
    auto vars = gateway_vars();
    vars.erase("KINESIS_FRONT_ENDS");
    BOOST_TEST(refused_naming(vars, "KINESIS_FRONT_ENDS, which is not set"));
    vars = gateway_vars();
    vars["KINESIS_FRONT_ENDS"] = "fe-1";
    BOOST_TEST(refused_naming(vars, "KINESIS_FRONT_ENDS: 'fe-1' is not host:port"));
    // It signs every handoff.
    vars = gateway_vars();
    vars.erase("KINESIS_FORWARD_SECRET");
    BOOST_TEST(refused_naming(vars, "signs the authenticated call"));
    // It reaches no data node itself, so a data-node list would be stale.
    vars = gateway_vars();
    vars["KINESIS_DATA_NODES"] = "data-1:4600";
    BOOST_TEST(refused_naming(vars, "KINESIS_DATA_NODES is for a front end"));
    // A node with a front end executes its own calls.
    vars = front_end_vars();
    vars["KINESIS_FRONT_ENDS"] = "fe-1:4567";
    BOOST_TEST(refused_naming(vars, "KINESIS_FRONT_ENDS is for a gateway without the front_end"));
}

BOOST_AUTO_TEST_CASE(a_front_end_without_the_gateway_role_is_served) {
    // Without data: its data layer is KINESIS_DATA_NODES, as with a gateway.
    auto vars = front_end_vars();
    vars["KINESIS_ROLES"] = "front_end";
    const auto o = kn::from_env(lookup(vars));
    BOOST_TEST(kn::is_front_end_node(o._roles));
    BOOST_TEST(o._roles.to_string() == "front_end");
    // With data: a data node that serves gateways and no clients. It checks
    // every handoff, so it needs the secret even as a single voter.
    auto data = role_vars("front_end,data,segments");
    BOOST_TEST(refused_naming(data, "front_end roles are on different nodes"));
    data["KINESIS_FORWARD_SECRET"] = "0123456789abcdef0123";
    BOOST_TEST(kn::from_env(lookup(data))._roles.to_string() == "front_end,data,segments");
    // And a gateway on a data node that hands its calls to front ends
    // elsewhere.
    auto gw = role_vars("gateway,data,segments");
    gw["KINESIS_FORWARD_SECRET"] = "0123456789abcdef0123";
    gw["KINESIS_FRONT_ENDS"] = "fe-1:4567";
    BOOST_TEST(kn::from_env(lookup(gw))._front_ends.size() == 1U);
}

BOOST_AUTO_TEST_CASE(kythira_node_runs_a_gateway_only_kinesis_module) {
    auto vars = node_vars();
    vars["KINESIS_ROLES"] = "gateway";
    vars["KINESIS_FRONT_ENDS"] = "fe-1:4567";
    vars["KINESIS_LAYER_CLUSTER"] = "prod";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(kn::is_gateway_node(o._roles));
    BOOST_TEST(o._front_ends == std::vector<std::string>{"fe-1:4567"});
}

// The segment layer (kinesis-independent-layers task 10, Requirements 9.4
// and 9.8): KINESIS_SEGMENT_NODES, a data node keeping its segments on one
// of them, and a segment node holding them.
namespace {

auto layer_vars(std::string roles, std::string node_id = "1")
    -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", std::move(node_id)},
        {"KYTHIRA_PEERS",
         "1=http://127.0.0.1:7001,2=http://127.0.0.1:7002,3=http://127.0.0.1:7003"},
        {"KYTHIRA_RAFT_BIND", "127.0.0.1"},
        {"KINESIS_ALLOW_PLAINTEXT", "true"},
        {"KINESIS_STATIC_KEYS_FILE", "/k"},
        {"KINESIS_DATA_DIR", "/d"},
        {"KINESIS_FORWARD_SECRET", "0123456789abcdef0123"},
        {"KINESIS_ROLES", std::move(roles)},
        {"KINESIS_SEGMENT_NODES", "11=seg-a:8443@z1,12=seg-b:8443@z2,13=seg-c:8443@z3"},
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_data_node_keeps_its_segments_on_a_segment_node) {
    const auto o = kn::from_env(lookup(layer_vars("data")));
    BOOST_TEST(o._roles.to_string() == "data");
    BOOST_REQUIRE_EQUAL(o._segment_nodes.size(), 3U);
    BOOST_TEST(o._segment_nodes[1]._placement_group == "z2");
    const auto as = kn::volume_assignments(o);
    BOOST_REQUIRE_EQUAL(as.size(), 3U);
    const auto mine = kythira::assignment_of(as, "1");
    BOOST_REQUIRE(mine.has_value());
    BOOST_TEST(mine->_volume == "kinesis-1");
    BOOST_TEST(mine->_epoch == 1U);
    const auto text = kn::describe(o);
    BOOST_TEST(text.find("segment_node 12=seg-b:8443 group=z2") != std::string::npos);
    BOOST_TEST(text.find("volume kinesis-1 on segment_node ") != std::string::npos);
    // data,segments with a segment layer still keeps its own segments.
    BOOST_TEST(kn::from_env(lookup(layer_vars("data,segments")))._roles.to_string() ==
               "data,segments");
}

BOOST_AUTO_TEST_CASE(a_segment_node_is_listed_and_is_not_a_voter) {
    // Not in KYTHIRA_PEERS, and no loopback Raft bind needed.
    auto vars = layer_vars("segments", "12");
    vars["KYTHIRA_RAFT_BIND"] = "0.0.0.0";
    const auto o = kn::from_env(lookup(vars));
    BOOST_TEST(kn::is_segment_node(o._roles));
    BOOST_TEST(!kn::is_segment_node(kn::from_env(lookup(layer_vars("data")))._roles));
    // A segment node must be one of the listed nodes.
    BOOST_TEST(refused_naming(layer_vars("segments", "14"), "listed in KINESIS_SEGMENT_NODES"));
}

BOOST_AUTO_TEST_CASE(a_segment_layer_too_small_or_unsigned_is_refused) {
    auto vars = layer_vars("data");
    vars["KINESIS_SEGMENT_NODES"] = "11=seg-a:8443,12=seg-b:8443";
    BOOST_TEST(refused_naming(vars, "3 data replicas need 3 segment nodes"));
    vars = layer_vars("data");
    vars["KINESIS_SEGMENT_NODES"] = "11=seg-a";
    BOOST_TEST(refused_naming(vars, "KINESIS_SEGMENT_NODES: segment node"));
    vars = layer_vars("data");
    vars.erase("KINESIS_FORWARD_SECRET");
    BOOST_TEST(refused_naming(vars, "KINESIS_FORWARD_SECRET"));
}

BOOST_AUTO_TEST_CASE(the_volume_replacement_delay_is_a_minute_unless_set) {
    const auto o = kn::from_env(lookup(layer_vars("data")));
    BOOST_TEST(o._volume_replace_after.count() == 60000);
    BOOST_TEST(kn::describe(o).find("volume_replace_after_ms=60000") != std::string::npos);
    auto vars = layer_vars("data");
    vars["KINESIS_VOLUME_REPLACE_AFTER_MS"] = "15000";
    BOOST_TEST(kn::from_env(lookup(vars))._volume_replace_after.count() == 15000);
    // Shorter than a second, a segment node's pause would move its volumes.
    vars["KINESIS_VOLUME_REPLACE_AFTER_MS"] = "500";
    BOOST_TEST(refused_naming(vars, "KINESIS_VOLUME_REPLACE_AFTER_MS"));
}

BOOST_AUTO_TEST_CASE(the_internal_listener_is_its_own_port_when_set) {
    // Independent layers task 6: unset, the routes between nodes share the
    // API listener; set, they get their own and peers are addressed on it.
    const auto shared = kn::from_env(kn::composite_env(lookup(node_vars())));
    BOOST_TEST(shared._internal_port == 0U);
    BOOST_TEST(kn::describe(shared).find("internal=") == std::string::npos);

    auto vars = node_vars();
    vars["KINESIS_INTERNAL_LISTEN"] = "0.0.0.0:4600";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._internal_host == "0.0.0.0");
    BOOST_TEST(o._internal_port == 4600U);
    BOOST_TEST(o._peer_gateways.at(o._node_id).ends_with(":4600"));
    BOOST_TEST(kn::describe(o).find("internal=0.0.0.0:4600") != std::string::npos);

    // The API listener's own address: one listener, as when unset.
    vars["KINESIS_INTERNAL_LISTEN"] = "0.0.0.0:4567";
    BOOST_TEST(kn::from_env(kn::composite_env(lookup(vars)))._internal_port == 0U);

    vars["KINESIS_INTERNAL_LISTEN"] = "no-port";
    BOOST_CHECK_THROW(kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);
}

// kinesis-independent-layers task 13: KINESIS_VOTERS names the nodes that
// formed the groups; one left out joins as an evacuation target.
BOOST_AUTO_TEST_CASE(kinesis_voters_name_the_founding_nodes) {
    const auto all = kn::from_env(kn::composite_env(lookup(node_vars())));
    BOOST_TEST(all._voters.size() == 3U);
    BOOST_TEST(kn::describe(all).find("voters=3\n") != std::string::npos);

    auto vars = node_vars();
    vars["KINESIS_VOTERS"] = "1,3";
    const auto joining = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(joining._voters.size() == 2U);
    BOOST_TEST(kn::describe(joining).find("voters=2 (1,3) joining") != std::string::npos);

    vars["KINESIS_VOTERS"] = "1,2";
    BOOST_TEST(
        kn::describe(kn::from_env(kn::composite_env(lookup(vars)))).find("voters=2 (1,2)\n") !=
        std::string::npos);

    vars["KINESIS_VOTERS"] = "1,9";
    BOOST_CHECK_THROW(kn::from_env(kn::composite_env(lookup(vars))), std::invalid_argument);

    vars["KINESIS_VOTERS"] = "1,2";
    vars["KINESIS_DISCARD_REPLICAS"] = "true";
    const auto discard = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(discard._discard_replicas);
    BOOST_TEST(kn::describe(discard).find(" discard_replicas") != std::string::npos);
}

namespace {

auto id(const char* text) -> kythira::host_node_id {
    return kythira::parse_host_node_id(text).value();
}

}  // namespace

BOOST_AUTO_TEST_CASE(evacuation_requests_parse_and_round_trip) {
    namespace k = kythira::kinesis;
    std::string why;
    const auto r = k::parse_evacuation_request(
        R"({"node":"1","targets":["4",{"id":"5","raft":"http://kin-5:7100",)"
        R"("gateway":"kin-5:4567"}],"replicas":3,"fan_out":false})",
        why);
    BOOST_TEST_REQUIRE(r.has_value(), why);
    BOOST_TEST(kythira::host_node_id_text(r->_node) == "1");
    BOOST_TEST_REQUIRE(r->_targets.size() == 2U);
    BOOST_TEST(r->_targets[0]._raft.empty());
    BOOST_TEST(r->_targets[1]._raft == "http://kin-5:7100");
    BOOST_TEST(r->_targets[1]._gateway == "kin-5:4567");
    BOOST_TEST(r->_replicas == 3U);
    BOOST_TEST(!r->_fan_out);

    const auto again = k::parse_evacuation_request(k::serialize(*r), why);
    BOOST_TEST_REQUIRE(again.has_value(), why);
    BOOST_TEST(again->_targets[1]._id == id("5"));
    BOOST_TEST(again->_targets[1]._gateway == "kin-5:4567");
    BOOST_TEST(again->_replicas == 3U);

    // Refusals say what is wrong.
    for (const auto* bad :
         {R"({"targets":["4"]})", R"({"node":"1"})", R"({"node":"1","targets":["1"]})",
          R"({"node":"1","targets":["4"],"replicas":0})",
          R"({"node":"1","targets":["4"],"fan_out":"yes"})",
          R"({"node":"1","targets":[{"raft":"x"}]})", "not json", "[]"}) {
        BOOST_TEST_INFO(bad);
        why.clear();
        BOOST_TEST(!k::parse_evacuation_request(bad, why).has_value());
        BOOST_TEST(!why.empty());
    }
}

BOOST_AUTO_TEST_CASE(store_move_requests_parse) {
    namespace k = kythira::kinesis;
    using dest = k::store_move_request::destination;
    std::string why;
    const auto local = k::parse_store_move_request(R"({"to":"local"})", why);
    BOOST_TEST_REQUIRE(local.has_value(), why);
    BOOST_TEST((local->_to == dest::local));
    const auto volume = k::parse_store_move_request(
        R"({"to":"volume","segment_node":"11","max_fence_bytes":1048576})", why);
    BOOST_TEST_REQUIRE(volume.has_value(), why);
    BOOST_TEST((volume->_to == dest::volume));
    BOOST_TEST(volume->_segment_node == "11");
    BOOST_TEST(volume->_max_fence_bytes == 1048576U);
    for (const auto* bad :
         {R"({"to":"tape"})", R"({})", R"({"to":"local","segment_node":"11"})",
          R"({"to":"volume","max_fence_bytes":0})", R"({"to":"volume","segment_node":4})"}) {
        BOOST_TEST_INFO(bad);
        BOOST_TEST(!k::parse_store_move_request(bad, why).has_value());
    }
}

BOOST_AUTO_TEST_CASE(descriptors_round_trip_as_json) {
    namespace k = kythira::kinesis;
    using descriptor = kythira::shard_descriptor<std::uint64_t, std::string, kythira::host_node_id>;
    descriptor d;
    d._group_id = 7;
    d._range._start = "k/";
    d._epoch._version = 3;
    d._epoch._conf_version = 5;
    d._voters = {id("1"), id("2"), id("4")};
    d._learners = {id("5")};
    std::string why;
    const auto back = k::parse_descriptor_json<descriptor>(k::descriptor_json(d), why);
    BOOST_TEST_REQUIRE(back.has_value(), why);
    BOOST_TEST(back->_group_id == 7U);
    BOOST_TEST((back->_range._start == std::optional<std::string>{"k/"}));
    BOOST_TEST(!back->_range._end.has_value());
    BOOST_TEST(back->_epoch._version == 3U);
    BOOST_TEST(back->_epoch._conf_version == 5U);
    BOOST_TEST((back->_voters == d._voters));
    BOOST_TEST((back->_learners == d._learners));
    BOOST_TEST(!k::parse_descriptor_json<descriptor>(R"({"group":1,"voters":[]})", why));
    BOOST_TEST(!k::parse_descriptor_json<descriptor>(R"({"group":"x","voters":["1"]})", why));
}

BOOST_AUTO_TEST_CASE(held_replicas_are_the_numbered_raft_directories) {
    namespace k = kythira::kinesis;
    const auto dir =
        std::filesystem::temp_directory_path() / ("kinesis-held-" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    BOOST_TEST(k::held_replica_dirs(dir).empty());
    std::filesystem::create_directories(dir / "raft" / "1");
    std::filesystem::create_directories(dir / "raft" / "12");
    std::filesystem::create_directories(dir / "raft" / "snapshots");
    std::ofstream(k::released_marker(dir)) << "x";
    BOOST_TEST(k::held_replica_dirs(dir).size() == 2U);
    BOOST_TEST(k::released_marker(dir).parent_path() == dir / "raft");
    BOOST_TEST(k::left_marker(dir).parent_path() == dir);
    std::filesystem::remove_all(dir);
}

// Which nodes publish `kinesis.put_records` for a co-located DynamoDB
// module's streaming destinations (dynamodb-independent-layers task 9,
// Requirement 10.1): only one that runs the gateway and the front end, in
// whatever other roles. Every other layout leaves the destinations on their
// network client.
BOOST_AUTO_TEST_CASE(only_a_gateway_with_a_front_end_publishes_put_records) {
    using kythira::layers::role_set;
    for (const char* roles :
         {"gateway,front_end,data,segments", "gateway,front_end", "gateway,front_end,data"}) {
        BOOST_TEST(kn::publishes_put_records(role_set::parse(roles)), roles);
    }
    for (const char* roles :
         {"gateway", "front_end", "front_end,data,segments", "data,segments", "data", "segments"}) {
        BOOST_TEST(!kn::publishes_put_records(role_set::parse(roles)), roles);
    }
    // KINESIS_ROLES unset is every role, which publishes.
    BOOST_TEST(kn::publishes_put_records(kn::from_env(lookup(role_vars("")))._roles));
}

// Layer identity (kinesis-independent-layers task 3, Requirements 7.1 and
// 7.3): a node running fewer than all four layers over TLS names the
// cluster in its layer identity, and that needs the peers' CA; plaintext
// is the explicit opt-out.
BOOST_AUTO_TEST_CASE(a_split_node_over_tls_names_its_layer_cluster) {
    auto vars = node_vars();
    // Every layer in one node: no identity needed.
    BOOST_TEST(kn::from_env(kn::composite_env(lookup(vars)))._layer_cluster.empty());
    // A front end over TLS without one is refused, naming the way out.
    vars["KINESIS_ROLES"] = "gateway,front_end";
    vars["KINESIS_DATA_NODES"] = "data-1:4600";
    BOOST_TEST(refused_naming(kn::composite_env(lookup(vars)), "set KINESIS_LAYER_CLUSTER"));
    // With one it starts, and says who it is.
    vars["KINESIS_LAYER_CLUSTER"] = "prod-east";
    const auto o = kn::from_env(kn::composite_env(lookup(vars)));
    BOOST_TEST(o._layer_cluster == "prod-east");
    BOOST_TEST(kn::describe(o).find("layer_identity=kythira://kinesis/prod-east/2?roles=gateway,"
                                    "front_end") != std::string::npos);
    // A cluster name must fit in the SAN URI.
    vars["KINESIS_LAYER_CLUSTER"] = "prod/east";
    BOOST_TEST(
        refused_naming(kn::composite_env(lookup(vars)), "KINESIS_LAYER_CLUSTER: 'prod/east'"));
    // The identities chain to the peers' CA, which must be named.
    vars["KINESIS_LAYER_CLUSTER"] = "prod-east";
    vars.erase("KYTHIRA_NODE_TLS_CA");
    BOOST_TEST(refused_naming(kn::composite_env(lookup(vars)), "needs KINESIS_PEER_CA"));
    // Plaintext needs no identity, and cannot carry one.
    vars = node_vars();
    vars["KINESIS_ROLES"] = "gateway,front_end";
    vars["KINESIS_DATA_NODES"] = "data-1:4600";
    vars["KYTHIRA_NODE_INSECURE_PLAINTEXT"] = "1";
    BOOST_TEST(kn::from_env(kn::composite_env(lookup(vars)))._layer_cluster.empty());
    vars["KINESIS_LAYER_CLUSTER"] = "prod-east";
    BOOST_TEST(refused_naming(kn::composite_env(lookup(vars)), "KINESIS_LAYER_CLUSTER needs TLS"));
}

// Task 3, Requirement 7.1's second half: with a layer cluster the daemon's
// Raft RPC is mutual TLS under the layer identity, so it needs no plaintext
// opt-out off loopback, and every peer must be dialled over https.
namespace {

auto raft_tls_vars() -> std::map<std::string, std::string> {
    return {
        {"KYTHIRA_NODE_ID", "2"},
        {"KYTHIRA_PEERS", "1=https://kin-1:7000,2=https://kin-2:7000,3=https://kin-3:7000"},
        {"KYTHIRA_RAFT_BIND", "0.0.0.0"},
        {"KINESIS_TLS_CERT", "/etc/kinesis/node.pem"},
        {"KINESIS_TLS_KEY", "/etc/kinesis/node.key"},
        {"KINESIS_PEER_CA", "/etc/kinesis/ca.pem"},
        {"KINESIS_LAYER_CLUSTER", "prod"},
        {"KINESIS_DATA_DIR", "/var/lib/kinesis"},
        {"KINESIS_STATIC_KEYS_FILE", "/etc/kinesis/keys"},
        {"KINESIS_FORWARD_SECRET", "0123456789abcdef0123"},
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_layer_cluster_puts_raft_under_mutual_tls) {
    auto vars = raft_tls_vars();
    const auto o = kn::from_env(lookup(vars));
    BOOST_TEST(o._raft_tls);
    BOOST_TEST(!o._allow_plaintext_raft);
    BOOST_TEST(kn::describe(o).find("raft=0.0.0.0:7000 (mutual TLS, layer identities)") !=
               std::string::npos);
    // A plaintext peer URL would send Raft in the clear: refused, naming it.
    vars["KYTHIRA_PEERS"] = "1=https://kin-1:7000,2=https://kin-2:7000,3=http://kin-3:7000";
    BOOST_TEST(refused_naming(vars, "peer 3's URL must be https://"));
    // Without the cluster, today's guard: plaintext off loopback needs the
    // explicit opt-out, and the way out names the cluster too.
    vars = raft_tls_vars();
    vars.erase("KINESIS_LAYER_CLUSTER");
    vars["KYTHIRA_PEERS"] = "1=http://kin-1:7000,2=http://kin-2:7000,3=http://kin-3:7000";
    BOOST_TEST(refused_naming(vars, "set KINESIS_LAYER_CLUSTER for mutual TLS"));
    vars["KYTHIRA_ALLOW_PLAINTEXT_RAFT"] = "true";
    const auto plain = kn::from_env(lookup(vars));
    BOOST_TEST(!plain._raft_tls);
    // A node with no data role is in no Raft group, whatever it lists.
    vars = raft_tls_vars();
    vars["KINESIS_ROLES"] = "segments";
    vars["KYTHIRA_PEERS"] = "1=http://kin-1:7000,2=http://kin-2:7000";
    vars["KINESIS_SEGMENT_NODES"] = "2=kin-2:4567,4=kin-4:4567";
    BOOST_TEST(!kn::from_env(lookup(vars))._raft_tls);
}

// Requirement 7.5: revoked identities come from a CRL file, which only means
// something with a layer cluster; certificates are re-read from disk every
// KINESIS_TLS_RELOAD_MS, or only at start with 0.
BOOST_AUTO_TEST_CASE(the_crl_and_the_reload_interval_are_read) {
    auto vars = raft_tls_vars();
    auto o = kn::from_env(lookup(vars));
    BOOST_TEST(o._layer_crl_path.empty());
    BOOST_TEST(o._tls_reload.count() == 30000);
    BOOST_TEST(kn::describe(o).find("tls_reload=30000ms") != std::string::npos);
    vars["KINESIS_LAYER_CRL"] = "/etc/kinesis/layers.crl";
    vars["KINESIS_TLS_RELOAD_MS"] = "0";
    o = kn::from_env(lookup(vars));
    BOOST_TEST(o._layer_crl_path == "/etc/kinesis/layers.crl");
    BOOST_TEST(o._tls_reload.count() == 0);
    BOOST_TEST(kn::describe(o).find("layer_crl=/etc/kinesis/layers.crl") != std::string::npos);
    BOOST_TEST(kn::describe(o).find("tls_reload=off") != std::string::npos);
    vars.erase("KINESIS_LAYER_CLUSTER");
    vars["KYTHIRA_ALLOW_PLAINTEXT_RAFT"] = "true";
    BOOST_TEST(refused_naming(vars, "KINESIS_LAYER_CRL lists revoked layer identities"));
}

// Tasks 11 and 12 (Requirements 10.1-10.5): the layer membership group's
// voters are data nodes named with their internal listeners; with them, a
// gateway alone and a front end without data need no list of the layer
// below, and the capacity loop over a stateless layer needs the group.
BOOST_AUTO_TEST_CASE(the_membership_group_replaces_the_layer_lists) {
    const std::string voters = "1=kin-1:4568,2=kin-2:4568,3=kin-3:4568";
    auto gw = gateway_vars();
    gw.erase("KINESIS_FRONT_ENDS");
    BOOST_TEST(refused_naming(gw, "KINESIS_FRONT_ENDS, which is not set"));
    gw["KINESIS_MEMBERSHIP"] = voters;
    auto o = kn::from_env(lookup(gw));
    BOOST_REQUIRE_EQUAL(o._membership.size(), 3U);
    BOOST_TEST(o._membership[1].second == "kin-2:4568");
    BOOST_TEST(o._membership_interval.count() == 1000);
    BOOST_TEST(o._placement_group == "default");
    BOOST_TEST(kn::describe(o).find("membership_voter 2=kin-2:4568") != std::string::npos);

    auto fe = front_end_vars();
    fe.erase("KINESIS_DATA_NODES");
    fe["KINESIS_MEMBERSHIP"] = voters;
    fe["KINESIS_ADVERTISE"] = "fe-21:4567";
    fe["KINESIS_PLACEMENT_GROUP"] = "zone-a";
    o = kn::from_env(lookup(fe));
    BOOST_TEST(o._advertise == "fe-21:4567");
    BOOST_TEST(o._placement_group == "zone-a");

    // A voter holds a replica on its Raft transport: a data node, with every
    // voter in its KYTHIRA_PEERS.
    auto dn = raft_tls_vars();
    dn["KINESIS_MEMBERSHIP"] = voters;
    BOOST_TEST(kn::from_env(lookup(dn))._membership.size() == 3U);
    dn["KINESIS_MEMBERSHIP"] = "1=kin-1:4568,2=kin-2:4568,4=kin-4:4568";
    BOOST_TEST(refused_naming(dn, "which KYTHIRA_PEERS does not list"));
    gw["KINESIS_MEMBERSHIP"] = "31=gw:4567";
    BOOST_TEST(refused_naming(gw, "only a node with the data role runs"));
    gw["KINESIS_MEMBERSHIP"] = "1=kin-1:4568,2=kin-2:4568";
    BOOST_TEST(refused_naming(gw, "odd number of voters"));
    gw["KINESIS_MEMBERSHIP"] = "1=kin-1:4568,1=kin-2:4568,3=kin-3:4568";
    BOOST_TEST(refused_naming(gw, "lists 1 twice"));
    gw["KINESIS_MEMBERSHIP"] = "1=kin-1";
    BOOST_TEST(refused_naming(gw, "expects id=host:port"));
    gw["KINESIS_MEMBERSHIP"] = voters;
    gw["KINESIS_MEMBERSHIP_INTERVAL_MS"] = "0";
    BOOST_TEST(refused_naming(gw, "KINESIS_MEMBERSHIP_INTERVAL_MS must be above 0"));
}

// Task 17: an OTLP collector for spans, and headers shown by name only.
BOOST_AUTO_TEST_CASE(otlp_traces_need_an_http_collector) {
    auto dn = raft_tls_vars();
    dn["KINESIS_OTLP_ENDPOINT"] = "http://otel-collector:4318/";
#ifdef KYTHIRA_KINESIS_OTLP
    dn["KINESIS_OTLP_HEADERS"] = "x-api-key=s3cret,x-tenant=k";
    const auto o = kn::from_env(lookup(dn));
    BOOST_TEST(o._otlp_endpoint == "http://otel-collector:4318");
    BOOST_REQUIRE_EQUAL(o._otlp_headers.size(), 2U);
    BOOST_TEST(o._otlp_headers[0].second == "s3cret");
    const auto d = kn::describe(o);
    BOOST_TEST(d.find("otlp_traces=http://otel-collector:4318/v1/traces x-api-key=...") !=
               std::string::npos);
    BOOST_TEST(d.find("s3cret") == std::string::npos);
    dn["KINESIS_OTLP_HEADERS"] = "novalue";
    BOOST_TEST(refused_naming(dn, "KINESIS_OTLP_HEADERS expects k=v"));
    dn.erase("KINESIS_OTLP_HEADERS");
    dn["KINESIS_OTLP_ENDPOINT"] = "otel-collector:4318";
    BOOST_TEST(refused_naming(dn, "must be an http:// or https:// base URL"));
#else
    BOOST_TEST(refused_naming(dn, "needs a build with cpp-httplib"));
#endif
}

BOOST_AUTO_TEST_CASE(the_capacity_loop_needs_the_group_and_a_provider) {
    auto dn = raft_tls_vars();
    dn["KINESIS_CAPACITY_LAYER"] = "front_end";
#ifdef KYTHIRA_KINESIS_LAYER_CAPACITY
    BOOST_TEST(refused_naming(dn, "needs the layer membership group"));
    dn["KINESIS_MEMBERSHIP"] = "1=kin-1:4568,2=kin-2:4568,3=kin-3:4568";
    BOOST_TEST(refused_naming(dn, "_DOCKER_NETWORK and _DOCKER_CLUSTER"));
    dn["KINESIS_CAPACITY_DOCKER_IMAGE"] = "kythira/kinesis:test";
    dn["KINESIS_CAPACITY_DOCKER_NETWORK"] = "kin";
    dn["KINESIS_CAPACITY_DOCKER_CLUSTER"] = "cap";
    dn["KINESIS_CAPACITY_JOIN_ENV"] =
        "KINESIS_ROLES=front_end;KINESIS_MEMBERSHIP=1=kin-1:4568,2=kin-2:4568,3=kin-3:4568";
    auto o = kn::from_env(lookup(dn));
    BOOST_TEST(o._capacity._layer == "front_end");
    BOOST_TEST(o._capacity._loop.dry_run);
    BOOST_TEST(o._capacity._loop.min_members == 2U);
    BOOST_TEST(o._capacity._node_port == 4567);
    BOOST_REQUIRE_EQUAL(o._capacity._join_env.size(), 2U);
    BOOST_TEST(o._capacity._join_env[1] ==
               "KINESIS_MEMBERSHIP=1=kin-1:4568,2=kin-2:4568,3=kin-3:4568");
    BOOST_TEST(kn::describe(o).find("capacity_layer=front_end (dry run)") != std::string::npos);
    dn["KINESIS_CAPACITY_DRY_RUN"] = "false";
    dn["KINESIS_CAPACITY_REQUESTS_HIGH"] = "50.5";
    dn["KINESIS_CAPACITY_REQUESTS_LOW"] = "10";
    o = kn::from_env(lookup(dn));
    BOOST_TEST(!o._capacity._loop.dry_run);
    BOOST_TEST(o._capacity._loop.requests_high == 50.5);
    dn["KINESIS_CAPACITY_REQUESTS_LOW"] = "60";
    BOOST_TEST(refused_naming(dn, "REQUESTS_LOW must be below"));
    dn["KINESIS_CAPACITY_REQUESTS_LOW"] = "ten";
    BOOST_TEST(refused_naming(dn, "must be a non-negative number"));
    dn["KINESIS_CAPACITY_REQUESTS_LOW"] = "10";
    dn["KINESIS_CAPACITY_JOIN_ENV"] = "KYTHIRA_NODE_ID=9";
    BOOST_TEST(refused_naming(dn, "KYTHIRA_NODE_ID is the provider's to set"));
    dn.erase("KINESIS_CAPACITY_JOIN_ENV");
    dn["KINESIS_CAPACITY_MIN_MEMBERS"] = "3";
    dn["KINESIS_CAPACITY_MAX_MEMBERS"] = "2";
    BOOST_TEST(refused_naming(dn, "at most KINESIS_CAPACITY_MAX_MEMBERS"));
    dn.erase("KINESIS_CAPACITY_MAX_MEMBERS");
    dn["KINESIS_CAPACITY_LAYER"] = "data";
    BOOST_TEST(refused_naming(dn, "must be gateway or front_end"));
#else
    BOOST_TEST(refused_naming(dn, "needs a build with cpp-httplib"));
#endif
}
