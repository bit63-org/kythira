// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The fleet layer over the data groups (`.kiro/specs/ec2-compatible-api/`
// task 12a-2): the server group and key table reached through
// `data_group`s, the admin calls, the leader's fleet pass, and the PKCS#11
// Ed25519 signer on a SoftHSM2 token where the build found one.

#define BOOST_TEST_MODULE ec2_fleet_layer_test

#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_fleet_layer.hpp>

#include <raft/pkcs11_module.hpp>

#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"

#include <boost/json.hpp>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <unistd.h>

namespace ec2 = kythira::ec2;
namespace mb = ak::helm::mailbox;
namespace json = boost::json;

namespace {

constexpr std::uint64_t s7 = 7;

struct groups {
    ec2::local_data_group servers{ec2::group_kind::server};
    ec2::local_data_group catalog{ec2::group_kind::catalog};
    ec2::local_signer local;
    ec2::signer* signer = nullptr;

    groups() {
        BOOST_REQUIRE(local.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        signer = &local;
    }

    auto admin(const json::object& o) -> std::pair<unsigned, json::object> {
        const ec2::admin_context ctx{
            ._servers = &servers, ._catalog = &catalog, ._signer = signer, ._now_ms = [] {
                return std::int64_t{1000};
            }};
        const auto a = ec2::serve_admin(ctx, json::serialize(o));
        BOOST_TEST_INFO(a._body);
        return {a._status, json::parse(a._body).as_object()};
    }

    /// Adds the RFC 8032 test key 1 as a local key (tests only: the admin
    /// call takes hsm and kms keys).
    auto add_local_key(std::uint16_t id) -> void {
        ec2::add_signing_key_command c{._key_id = id,
                                       ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                       ._backend = ec2::key_backend::local,
                                       ._ref = "k1"};
        BOOST_REQUIRE((ec2::propose_key_table(catalog, c) == ec2::key_table_status::ok));
    }

    auto record(std::uint64_t vm) -> std::uint64_t {
        const auto r = ec2::server_group_proposer(servers)(
            s7,
            ec2::encode_command(ec2::record_command_command{
                ._server_id = s7,
                ._type = static_cast<std::uint16_t>(mb::Type::create_vm),
                ._body = mb::encode_body(mb::CreateVm{.vm_id = vm, .vcpus = 1, .memory_mib = 256}),
                ._origin = "test/" + std::to_string(vm)}));
        BOOST_REQUIRE(r.has_value());
        const auto res = ec2::decode_server_result(*r);
        BOOST_REQUIRE((res._status == ec2::server_group_status::ok));
        return res._seq;
    }
};

auto register_7() -> json::object {
    return {{"Op", "RegisterServer"},
            {"Server", s7},
            {"Cell", 1},
            {"Spine", 2},
            {"Rack", 3},
            {"StorageAddresses", json::array{"10.0.0.7"}},
            {"NicSlot", 1},
            {"NicFunctions", 8}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(servers_register_and_describe) {
    groups g;
    auto [st, body] = g.admin(register_7());
    BOOST_TEST(st == 200U);
    BOOST_TEST(body.at("Server").to_number<std::uint64_t>() == s7);
    const auto rec = ec2::server_group_reader(g.servers)(s7);
    BOOST_REQUIRE(rec.has_value());
    BOOST_TEST(rec->_domain._rack == 3U);
    BOOST_TEST(rec->_storage_addresses.size() == 1U);
    BOOST_TEST(rec->_nic_functions == 8U);

    // Registering again updates in place.
    auto again = register_7();
    again["Rack"] = 4;
    BOOST_TEST(g.admin(again).first == 200U);
    BOOST_TEST(ec2::server_group_reader(g.servers)(s7)->_domain._rack == 4U);

    auto [dst, d] = g.admin({{"Op", "DescribeServers"}});
    BOOST_TEST(dst == 200U);
    const auto& list = d.at("Servers").as_array();
    BOOST_REQUIRE(list.size() == 1U);
    BOOST_TEST(list[0].at("Status").as_string() == "registered");
    BOOST_TEST(list[0].at("Connected").as_bool() == false);

    BOOST_TEST(g.admin({{"Op", "DeclareLost"}, {"Server", s7}}).first == 200U);
    BOOST_TEST(g.admin({{"Op", "DescribeServers"}})
                   .second.at("Servers")
                   .as_array()[0]
                   .at("Status")
                   .as_string() == "lost");
    BOOST_TEST(g.admin({{"Op", "Reinstate"}, {"Server", s7}}).first == 200U);
    BOOST_TEST(
        (ec2::server_group_reader(g.servers)(s7)->_status == ec2::server_status::registered));
}

BOOST_AUTO_TEST_CASE(bad_admin_calls_are_refused) {
    groups g;
    const ec2::admin_context ctx{._servers = &g.servers, ._catalog = &g.catalog, ._now_ms = {}};
    BOOST_TEST(ec2::serve_admin(ctx, "not json")._status == 400U);
    BOOST_TEST(g.admin({{"Server", 1}}).first == 400U);
    BOOST_TEST(g.admin({{"Op", "Bogus"}}).first == 400U);
    BOOST_TEST(g.admin({{"Op", "RegisterServer"}, {"Server", 0}}).first == 400U);
    BOOST_TEST(g.admin({{"Op", "RegisterServer"}, {"Server", 1}}).first == 400U);  // no domain
    auto bad = register_7();
    bad["NicSlot"] = 300;
    BOOST_TEST(g.admin(bad).first == 400U);
    const auto [st, body] = g.admin({{"Op", "DeclareLost"}, {"Server", 99}});
    BOOST_TEST(st == 404U);
    BOOST_TEST(body.at("Error").as_string() == "UnknownServer");
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 1},
                        {"PublicKey", "00"},
                        {"Ref", "x"},
                        {"Backend", "hsm"}})
                   .first == 400U);
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 1},
                        {"PublicKey", std::string(ec2::test::rfc_test1_public)},
                        {"Ref", "x"},
                        {"Backend", "local"}})
                   .first == 400U);
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 9}}).second.at("Error").as_string() ==
               "UnknownKey");
    // A data layer still starting answers 503.
    BOOST_TEST(ec2::serve_admin({}, R"({"Op":"DescribeServers"})")._status == 503U);
}

BOOST_AUTO_TEST_CASE(a_key_becomes_the_signing_key_only_if_it_signs) {
    groups g;
    // An HSM key this member's signer cannot reach.
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 2},
                        {"PublicKey", std::string(ec2::test::rfc_test2_public)},
                        {"Ref", "nowhere"},
                        {"Backend", "hsm"}})
                   .first == 200U);
    const auto [st, body] = g.admin({{"Op", "UseSigningKey"}, {"KeyId", 2}});
    BOOST_TEST(st == 409U);
    BOOST_TEST(body.at("Error").as_string() == "KeyCannotSign");
    BOOST_TEST(!ec2::signing_key_of(g.catalog).has_value());
    // Adding it twice is refused.
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 2},
                        {"PublicKey", std::string(ec2::test::rfc_test2_public)},
                        {"Ref", "nowhere"},
                        {"Backend", "hsm"}})
                   .second.at("Error")
                   .as_string() == "KeyExists");

    g.add_local_key(1);
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 1}}).first == 200U);
    BOOST_REQUIRE(ec2::signing_key_of(g.catalog).has_value());
    BOOST_TEST(ec2::signing_key_of(g.catalog)->_key_id == 1U);
    // Idempotent.
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 1}}).first == 200U);
    const auto keys = g.admin({{"Op", "DescribeSigningKeys"}}).second.at("Keys").as_array();
    BOOST_REQUIRE(keys.size() == 2U);
    BOOST_TEST(keys[0].at("State").as_string() == "signing");
    BOOST_TEST(keys[0].at("PublicKey").as_string() == ec2::test::rfc_test1_public);
    BOOST_TEST(keys[1].at("State").as_string() == "verify_only");
    // The signing key cannot be retired; with no server everyone has
    // accepted it, so the other one can.
    BOOST_TEST(g.admin({{"Op", "RetireSigningKey"}, {"KeyId", 1}}).second.at("Error").as_string() ==
               "KeyInUse");
    BOOST_TEST(g.admin({{"Op", "RetireSigningKey"}, {"KeyId", 2}}).first == 200U);
}

BOOST_AUTO_TEST_CASE(retiring_waits_for_every_server_to_accept_the_signing_key) {
    groups g;
    BOOST_TEST(g.admin(register_7()).first == 200U);
    g.add_local_key(1);
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 2},
                        {"PublicKey", std::string(ec2::test::rfc_test2_public)},
                        {"Ref", "old"},
                        {"Backend", "hsm"}})
                   .first == 200U);
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 1}}).first == 200U);
    // Server 7 has accepted nothing signed by key 1 yet.
    BOOST_TEST(g.admin({{"Op", "RetireSigningKey"}, {"KeyId", 2}}).second.at("Error").as_string() ==
               "NotAcceptedEverywhere");
    // A lost server does not hold it up.
    BOOST_TEST(g.admin({{"Op", "DeclareLost"}, {"Server", s7}}).first == 200U);
    BOOST_TEST(g.admin({{"Op", "RetireSigningKey"}, {"KeyId", 2}}).first == 200U);
}

BOOST_AUTO_TEST_CASE(the_fleet_pass_signs_recorded_commands) {
    groups g;
    BOOST_TEST(g.admin(register_7()).first == 200U);
    const auto seq1 = g.record(100);
    const auto seq2 = g.record(101);
    // No signing key yet: nothing is signed.
    BOOST_TEST(ec2::run_fleet_pass(g.servers, g.catalog, g.signer, nullptr)._signed == 0U);
    g.add_local_key(1);
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 1}}).first == 200U);
    BOOST_TEST(ec2::run_fleet_pass(g.servers, g.catalog, g.signer, nullptr)._signed == 2U);
    const auto rec = ec2::server_group_reader(g.servers)(s7);
    BOOST_TEST(!rec->_commands.at(seq1)._envelope.empty());
    BOOST_TEST(rec->_commands.at(seq2)._key_id == 1U);
    // Nothing left: a second pass (a new leader's) signs nothing again.
    BOOST_TEST(ec2::run_fleet_pass(g.servers, g.catalog, g.signer, nullptr)._signed == 0U);
    // The fleet sends them, in order.
    ec2::server_group_backend backend(ec2::server_group_proposer(g.servers),
                                      ec2::server_group_reader(g.servers));
    const auto out = backend.outbound(s7);
    std::vector<std::string> keys;
    for (const auto& o : out) {
        keys.push_back(o._key);
    }
    BOOST_TEST((keys == std::vector<std::string>{"env/" + std::to_string(seq1),
                                                 "env/" + std::to_string(seq2)}));
    // A lost server is skipped.
    (void)g.record(102);
    BOOST_TEST(g.admin({{"Op", "DeclareLost"}, {"Server", s7}}).first == 200U);
    BOOST_TEST(ec2::run_fleet_pass(g.servers, g.catalog, g.signer, nullptr)._signed == 0U);
}

BOOST_AUTO_TEST_CASE(the_server_group_and_key_table_live_in_their_kinds) {
    // A key table command sent to the server group (or the reverse)
    // reaches no part.
    ec2::local_data_group servers{ec2::group_kind::server};
    ec2::local_data_group catalog{ec2::group_kind::catalog};
    BOOST_TEST(!ec2::propose_key_table(servers, ec2::use_signing_key_command{._key_id = 1}));
    BOOST_TEST(!ec2::server_group_proposer(catalog)(
        s7, ec2::encode_command(ec2::register_server_command{._server_id = s7})));
    BOOST_TEST((ec2::propose_key_table(catalog, ec2::use_signing_key_command{._key_id = 1}) ==
                ec2::key_table_status::unknown_key));
}

#if defined(KYTHIRA_SOFTHSM2_LIBRARY) && defined(KYTHIRA_SOFTHSM2_UTIL)

namespace {

namespace p11 = kythira::pkcs11;

struct softhsm_token {
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("ec2-softhsm-" + std::to_string(::getpid()));

    softhsm_token() {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir / "tokens");
        const auto conf = dir / "softhsm2.conf";
        std::ofstream(conf) << "directories.tokendir = " << (dir / "tokens").string() << "\n"
                            << "objectstore.backend = file\nlog.level = ERROR\n";
        ::setenv("SOFTHSM2_CONF", conf.c_str(), 1);  // NOLINT(concurrency-mt-unsafe)
        const std::string init = std::string(KYTHIRA_SOFTHSM2_UTIL) +
                                 " --init-token --free --label ec2 --so-pin 5678 --pin 1234"
                                 " > /dev/null";
        BOOST_REQUIRE(std::system(init.c_str()) == 0);  // NOLINT(concurrency-mt-unsafe)
    }
    softhsm_token(const softhsm_token&) = delete;
    auto operator=(const softhsm_token&) -> softhsm_token& = delete;
    softhsm_token(softhsm_token&&) = delete;
    auto operator=(softhsm_token&&) -> softhsm_token& = delete;
    ~softhsm_token() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    [[nodiscard]] static auto uri() -> std::string {
        return std::string("pkcs11:token=ec2?module-path=") + KYTHIRA_SOFTHSM2_LIBRARY +
               "&pin-value=1234";
    }

    /// A new Ed25519 key labelled `label`; its public half in hex.
    [[nodiscard]] static auto generate(const std::string& label, std::uint8_t id) -> std::string {
        auto s = p11::module::load(KYTHIRA_SOFTHSM2_LIBRARY).open(p11::uri::parse(uri()));
        const std::array<std::uint8_t, 1> ids{id};
        const auto [pub, priv] = s.generate_ed25519_key_pair(label, ids);
        const auto point = s.ed25519_public_key(pub);
        BOOST_REQUIRE(point.size() == 32U);
        std::vector<std::byte> bytes;
        for (const auto b : point) {
            bytes.push_back(static_cast<std::byte>(b));
        }
        return ec2::admin_detail::hex(bytes);
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(an_hsm_key_signs_through_pkcs11) {
    const softhsm_token token;
    const auto pub = softhsm_token::generate("controller-1", 1);
    ec2::pkcs11_ed25519_signer hsm(softhsm_token::uri());
    groups g;
    g.signer = &hsm;
    BOOST_TEST(g.admin(register_7()).first == 200U);
    BOOST_TEST(g.admin({{"Op", "AddSigningKey"},
                        {"KeyId", 1},
                        {"PublicKey", pub},
                        {"Ref", "controller-1"},
                        {"Backend", "hsm"}})
                   .first == 200U);
    // UseSigningKey signs a probe through the token and checks it.
    BOOST_TEST(g.admin({{"Op", "UseSigningKey"}, {"KeyId", 1}}).first == 200U);
    const auto seq = g.record(100);
    BOOST_TEST(ec2::run_fleet_pass(g.servers, g.catalog, &hsm, nullptr)._signed == 1U);
    BOOST_TEST(!ec2::server_group_reader(g.servers)(s7)->_commands.at(seq)._envelope.empty());

    // A key under another label, or of another backend, does not sign.
    auto key = *ec2::signing_key_of(g.catalog);
    const std::array<std::byte, 3> msg{std::byte{1}, std::byte{2}, std::byte{3}};
    BOOST_TEST(ec2::checked_sign(hsm, key, msg).has_value());
    key._ref = "controller-9";
    BOOST_TEST(!hsm.sign(key, msg).has_value());
    key._ref = "controller-1";
    key._backend = ec2::key_backend::kms;
    BOOST_TEST(!hsm.sign(key, msg).has_value());
    // A key whose table entry carries another public key fails the check.
    key._backend = ec2::key_backend::hsm;
    key._public = ec2::test::fixed<32>(ec2::test::rfc_test2_public);
    BOOST_TEST(!ec2::checked_sign(hsm, key, msg).has_value());
}

BOOST_AUTO_TEST_CASE(a_signer_uri_needs_a_module_path) {
    BOOST_CHECK_THROW(ec2::pkcs11_ed25519_signer("pkcs11:token=ec2"), p11::error);
    BOOST_CHECK_THROW(ec2::pkcs11_ed25519_signer("not a uri"), p11::uri_error);
}

#endif

// ---- the storage policy (antikythera cardless-host-option task 8) ---------

BOOST_AUTO_TEST_CASE(the_storage_policy_is_set_and_audited_through_the_admin_api) {
    groups g;
    BOOST_TEST(g.admin(register_7()).first == 200U);
    auto [dst, d] = g.admin({{"Op", "DescribeStoragePolicy"}});
    BOOST_TEST(dst == 200U);
    BOOST_TEST(!d.at("Set").as_bool());
    BOOST_TEST(!d.at("AcceptDirectDrives").as_bool());
    BOOST_TEST(!d.at("AcceptHostStorageVm").as_bool());
    BOOST_TEST(d.at("Buildable").at("DirectDrives").as_bool() == ec2::k_built_direct_drives);

    // The leader's first settle commits the profile's switches.
    ec2::ec2_profile profile;
    profile._accept_host_storage_vm = ec2::k_built_host_storage_vm;
    BOOST_TEST(ec2::settle_storage_policy(g.servers, profile, 900));
    BOOST_TEST(ec2::settle_storage_policy(g.servers, profile, 900));
    auto policy = ec2::storage_policy_of(g.servers);
    BOOST_TEST(policy.first._set);
    BOOST_TEST(policy.first._accept_host_storage_vm == ec2::k_built_host_storage_vm);
    BOOST_REQUIRE(policy.second.size() == 1U);
    BOOST_TEST(policy.second[0]._origin == "profile");

    // A setting left out keeps its value; the caller and reason are kept.
    const ec2::admin_context ctx{._servers = &g.servers,
                                 ._catalog = &g.catalog,
                                 ._now_ms = [] { return std::int64_t{2000}; },
                                 ._client = "spiffe://ops/alice"};
    const auto set = [&](const json::object& o) {
        const auto a = ec2::serve_admin(ctx, json::serialize(o));
        BOOST_TEST_INFO(a._body);
        return std::pair{a._status, json::parse(a._body).as_object()};
    };
    auto [sst, s] = set(
        {{"Op", "SetStoragePolicy"}, {"AcceptDirectDrives", false}, {"Reason", "rack 4 review"}});
    BOOST_TEST(sst == 200U);
    BOOST_TEST(s.at("AcceptHostStorageVm").as_bool() == ec2::k_built_host_storage_vm);

    auto [bst, b] = set({{"Op", "SetStoragePolicy"}, {"AcceptDirectDrives", true}});
    if (ec2::k_built_direct_drives) {
        BOOST_TEST(bst == 200U);
    } else {
        // Pinned off by the build, naming the option.
        BOOST_TEST(bst == 400U);
        BOOST_TEST(b.at("Error").as_string() == "NotBuilt");
        BOOST_TEST(
            std::string(b.at("Message").as_string()).find("CONFIG_ANTIKYTHERA_DIRECT_DRIVES") !=
            std::string::npos);
    }
    BOOST_TEST(set({{"Op", "SetStoragePolicy"}, {"AcceptDirectDrives", "yes"}}).first == 400U);

    auto [cst, c] = g.admin({{"Op", "DescribeStoragePolicy"}});
    BOOST_TEST(cst == 200U);
    const auto& changes = c.at("Changes").as_array();
    BOOST_REQUIRE(!changes.empty());
    BOOST_TEST(changes[0].at("Origin").as_string() == "profile");
    if (ec2::k_built_direct_drives) {
        BOOST_REQUIRE(changes.size() == 2U);
        BOOST_TEST(changes[1].at("Origin").as_string() == "spiffe://ops/alice");
        BOOST_TEST(changes[1].at("AtMs").to_number<std::int64_t>() == 2000);
        BOOST_TEST(changes[1].at("To").at("AcceptDirectDrives").as_bool());
    }

    auto [dsst, ds] = g.admin({{"Op", "DescribeServers"}});
    BOOST_TEST(dsst == 200U);
    BOOST_TEST(ds.at("Servers").as_array()[0].at("Admission").as_string() == "pending");
}

// az-cold-start task 12b: recovery mode's start-up evidence. A server the
// group does not know gives none (linked); one registered but never
// connected is not linked; a connected one is, until it has not been seen
// for the silence window, as after a power loss the records still say.
BOOST_AUTO_TEST_CASE(server_linked_reads_the_records_as_a_cold_start_needs) {
    groups g;
    BOOST_TEST(ec2::server_linked(g.servers, s7, 1'000, 60'000));
    auto [st, _] = g.admin(register_7());
    BOOST_REQUIRE(st == 200U);
    BOOST_TEST(!ec2::server_linked(g.servers, s7, 1'000, 60'000));
    BOOST_REQUIRE(ec2::server_group_proposer(g.servers)(
        s7, ec2::encode_command(
                ec2::link_up_command{._server_id = s7, ._boot_id = 1, ._now_ms = 1'000})));
    BOOST_TEST(ec2::server_linked(g.servers, s7, 30'000, 60'000));
    BOOST_TEST(!ec2::server_linked(g.servers, s7, 3'600'000, 60'000));
    BOOST_TEST(ec2::server_linked(g.servers, 9, 3'600'000, 60'000));
}
