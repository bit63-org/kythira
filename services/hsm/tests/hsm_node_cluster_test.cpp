// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Three hsm_node processes (.kiro/specs/virtual-hsm/ task 11, requirements
// 2.1 and 13.5): the stand-alone daemon, mutual TLS everywhere, an operator
// who initializes, unseals and rekeys over the HTTPS API, and an
// application on the PKCS#11 wire protocol. The scenarios are
// hsm_test_cluster.hpp's, which the docker-chaos scenario runs too:
//
//   * kills during key generation: two clients generate token key pairs
//     through the followers while the token group's leader is SIGKILLed
//     and started again. Afterwards every replica lists the same keys,
//     every generation that answered CKR_OK is among them, every key is a
//     whole pair, and every pair signs on one node and verifies on another.
//
//   * kills during rekey: a rekey is sent to a follower and the catalog's
//     leader is SIGKILLed as it runs, at a different moment each round.
//     The follower's answer carries the new shares whether or not the
//     commit was certain; once the cluster settles every node agrees on one
//     generation, the shares of that generation unseal every node, and
//     every key still works.
//
//   * no plaintext on disk (requirement 13.4): keys imported with known
//     values and used on every member, the PINs, and the operator's shares
//     of two master keys are searched for in every file of every member's
//     data directory (RocksDB, the Raft logs, snapshots) after a clean
//     stop. hsm_key_store_test scans the engine and checkpoints in memory;
//     this is the same check over what the daemon really writes.
//
//   * independent layers (.kiro/specs/hsm-independent-layers/ task 1):
//     member 3 runs KYTHIRA_HSM_ROLES=store. It is a voter of every group
//     but refuses init, unseal and the share routes, opens no client
//     listener, and with member 1 killed it still carries the quorum that
//     commits new keys. A fourth process runs KYTHIRA_HSM_ROLES=endpoint in
//     front of members 1 and 2: the application's TLS session passes
//     through it to a crypto member, and with member 1 gone the relay
//     places connections on member 2.
//
//   * a crypto node without store (task 1): beside the same members, a
//     fourth process runs KYTHIRA_HSM_ROLES=crypto. It joins no group and
//     reads, barriers and proposes through the members' store API (they
//     list it in KYTHIRA_HSM_STORE_CLIENTS). The operator unseals it with
//     the cluster's shares, the application makes and uses keys on it that
//     every member then holds, a seal committed on a member seals it while
//     idle, and with the store-only member killed it still serves.
//
//   * a store move (task 6): member 3's replica of every group moves to a
//     store-only node that joins as a learner (POST
//     /v1/store-members/move), member 3 carries on as a crypto-only node,
//     and the move is reversed onto a fresh replica of member 3, while
//     keys made before, between and after keep working everywhere.
//
// (Node unseal staying sealed with only k - 1 reachable members is
// hsm_node_unseal_test's.)

#define BOOST_TEST_MODULE hsm_node_cluster_test
#include "hsm_process_cluster.hpp"
#include "hsm_role_scan.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace hsm = kythira::hsm;
namespace fs = std::filesystem;
using namespace std::chrono_literals;
using kythira::hsm::test::process_cluster;
using kythira::hsm::test::slurp;

namespace {

/// Members 1 and 2 run every layer, member 3 only the store.
struct store_member_cluster : process_cluster {
    store_member_cluster() : process_cluster({"", "", "store"}) {}
};

/// Three co-located members and a fourth, store-only node planned in the
/// address book but not started.
struct planned_store_cluster : process_cluster {
    planned_store_cluster() : process_cluster({"", "", ""}, 0, true, 1) {}
};

/// Local group `group`'s voters as member `at` has them.
auto voters_of(const process_cluster& cl, std::size_t at, std::uint64_t group)
    -> std::set<std::string> {
    std::set<std::string> out;
    const auto r = cl.admin(at, "GET", "/v1/store-members");
    if (!r || r->status != 200 || !r->body.is_object()) {
        return out;
    }
    for (const auto& g : r->obj().at("groups").as_array()) {
        const auto& o = g.as_object();
        if (o.at("group").to_number<std::uint64_t>() != group) {
            continue;
        }
        for (const auto& v : o.at("voters").as_array()) {
            out.emplace(v.as_string());
        }
    }
    return out;
}

/// POST /v1/store-members/move through member `at`, retried while it
/// answers 503 (it carries on from where it stopped).
auto move_store(const process_cluster& cl, std::size_t at, const std::string& from,
                const std::string& to) -> bool {
    return hsm::test::eventually(
        [&] {
            const auto r = cl.admin(at, "POST", "/v1/store-members/move",
                                    R"({"from":")" + from + R"(","to":")" + to + "\"}",
                                    std::chrono::seconds{150});
            if (r && r->status != 200) {
                BOOST_TEST_MESSAGE("move " << from << " -> " << to << ": " << r->status << " "
                                           << boost::json::serialize(r->body));
            }
            return r && r->status == 200 && r->flag("complete");
        },
        std::chrono::seconds{300});
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(the_token_leader_killed_during_key_generation, process_cluster) {
    hsm::test::keygen_under_leader_kill(*this);
}

BOOST_FIXTURE_TEST_CASE(the_catalog_leader_killed_during_rekey, process_cluster) {
    hsm::test::rekey_under_leader_kill(*this, {0ms, 15ms, 40ms, 120ms});
}

BOOST_FIXTURE_TEST_CASE(no_secret_reaches_a_data_directory, process_cluster) {
    namespace t = hsm::test;
    // Requirement 12.2: every member says at startup what it is.
    for (std::size_t i = 0; i < 3; ++i) {
        const auto log = slurp(data_dir(i).parent_path() / "node.log");
        BOOST_TEST(log.find("software HSM: keys are in this host's memory while in use") !=
                       std::string::npos,
                   "member " << i + 1);
    }
    std::random_device rd;
    const auto random_bytes = [&](std::size_t n) {
        std::vector<std::uint8_t> out(n);
        for (auto& b : out) {
            b = static_cast<std::uint8_t>(rd());
        }
        return out;
    };
    const auto aes_value = random_bytes(32);
    const auto hmac_value = random_bytes(48);

    // Two token keys with known values, created on member 1.
    {
        auto u = t::user_session::open(*this, 0);
        BOOST_REQUIRE(u.has_value());
        hsm::attribute_map aes;
        aes.set_ulong(CKA_CLASS, CKO_SECRET_KEY);
        aes.set_ulong(CKA_KEY_TYPE, CKK_AES);
        aes.set_bool(CKA_TOKEN, true);
        aes.set_bool(CKA_SENSITIVE, true);
        aes.set_bool(CKA_ENCRYPT, true);
        aes.set_bool(CKA_DECRYPT, true);
        aes.set_bytes(CKA_ID, std::vector<std::uint8_t>{'a', 'e', 's'});
        aes.set_bytes(CKA_VALUE, aes_value);
        BOOST_REQUIRE(u->c->create_object(u->s, aes).has_value());
        hsm::attribute_map mac;
        mac.set_ulong(CKA_CLASS, CKO_SECRET_KEY);
        mac.set_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET);
        mac.set_bool(CKA_TOKEN, true);
        mac.set_bool(CKA_SENSITIVE, true);
        mac.set_bool(CKA_SIGN, true);
        mac.set_bool(CKA_VERIFY, true);
        mac.set_bytes(CKA_ID, std::vector<std::uint8_t>{'m', 'a', 'c'});
        mac.set_bytes(CKA_VALUE, hmac_value);
        BOOST_REQUIRE(u->c->create_object(u->s, mac).has_value());
    }

    // Each used on every member, so every replica opens them.
    for (std::size_t i = 0; i < size(); ++i) {
        auto u = t::user_session::open(*this, i);
        BOOST_REQUIRE(u.has_value());
        hsm::attribute_map find;
        find.set_ulong(CKA_CLASS, CKO_SECRET_KEY);
        BOOST_REQUIRE(u->c->find_objects_init(u->s, find).has_value());
        const auto found = u->c->find_objects(u->s, 16);
        (void)u->c->find_objects_final(u->s);
        BOOST_REQUIRE(found.has_value());
        BOOST_REQUIRE(found->size() == 2U);
        for (const auto h : *found) {
            const std::array<CK_ATTRIBUTE_TYPE, 1> types{CKA_KEY_TYPE};
            const auto attrs = u->c->get_attribute_value(u->s, h, types);
            BOOST_REQUIRE(attrs.has_value());
            const bool is_aes = attrs->front().value && attrs->front().value->front() == CKK_AES;
            const std::vector<std::uint8_t> data{'s', 'c', 'a', 'n'};
            if (is_aes) {
                std::vector<std::uint8_t> iv(16, 0x42);
                const CK_MECHANISM cbc{CKM_AES_CBC_PAD, iv.data(), iv.size()};
                BOOST_REQUIRE(u->c->encrypt_init(u->s, cbc, h).has_value());
                BOOST_TEST(u->c->encrypt(u->s, data).has_value());
            } else {
                const CK_MECHANISM hmac{CKM_SHA256_HMAC, nullptr, 0};
                BOOST_REQUIRE(u->c->sign_init(u->s, hmac, h).has_value());
                BOOST_TEST(u->c->sign(u->s, data).has_value());
            }
        }
    }

    // A rekey, so two master keys' shares have existed.
    auto old_shares = current;
    const auto r = admin(1, "POST", "/v1/rekey", "{}");
    BOOST_REQUIRE((r && r->status == 200));
    current = *t::shares_of(*r);
    for (std::size_t i = 0; i < size(); ++i) {
        BOOST_REQUIRE(unseal(i, current));
    }

    std::vector<std::pair<std::string, std::vector<std::uint8_t>>> secrets{
        {"the AES key's value", aes_value},
        {"the HMAC key's value", hmac_value},
        {"the user PIN", {t::k_cluster_user_pin.begin(), t::k_cluster_user_pin.end()}},
        {"the SO PIN", {t::k_cluster_so_pin.begin(), t::k_cluster_so_pin.end()}},
    };
    for (const auto* set : {&old_shares, &current}) {
        for (const auto& share : set->shares) {
            secrets.emplace_back("share " + share.substr(0, 12) + "...",
                                 std::vector<std::uint8_t>(share.begin(), share.end()));
        }
    }

    stop_all();
    // A control: the token's label is stored in the clear, so the scan must
    // find it, or it is reading nothing the members wrote.
    const std::string control = "alpha";
    bool control_found = false;
    std::size_t files = 0;
    std::uintmax_t bytes = 0;
    for (std::size_t i = 0; i < size(); ++i) {
        for (const auto& e : fs::recursive_directory_iterator(data_dir(i))) {
            if (!e.is_regular_file()) {
                continue;
            }
            std::ifstream in(e.path(), std::ios::binary);
            const std::vector<std::uint8_t> content((std::istreambuf_iterator<char>(in)),
                                                    std::istreambuf_iterator<char>());
            ++files;
            bytes += content.size();
            control_found =
                control_found || std::search(content.begin(), content.end(), control.begin(),
                                             control.end()) != content.end();
            for (const auto& [what, needle] : secrets) {
                const bool hit = std::search(content.begin(), content.end(), needle.begin(),
                                             needle.end()) != content.end();
                BOOST_TEST(!hit, what << " is in " << e.path().string());
            }
        }
    }
    BOOST_TEST_MESSAGE("scanned " << files << " files, " << bytes << " bytes");
    // The scan saw the members' RocksDB files and Raft logs, not an empty tree.
    BOOST_TEST(files >= 3U * 4U);
    BOOST_TEST(control_found, "the token label, stored in the clear, is found");
}

BOOST_FIXTURE_TEST_CASE(a_store_only_member_and_an_endpoint, store_member_cluster) {
    namespace t = hsm::test;
    // Member 3 joined every group and was initialized with the others, but
    // nothing puts a master key in its memory.
    const auto s3 = status(2);
    BOOST_REQUIRE(s3.has_value());
    BOOST_TEST(s3->flag("sealed"));
    for (const auto& [method, target, body] :
         std::vector<std::tuple<std::string, std::string, std::string>>{
             {"POST", "/v1/unseal", R"({"share":")" + current.shares.front() + "\"}"},
             {"POST", "/v1/rekey", "{}"},
             {"POST", "/v1/init", R"({"mode":"operator","k":2,"n":3})"}}) {
        const auto r = admin(2, method, target, body);
        BOOST_REQUIRE_MESSAGE(r.has_value(), target);
        BOOST_TEST(r->status == 409U, target);
        BOOST_TEST(boost::json::serialize(r->body).find("no_crypto_role") != std::string::npos,
                   target);
    }
    BOOST_TEST(status(2)->flag("sealed"));
    BOOST_TEST(client(2) == nullptr, "a store-only member opens no client listener");
    const auto log3 = slurp(data_dir(2).parent_path() / "node.log");
    BOOST_TEST(log3.find("roles=store") != std::string::npos);
    BOOST_TEST(log3.find("never unsealed") != std::string::npos);

    // It replicates the catalog like any member.
    const auto tokens = admin(2, "GET", "/v1/tokens");
    BOOST_REQUIRE((tokens && tokens->status == 200));
    BOOST_TEST(tokens->obj().at("tokens").as_array().size() == 1U);

    std::set<std::string> confirmed;
    {
        auto u = t::user_session::open(*this, 0);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(7, 0)) == CKR_OK);
        confirmed.insert(t::cluster_key_id(7, 0));
    }

    // With member 1 gone, member 2 and the store-only member 3 are the
    // quorum: keys are still made, and kept.
    kill(0);
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto u = t::user_session::open(*this, 1);
            return u && u->generate(t::cluster_key_id(7, 1)) == CKR_OK;
        },
        std::chrono::seconds{90}));
    confirmed.insert(t::cluster_key_id(7, 1));

    // The endpoint relays to members 1 and 2; member 1 refuses, so the
    // application's session lands on member 2 through it.
    const auto relay = start_endpoint({0, 1});
    BOOST_REQUIRE(
        t::eventually([&] { return endpoint_log().find(" ready: ") != std::string::npos; },
                      std::chrono::seconds{60}));
    BOOST_TEST(endpoint_log().find("roles=endpoint") != std::string::npos);
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto u = t::user_session::open(*this, relay);
            if (!u || u->generate(t::cluster_key_id(7, 2)) != CKR_OK) {
                return false;
            }
            const auto pubs = u->by_id(CKO_PUBLIC_KEY);
            return pubs && pubs->size() >= 3U;
        },
        std::chrono::seconds{60}));
    confirmed.insert(t::cluster_key_id(7, 2));

    // Member 1 comes back sealed. It accepts connections, but the relay's
    // health check asks whether it is unsealed, so every new session
    // still lands on member 2 (a session on a sealed node fails its
    // login), until member 1 is unsealed.
    start(0);
    BOOST_REQUIRE(t::eventually([&] { return status(0).has_value(); }, std::chrono::seconds{90}));
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto c = client(0);
            return c != nullptr;
        },
        std::chrono::seconds{60}));
    std::this_thread::sleep_for(3s);  // past the relay's next checks (every second)
    for (int i = 0; i < 6; ++i) {
        BOOST_TEST(t::user_session::open(*this, relay).has_value(),
                   "session " << i << " through the relay reached an unsealed node");
    }
    BOOST_REQUIRE(unseal(0, current, std::chrono::seconds{90}));
    t::check_keys(*this, confirmed);
    // Task 7: the store-only member and the endpoint, scanned by role.
    auto needles = t::cluster_needles({current});
    needles.push_back(t::import_known_key(*this, 1));
    t::scan_by_role(*this, needles);
}

BOOST_FIXTURE_TEST_CASE(a_crypto_node_without_store, store_member_cluster) {
    namespace t = hsm::test;
    const auto crypto = start_crypto();  // the fourth process
    BOOST_REQUIRE(t::eventually([&] { return extra_log().find(" ready: ") != std::string::npos; },
                                std::chrono::seconds{60}));
    BOOST_TEST(extra_log().find("roles=crypto") != std::string::npos);
    // It reads the catalog through the store members and starts sealed,
    // like any crypto node; the operator unseals it with the same shares.
    const auto s = status(crypto);
    BOOST_REQUIRE(s.has_value());
    BOOST_TEST(s->flag("sealed"));
    BOOST_TEST(!s->flag("catalog_leader"));
    BOOST_REQUIRE(unseal(crypto, current));

    // A key made on the crypto node is in every member's store, and a key
    // made on a member signs on the crypto node.
    std::set<std::string> confirmed;
    std::vector<std::uint8_t> data{'s', 'p', 'l', 'i', 't'};
    {
        auto u = t::user_session::open(*this, crypto);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(8, 0)) == CKR_OK);
        confirmed.insert(t::cluster_key_id(8, 0));
    }
    {
        auto u = t::user_session::open(*this, 0);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(8, 1)) == CKR_OK);
        confirmed.insert(t::cluster_key_id(8, 1));
    }
    t::check_keys(*this, confirmed);
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto u = t::user_session::open(*this, crypto);
            if (!u) {
                return false;
            }
            const auto priv = u->by_id(CKO_PRIVATE_KEY);
            const auto pub = u->by_id(CKO_PUBLIC_KEY);
            if (!priv || !pub || !priv->contains(t::cluster_key_id(8, 1))) {
                return false;
            }
            const auto sig = u->sign(priv->at(t::cluster_key_id(8, 1)), data);
            return sig && u->verify(pub->at(t::cluster_key_id(8, 1)), data, *sig) == CKR_OK;
        },
        std::chrono::seconds{60}));

    // The store-only member is a voter, not a crypto dependency: with it
    // killed, members 1 and 2 still commit what the crypto node proposes.
    kill(2);
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto u = t::user_session::open(*this, crypto);
            return u && u->generate(t::cluster_key_id(8, 2)) == CKR_OK;
        },
        std::chrono::seconds{90}));
    confirmed.insert(t::cluster_key_id(8, 2));
    start(2);

    // A seal committed on a member reaches the idle crypto node through
    // its watch: it drops its keys without a call being made to it.
    const auto sealed = admin(0, "POST", "/v1/seal");
    BOOST_REQUIRE((sealed && sealed->status == 200));
    BOOST_TEST(t::eventually(
        [&] {
            const auto st = status(crypto);
            return st && st->flag("sealed");
        },
        std::chrono::seconds{30}));
    for (std::size_t i = 0; i < 2; ++i) {
        BOOST_REQUIRE(unseal(i, current, std::chrono::seconds{90}));
    }
    BOOST_REQUIRE(unseal(crypto, current, std::chrono::seconds{90}));
    t::check_keys(*this, confirmed);
}

// hsm-independent-layers task 6 (Requirements 9.1 and 9.3): member 3's
// replica of every group moves to a store-only node that joins the running
// HSM as a learner (POST /v1/store-members/move: learner, promote,
// leadership handover, removal, each on the group's leader), member 3
// carries on as a crypto-only node over the store API, and the move is
// reversed onto a fresh replica of member 3. Keys made before, between and
// after keep working everywhere; a token made after the move is placed on
// the nodes that hold the store then; a restarted joiner keeps its vote.
BOOST_FIXTURE_TEST_CASE(the_store_moves_to_a_new_node_and_back, planned_store_cluster) {
    namespace t = hsm::test;
    const std::size_t joiner = 3;  // node 4, store only
    const std::set<std::string> founders{"1", "2", "3"};
    const std::set<std::string> moved{"1", "2", "4"};
    std::set<std::string> confirmed;
    {
        auto u = t::user_session::open(*this, 0);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(10, 0)) == CKR_OK);
        confirmed.insert(t::cluster_key_id(10, 0));
    }
    BOOST_TEST(voters_of(*this, 0, 0) == founders);

    start(joiner);
    BOOST_REQUIRE(t::eventually([&] { return ready(joiner); }, std::chrono::seconds{60}));
    BOOST_TEST(log(joiner).find("roles=store") != std::string::npos);
    BOOST_TEST(voters_of(*this, 0, 0) == founders, "joining makes no node a voter");

    BOOST_REQUIRE(move_store(*this, 0, "3", "4"));
    for (const std::uint64_t g : {0U, 1U}) {
        BOOST_TEST(t::eventually([&] { return voters_of(*this, 1, g) == moved; },
                                 std::chrono::seconds{30}),
                   "group " << g << " is on nodes 1, 2 and 4");
    }
    BOOST_TEST(status(joiner)->flag("sealed"), "the store-only joiner is never unsealed");

    // Member 3 holds no replica now: it carries on as a crypto node over
    // the store API.
    stop(2);
    set_roles(2, "crypto");
    start(2);
    BOOST_REQUIRE(t::eventually([&] { return ready(2); }, std::chrono::seconds{60}));
    BOOST_REQUIRE(unseal(2, current, std::chrono::seconds{90}));

    // Nodes 2 and 4 are a quorum without node 1.
    kill(0);
    BOOST_REQUIRE(t::eventually(
        [&] {
            auto u = t::user_session::open(*this, 1);
            return u && u->generate(t::cluster_key_id(10, 1)) == CKR_OK;
        },
        std::chrono::seconds{90}));
    confirmed.insert(t::cluster_key_id(10, 1));
    start(0);
    BOOST_REQUIRE(unseal(0, current, std::chrono::seconds{90}));

    // A token made now is placed on the nodes that hold the store now.
    BOOST_REQUIRE(t::eventually(
        [&] {
            const auto r = admin(0, "POST", "/v1/tokens", R"({"id":2,"label":"after-move"})");
            return r && (r->status == 200 || r->status == 201);
        },
        std::chrono::seconds{60}));
    BOOST_TEST(
        t::eventually([&] { return voters_of(*this, 0, 2) == moved; }, std::chrono::seconds{30}));

    // The joiner, restarted, is a voter from its own log.
    stop(joiner);
    start(joiner);
    BOOST_REQUIRE(t::eventually([&] { return ready(joiner); }, std::chrono::seconds{60}));
    BOOST_TEST(t::eventually([&] { return voters_of(*this, joiner, 0) == moved; },
                             std::chrono::seconds{60}));
    {
        auto u = t::user_session::open(*this, 2);  // the crypto-only node
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(t::cluster_key_id(10, 2)) == CKR_OK);
        confirmed.insert(t::cluster_key_id(10, 2));
    }
    t::check_keys(*this, confirmed);

    // And back: member 3 folds back to every layer on a fresh replica,
    // joining as a learner, and node 4's replicas move to it.
    stop(2);
    wipe(2);
    set_roles(2, "");
    set_voters({0, 1, joiner});
    start(2);
    BOOST_REQUIRE(t::eventually([&] { return ready(2); }, std::chrono::seconds{60}));
    // Asked of member 3 itself: it is in no group's configuration yet and
    // knows no leader, so it finds one among the voters it started with.
    BOOST_REQUIRE(move_store(*this, 2, "4", "3"));
    for (const std::uint64_t g : {0U, 1U, 2U}) {
        BOOST_TEST(t::eventually([&] { return voters_of(*this, 0, g) == founders; },
                                 std::chrono::seconds{30}),
                   "group " << g << " is back on nodes 1, 2 and 3");
    }
    BOOST_REQUIRE(unseal(2, current, std::chrono::seconds{90}));
    stop(joiner);
    t::check_keys(*this, confirmed);
    // Task 7: node 4 held every replica for a while; nothing it kept, and
    // nothing any member kept, opens a key.
    auto needles = t::cluster_needles({current});
    needles.push_back(t::import_known_key(*this, 0));
    t::scan_by_role(*this, needles);
}
