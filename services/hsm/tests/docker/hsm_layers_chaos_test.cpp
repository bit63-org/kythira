// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The HSM's layers split apart and folded back in containers, under faults
// (.kiro/specs/hsm-independent-layers/ task 6, Requirement 10.3).
// services/hsm/docker/hsm-layers-compose.yml holds nine hsm_node
// containers addressed by service name; this test takes them along the
// whole migration path, as hsm_layer_migration_test does with processes:
//
//   out: the store of each founder (hsm-1 .. hsm-3) onto a store-only node
//        (hsm-4 .. hsm-6), the founders carrying on crypto-only; crypto
//        onto hsm-7 and hsm-8 (admitted, unsealed); each founder removed
//        from crypto with a rekey and stopped; an endpoint (hsm-9) put in
//        front of hsm-7 and hsm-8;
//   back: the endpoint taken away; each founder back as crypto-only and
//        admitted; hsm-7 and hsm-8 removed with rekeys; each founder's
//        store moved back onto it, co-located again on a fresh volume, and
//        the store-only node stopped.
//
// Along the way every layer is SIGKILLed once each way and started again
// (a store-only node, a crypto-only node, the endpoint, a co-located
// founder), and the operator seals the HSM once each way and unseals
// every crypto node. After every step a key pair is made (through the
// endpoint while it runs) and every running crypto node must list every
// pair acknowledged so far, whole, each signing there and verifying on
// another (hsm_test_cluster.hpp's check_keys); the crypto member list must
// name only nodes with the crypto role.
//
// Not registered in CTest: it needs Docker or rootless Podman and runs
// through the docker-hsm-layers-tests target.

#define BOOST_TEST_MODULE hsm_layers_chaos_test
#include "hsm_test_cluster.hpp"
#include "hsm_test_pki.hpp"
#include "os_faults.hpp"
#include "test_ports.hpp"

#include <boost/json.hpp>
#include <boost/test/results_collector.hpp>
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace hsm = kythira::hsm;
namespace t = kythira::hsm::test;
namespace os = docker_chaos::os;
namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

constexpr std::size_t k_nodes = 9;
constexpr std::size_t k_founders = 3;
constexpr std::size_t k_crypto_a = 6;  // hsm-7
constexpr std::size_t k_crypto_b = 7;  // hsm-8
constexpr std::size_t k_relay = 8;     // hsm-9
constexpr const char* k_project = "kythira-hsm-layers";

auto compose_file() -> std::string {
    const char* env = std::getenv("KYTHIRA_HSM_LAYERS_COMPOSE_FILE");
    if (env != nullptr && *env != 0) {
        return env;
    }
    return "services/hsm/docker/hsm-layers-compose.yml";
}

auto compose_cmd(std::initializer_list<std::string> args) -> std::vector<std::string> {
    auto cmd = os::compose_prefix();
    cmd.insert(cmd.end(), {"-f", compose_file()});
    cmd.insert(cmd.end(), args);
    return cmd;
}

auto service(std::size_t i) -> std::string {
    return "hsm-" + std::to_string(i + 1);
}
auto container(std::size_t i) -> std::string {
    return "kythira-hsm-layers-" + std::to_string(i + 1);
}

/// A node's identity: a member's for hsm-1 .. hsm-6 (the store-capable
/// nodes), a store client's for the crypto-only nodes, the endpoint's.
auto identity_of(std::size_t i) -> std::string {
    if (i < 6) {
        return t::member_identity(i);
    }
    if (i == k_relay) {
        return "spiffe://hsm/endpoint-9";
    }
    return "spiffe://hsm/crypto-" + std::to_string(i + 1);
}

struct pki_holder {
    t::test_pki pki;
};

/// The nine containers, each with the roles the path gives it.
class layers_cluster : private pki_holder, public t::cluster_driver {
public:
    layers_cluster() : cluster_driver(pki) {
        for (std::size_t i = 0; i < k_nodes; ++i) {
            (void)pki.issue(
                "node-" + std::to_string(i + 1),
                "DNS:" + service(i) + ",DNS:localhost,IP:127.0.0.1,URI:" + identity_of(i));
        }
        _roles = {"", "", "", "store", "store", "store", "crypto", "crypto", "endpoint"};
        _voters = {0, 1, 2};
        const auto base = kythira::testing::free_port_block(2 * k_nodes);
        for (std::size_t i = 0; i < k_nodes; ++i) {
            _api.at(i) = static_cast<std::uint16_t>(base + i);
            _clients.at(i) = static_cast<std::uint16_t>(base + k_nodes + i);
            ::setenv(std::format("KYTHIRA_HSM_LAYERS_API_{}", i + 1).c_str(),
                     std::to_string(_api.at(i)).c_str(), 1);
            ::setenv(std::format("KYTHIRA_HSM_LAYERS_CLIENTS_{}", i + 1).c_str(),
                     std::to_string(_clients.at(i)).c_str(), 1);
        }
        ::setenv("KYTHIRA_HSM_LAYERS_PKI_DIR", pki.dir().c_str(), 1);
        for (std::size_t i = 0; i < k_nodes; ++i) {
            write_env(i);  // compose reads every service's env file
        }
        open_up_pki();
        os::try_exec(os::real_exec, compose_cmd({"down", "-v", "--remove-orphans"}));
        for (std::size_t i = 0; i < k_founders; ++i) {
            start(i);
        }
        initialize(180s);
        const auto seeded = admin(0, "POST", "/v1/crypto-members/seed");
        BOOST_REQUIRE((seeded && seeded->status == 200));
    }

    layers_cluster(const layers_cluster&) = delete;
    auto operator=(const layers_cluster&) -> layers_cluster& = delete;
    layers_cluster(layers_cluster&&) = delete;
    auto operator=(layers_cluster&&) -> layers_cluster& = delete;

    ~layers_cluster() override {
        const auto id = boost::unit_test::framework::current_test_case().p_id;
        if (!boost::unit_test::results_collector.results(id).passed()) {
            for (std::size_t i = 0; i < k_nodes; ++i) {
                std::cerr << "── " << container(i) << " (" << roles_text(i) << ") ──\n"
                          << os::real_exec(os::docker_logs_cmd(container(i), 200)).out;
            }
            dump_network();
        }
        try {
            os::real_exec(compose_cmd({"down", "-v", "--remove-orphans"}));
        } catch (...) {
        }
    }

    /// After a failure: each running node's address, what every node's
    /// name resolves to inside every running node, and the first failed
    /// RPCs each node logged (the 200-line tails above are mostly retry
    /// noise from teardown). A move that never reaches a new store node
    /// (node 5 "catching up (0 of N)" under Podman, seen twice) needs
    /// these to tell a name that never resolved from one that resolved
    /// to the wrong place.
    void dump_network() const {
        std::vector<std::size_t> up;
        for (std::size_t i = 0; i < k_nodes; ++i) {
            const auto ip = os::real_exec(os::container_ip_cmd(container(i)));
            if (ip.code == 0) {
                up.push_back(i);
                std::cerr << "── " << service(i) << " is at " << ip.out;
            }
        }
        for (const auto from : up) {
            std::cerr << "── names as " << service(from) << " resolves them ──\n";
            for (const auto to : up) {
                const auto r = os::real_exec(
                    std::vector<std::string>{os::container_runtime(), "exec", container(from),
                                             "getent", "hosts", service(to)});
                std::cerr << service(to) << ": " << (r.out.empty() ? "(nothing)\n" : r.out);
            }
        }
        for (const auto i : up) {
            std::cerr << "── first failed RPCs of " << service(i) << " ──\n";
            const auto all = os::real_exec(os::container_logs_all_cmd(container(i))).out;
            std::size_t shown = 0;
            std::size_t at = 0;
            while (shown < 20 && at < all.size()) {
                auto end = all.find('\n', at);
                if (end == std::string::npos) {
                    end = all.size();
                }
                const std::string_view line(all.data() + at, end - at);
                if (line.find("RPC failed") != std::string_view::npos) {
                    std::cerr << line.substr(0, 240) << '\n';
                    ++shown;
                }
                at = end + 1;
            }
        }
    }

    [[nodiscard]] auto size() const -> std::size_t override { return k_nodes; }
    [[nodiscard]] auto api_url(std::size_t i) const -> std::string override {
        return "https://localhost:" + std::to_string(_api.at(i));
    }
    [[nodiscard]] auto client_at(std::size_t i) const -> endpoint override {
        return {"127.0.0.1", _clients.at(i)};
    }
    [[nodiscard]] auto running(std::size_t i) const -> bool override { return _up.at(i); }
    [[nodiscard]] auto crypto(std::size_t i) const -> bool override { return has(i, "crypto"); }
    [[nodiscard]] auto store(std::size_t i) const -> bool { return has(i, "store"); }

    /// (Re)creates node i's container from its current roles, keeping its
    /// volume, and waits until it says it is ready.
    void start(std::size_t i) override {
        write_env(i);
        BOOST_TEST_MESSAGE("start " << service(i) << " (" << roles_text(i) << ")");
        _ready_mark.at(i) = 0;  // a recreated container has a fresh log
        os::checked_exec(os::real_exec,
                         compose_cmd({"up", "-d", "--no-deps", "--force-recreate", service(i)}));
        _up.at(i) = true;
        wait_ready(i);
    }

    /// SIGKILLs node i and starts the same container again.
    void kill(std::size_t i) override {
        BOOST_TEST_MESSAGE("SIGKILL " << service(i));
        _ready_mark.at(i) = ready_lines(i);
        const auto r = os::real_exec(os::docker_kill_cmd(container(i)));
        BOOST_REQUIRE_MESSAGE(r.code == 0, container(i) << " was not running: " << r.out);
        _up.at(i) = false;
    }

    void restart_killed(std::size_t i) {
        BOOST_TEST_MESSAGE("start " << service(i) << " again");
        const auto r = os::real_exec(os::docker_start_cmd(container(i)));
        BOOST_REQUIRE_MESSAGE(r.code == 0, "start " << container(i) << " failed: " << r.out);
        _up.at(i) = true;
        wait_ready(i);
    }

    void stop(std::size_t i) {
        BOOST_TEST_MESSAGE("stop " << service(i));
        os::checked_exec(os::real_exec, compose_cmd({"stop", service(i)}));
        _up.at(i) = false;
    }

    /// Node i's container and volume removed: it starts on empty data.
    void wipe(std::size_t i) {
        BOOST_REQUIRE(!running(i));
        os::try_exec(os::real_exec, compose_cmd({"rm", "-f", "-s", service(i)}));
        os::try_exec(os::real_exec,
                     std::vector<std::string>{os::container_runtime(), "volume", "rm", "-f",
                                              std::string(k_project) + "_" + service(i) + "-data"});
    }

    void set_roles(std::size_t i, std::string roles) { _roles.at(i) = std::move(roles); }
    void set_voters(std::vector<std::size_t> v) { _voters = std::move(v); }
    [[nodiscard]] auto voters() const -> const std::vector<std::size_t>& { return _voters; }

private:
    [[nodiscard]] auto has(std::size_t i, std::string_view role) const -> bool {
        const auto& r = _roles.at(i);
        return r.empty() || r.find(role) != std::string::npos;
    }

    [[nodiscard]] auto roles_text(std::size_t i) const -> std::string {
        return _roles.at(i).empty() ? "all roles" : _roles.at(i);
    }

    /// uid 10001 reads the PKI in every container, which owns none of it
    /// under Docker or rootless Podman. Throwaway test keys.
    void open_up_pki() const {
        fs::permissions(pki.dir(), fs::perms::owner_all | fs::perms::group_read |
                                       fs::perms::group_exec | fs::perms::others_read |
                                       fs::perms::others_exec);
        for (const auto& f : fs::directory_iterator(pki.dir())) {
            fs::permissions(f.path(), fs::perms::owner_read | fs::perms::owner_write |
                                          fs::perms::group_read | fs::perms::others_read);
        }
    }

    /// What depends on node i's roles, as hsm_process_cluster.hpp sets it
    /// for a process: the address book is hsm-1 .. hsm-6, without node i
    /// itself when it holds no store; a node outside the groups lists only
    /// itself as its Raft peer.
    void write_env(std::size_t i) const {
        std::string peers;
        std::string api_urls;
        std::string identities;
        for (std::size_t q = 0; q < 6; ++q) {
            if (q == i && !store(i)) {
                continue;
            }
            const auto sep = std::string(api_urls.empty() ? "" : ",");
            const auto id = std::to_string(q + 1);
            peers += sep + id + "=" + service(q) + ":7100";
            api_urls += sep + id + "=https://" + service(q) + ":9443";
            identities += sep + identity_of(q);
        }
        if (!store(i) || i >= 6) {
            peers = std::to_string(i + 1) + "=" + service(i) + ":7100";
        }
        std::string voters;
        for (const auto v : _voters) {
            voters += (voters.empty() ? "" : ",") + std::to_string(v + 1);
        }
        std::ofstream out(pki.dir() / ("node-" + std::to_string(i + 1) + ".env"));
        out << "KYTHIRA_NODE_PEERS=" << peers << "\n"
            << "KYTHIRA_HSM_API_URLS=" << api_urls << "\n"
            << "KYTHIRA_HSM_PEER_IDENTITIES=" << identities << "\n";
        if (!_roles.at(i).empty()) {
            out << "KYTHIRA_HSM_ROLES=" << _roles.at(i) << "\n";
        }
        if (store(i)) {
            out << "KYTHIRA_HSM_VOTERS=" << voters << "\n";
        }
        if (i == k_relay) {
            out << "KYTHIRA_HSM_RELAY_BACKENDS=";
            for (const auto b : {k_crypto_a, k_crypto_b}) {
                out << (b == k_crypto_a ? "" : ",") << service(b) << ":9444=https://" << service(b)
                    << ":9443";
            }
            out << "\n";
        }
        out.close();
        fs::permissions(pki.dir() / ("node-" + std::to_string(i + 1) + ".env"),
                        fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                            fs::perms::others_read);
    }

    [[nodiscard]] auto ready_lines(std::size_t i) const -> std::size_t {
        const auto text =
            os::real_exec(std::vector<std::string>{os::container_runtime(), "logs", container(i)})
                .out;
        std::size_t n = 0;
        for (auto p = text.find(" ready: "); p != std::string::npos;
             p = text.find(" ready: ", p + 1)) {
            ++n;
        }
        return n;
    }

    void wait_ready(std::size_t i) const {
        const auto mark = _ready_mark.at(i);
        BOOST_REQUIRE_MESSAGE(t::eventually([&] { return ready_lines(i) > mark; }, 120s),
                              service(i)
                                  << " never said it was ready:\n"
                                  << os::real_exec(os::docker_logs_cmd(container(i), 40)).out);
    }

    std::array<std::string, k_nodes> _roles;
    std::vector<std::size_t> _voters;
    std::array<std::uint16_t, k_nodes> _api{};
    std::array<std::uint16_t, k_nodes> _clients{};
    std::array<bool, k_nodes> _up{};
    std::array<std::size_t, k_nodes> _ready_mark{};
};

/// The path, its checks and its faults over a layers_cluster.
class layers_path {
public:
    explicit layers_path(layers_cluster& cl) : _cl(cl) {}

    // -- Checks ---------------------------------------------------------------

    /// A key pair made through `via` (the endpoint while it runs), then
    /// every pair acknowledged so far checked on every running crypto node,
    /// and the share rule on the crypto member list.
    void check(const std::string& after) {
        BOOST_TEST_CHECKPOINT("after " << after);
        BOOST_TEST_CONTEXT("after " << after) {
            const auto via = _cl.running(k_relay) ? k_relay : any_crypto();
            const auto id = t::cluster_key_id(20, _made++);
            BOOST_REQUIRE_MESSAGE(t::eventually(
                                      [&] {
                                          auto u = t::user_session::open(_cl, via);
                                          return u && u->generate(id) == CKR_OK;
                                      },
                                      120s),
                                  "a key pair is made through " << service(via));
            _confirmed.insert(id);
            t::check_keys(_cl, _confirmed);
            std::set<std::string> crypto_identities;
            for (std::size_t i = 0; i < k_nodes; ++i) {
                if (_cl.crypto(i)) {
                    crypto_identities.insert(identity_of(i));
                }
            }
            const auto list = _cl.admin(any_crypto(), "GET", "/v1/crypto-members");
            BOOST_REQUIRE((list && list->status == 200));
            for (const auto& m : list->obj().at("members").as_array()) {
                BOOST_TEST(crypto_identities.contains(std::string(m.as_string())),
                           m.as_string() << " on the crypto member list has the crypto role");
            }
        }
    }

    // -- Faults ---------------------------------------------------------------

    /// Node i SIGKILLed while a key pair is made elsewhere, then started
    /// again and, when it has the crypto role, unsealed.
    void kill_and_recover(std::size_t i, const std::string& what) {
        _cl.kill(i);
        check(what + " killed");
        _cl.restart_killed(i);
        if (_cl.crypto(i)) {
            BOOST_REQUIRE(_cl.unseal(i, _cl.current, 120s));
        }
        check(what + " back");
    }

    /// The operator seals the HSM: every crypto node drops its keys, then
    /// is unsealed with the current shares.
    void seal_and_unseal() {
        // Retried: right after a kill the catalog may be electing, and the
        // seal is a proposal like any other.
        std::optional<t::answer> r;
        const bool sealed = t::eventually(
            [&] {
                r = _cl.admin(any_crypto(), "POST", "/v1/seal");
                return r && r->status == 200;
            },
            120s);
        BOOST_REQUIRE_MESSAGE(sealed, "the seal: " << (r ? boost::json::serialize(r->body)
                                                         : std::string("no answer")));
        for (std::size_t i = 0; i < k_nodes; ++i) {
            if (_cl.crypto(i) && _cl.running(i)) {
                BOOST_TEST(t::eventually(
                               [&] {
                                   const auto s = _cl.status(i);
                                   return s && s->flag("sealed");
                               },
                               60s),
                           service(i) << " sealed");
            }
        }
        unseal_all();
        check("a seal and unseal");
    }

    // -- Steps ----------------------------------------------------------------

    void store_off(std::size_t f) {
        const auto to = f + k_founders;
        _cl.start(to);
        move(f, to);
        _cl.stop(f);
        _cl.set_roles(f, "crypto");
        _cl.start(f);
        BOOST_REQUIRE(_cl.unseal(f, _cl.current, 120s));
        check("store of " + service(f) + " moved to " + service(to));
    }

    void store_back(std::size_t f) {
        const auto from = f + k_founders;
        _cl.stop(f);
        _cl.wipe(f);
        _cl.set_roles(f, "");
        _cl.start(f);
        move(from, f);
        BOOST_REQUIRE(_cl.unseal(f, _cl.current, 120s));
        _cl.stop(from);
        check("store of " + service(from) + " moved back to " + service(f));
    }

    void crypto_in(std::size_t i) {
        // Retried while the catalog answers 503: right after a store move
        // or a restart its group may still be electing. The PUT is
        // idempotent, so a retry after an uncertain answer is harmless.
        std::optional<t::answer> r;
        const bool admitted = t::eventually(
            [&] {
                r = _cl.admin(any_crypto(), "PUT", "/v1/crypto-members/" + escaped(identity_of(i)));
                return r && r->status == 200;
            },
            120s);
        BOOST_REQUIRE_MESSAGE(admitted, "admitting " << service(i) << ": "
                                                     << (r ? boost::json::serialize(r->body)
                                                           : std::string("no answer")));
        if (!_cl.running(i)) {
            _cl.start(i);
        }
        BOOST_REQUIRE(_cl.unseal(i, _cl.current, 120s));
        check(service(i) + " admitted to crypto");
    }

    /// Removed with a rekey through another crypto node, then stopped; the
    /// rest unsealed with the new shares.
    void crypto_out(std::size_t i) {
        const auto old = _cl.current;
        std::optional<t::answer> r;
        BOOST_REQUIRE(t::eventually(
            [&] {
                r = _cl.admin(other_crypto(i), "DELETE",
                              "/v1/crypto-members/" + escaped(identity_of(i)), R"({"rekey":true})",
                              60s);
                return r && r->status == 200 && r->flag("complete");
            },
            180s));
        const auto fresh = t::shares_of(*r);
        BOOST_REQUIRE(fresh.has_value());
        BOOST_REQUIRE(fresh->generation == old.generation + 1);
        _cl.current = *fresh;
        _cl.stop(i);
        unseal_all();
        check(service(i) + " removed from crypto with a rekey");
    }

    /// A founder back as a crypto-only node over the store, admitted.
    void founder_back_in_crypto(std::size_t f) {
        _cl.set_roles(f, "crypto");
        _cl.start(f);
        crypto_in(f);
    }

    void endpoint_on() {
        _cl.start(k_relay);
        check("the endpoint added");
    }

    void endpoint_off() {
        _cl.stop(k_relay);
        check("the endpoint removed");
    }

private:
    static auto escaped(std::string_view identity) -> std::string {
        std::string out;
        for (const char c : identity) {
            if (c == ':') {
                out += "%3A";
            } else if (c == '/') {
                out += "%2F";
            } else {
                out += c;
            }
        }
        return out;
    }

    [[nodiscard]] auto any_crypto() const -> std::size_t { return other_crypto(k_nodes); }

    [[nodiscard]] auto other_crypto(std::size_t except) const -> std::size_t {
        for (std::size_t i = 0; i < k_nodes; ++i) {
            if (i != except && _cl.crypto(i) && _cl.running(i)) {
                return i;
            }
        }
        BOOST_FAIL("no running crypto node");
        return 0;
    }

    [[nodiscard]] auto any_store() const -> std::size_t {
        for (std::size_t i = 0; i < k_nodes; ++i) {
            if (_cl.store(i) && _cl.running(i)) {
                return i;
            }
        }
        BOOST_FAIL("no running store node");
        return 0;
    }

    void unseal_all() {
        for (std::size_t i = 0; i < k_nodes; ++i) {
            if (_cl.crypto(i) && _cl.running(i)) {
                BOOST_REQUIRE_MESSAGE(_cl.unseal(i, _cl.current, 120s), service(i) << " unsealed");
            }
        }
    }

    /// POST /v1/store-members/move until it is done (503: carry on).
    void move(std::size_t from, std::size_t to) {
        const auto body = boost::json::serialize(boost::json::object{
            {"from", std::to_string(from + 1)}, {"to", std::to_string(to + 1)}});
        std::optional<t::answer> last;
        const bool done = t::eventually(
            [&] {
                last = _cl.admin(any_store(), "POST", "/v1/store-members/move", body, 150s);
                return last && last->status == 200;
            },
            600s);
        BOOST_REQUIRE_MESSAGE(
            done,
            "store of " << service(from) << " moved to " << service(to) << ": "
                        << (last ? boost::json::serialize(last->body) : std::string("no answer")));
        auto voters = _cl.voters();
        std::replace(voters.begin(), voters.end(), from, to);
        _cl.set_voters(voters);
    }

    layers_cluster& _cl;
    std::set<std::string> _confirmed;
    unsigned _made = 0;
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_whole_path_both_ways_under_faults) {
    layers_cluster cl;
    layers_path p(cl);
    p.check("initialization");

    // Out: every layer apart.
    p.store_off(0);
    p.kill_and_recover(3, "store-only hsm-4");
    p.store_off(1);
    p.store_off(2);
    p.crypto_in(k_crypto_a);
    p.crypto_in(k_crypto_b);
    p.seal_and_unseal();
    for (std::size_t f = 0; f < k_founders; ++f) {
        p.crypto_out(f);
    }
    p.kill_and_recover(k_crypto_a, "crypto-only hsm-7");
    p.endpoint_on();
    p.kill_and_recover(k_relay, "the endpoint");

    // Back: co-located again.
    p.endpoint_off();
    for (std::size_t f = 0; f < k_founders; ++f) {
        p.founder_back_in_crypto(f);
    }
    p.crypto_out(k_crypto_a);
    p.crypto_out(k_crypto_b);
    p.kill_and_recover(4, "store-only hsm-5");
    p.seal_and_unseal();
    p.kill_and_recover(0, "crypto-only hsm-1");
    for (std::size_t f = 0; f < k_founders; ++f) {
        p.store_back(f);
    }
    p.kill_and_recover(1, "co-located hsm-2");
}
