// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The migration paths between HSM layouts (.kiro/specs/hsm-independent-
// layers/ task 6, Requirements 9.1-9.4 and 10.2), on hsm_node processes.
// Every path runs in both directions while a workload signs, decrypts and
// administers keys without pause:
//
//   * the store split off onto three store-only nodes and folded back
//     (POST /v1/store-members/move; the founders carry on as crypto-only
//     nodes in between);
//   * crypto split off onto two crypto-only nodes and folded back: each
//     new node admitted to the crypto member list and unsealed, each old
//     one removed with the rekey Requirement 5.4 asks for, after which it
//     runs the store only;
//   * an endpoint added in front of the crypto nodes and removed;
//   * the whole way from co-located to every layer apart and back, first
//     stopped halfway and reversed, then all the way out and all the way
//     back.
//
// After every step, Requirement 9.4 is checked on every running crypto
// node: every key made before the path and every key the workload was told
// it made is there with the same handle and the same public point; the
// fixed key signs and its signatures verify on another node; a ciphertext
// made before the path decrypts to the same plaintext; no key the workload
// destroyed is found or usable; the crypto member list names only nodes
// with the crypto role; and no node without the crypto role holds a share
// store. The workload itself fails the test if a signature does not verify,
// a decryption differs, or a destroyed key is used after its destroy was
// acknowledged. Transport errors and CKR_DEVICE_ERROR while a node restarts
// or catches up are expected and only counted.
//
// The HSM runs in operator unseal mode, so shares reach only the operator.
// Each case ends with the per-role plaintext scan (hsm_role_scan.hpp, task
// 7): no store or endpoint node may hold a PIN, any share handed out or the
// fixed AES key's value, and an endpoint not even the token label.

#define BOOST_TEST_MODULE hsm_layer_migration_test
#include "hsm_process_cluster.hpp"
#include "hsm_role_scan.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace hsm = kythira::hsm;
namespace t = kythira::hsm::test;
using namespace std::chrono_literals;

namespace {

auto bytes(const std::string& s) -> std::vector<std::uint8_t> {
    return {s.begin(), s.end()};
}

/// `%XX` for a crypto member path.
auto escaped(std::string_view identity) -> std::string {
    std::string out;
    for (const char c : identity) {
        out += c == ':' ? std::string("%3A") : c == '/' ? std::string("%2F") : std::string(1, c);
    }
    return out;
}

/// What the workload saw.
struct workload_counts {
    std::atomic<unsigned> generated{0};
    std::atomic<unsigned> destroyed{0};
    std::atomic<unsigned> signed_ok{0};
    std::atomic<unsigned> decrypted_ok{0};
    std::atomic<unsigned> soft_errors{0};
};

/// Three co-located founders (nodes 1-3), three planned store-only nodes
/// (4-6), two planned crypto-only nodes (7, 8) and a planned endpoint (9)
/// relaying to every crypto-capable node. Every slot exists before the
/// workload starts, so none is added under it.
class migration_cluster : public t::process_cluster {
public:
    static constexpr std::size_t k_founders = 3;
    std::size_t crypto_a;
    std::size_t crypto_b;
    std::size_t relay;

    migration_cluster()
        : process_cluster({"", "", ""}, 0, true, 3),
          crypto_a(prepare_crypto()),
          crypto_b(prepare_crypto()),
          relay(prepare_endpoint({0, 1, 2, crypto_a, crypto_b})) {
        _store_voters = {0, 1, 2};
        // Requirement 9.1: the crypto member list is set from the
        // co-located members before any split.
        const auto seeded = admin(0, "POST", "/v1/crypto-members/seed");
        BOOST_REQUIRE((seeded && seeded->status == 200));
        make_fixed_keys();
        retarget();
        _share_sets.push_back(current);
        _worker = std::thread([this] { workload(); });
    }

    migration_cluster(const migration_cluster&) = delete;
    auto operator=(const migration_cluster&) -> migration_cluster& = delete;
    migration_cluster(migration_cluster&&) = delete;
    auto operator=(migration_cluster&&) -> migration_cluster& = delete;

    ~migration_cluster() override { stop_workload(); }

    void stop_workload() {
        {
            const std::lock_guard lock(_mutex);
            _stop = true;
            _held.notify_all();
        }
        if (_worker.joinable()) {
            _worker.join();
        }
    }

    // -- Steps -------------------------------------------------------------

    /// Store: founder `f`'s replicas move to store-only node f + 3, and
    /// founder f carries on as a crypto-only node.
    void store_off(std::size_t f) {
        const auto to = f + k_founders;
        untarget(f);
        wipe_if_stopped(to);
        start(to);
        BOOST_REQUIRE(t::eventually([&] { return ready(to); }, 60s));
        move(f, to);
        stop(f);
        set_roles(f, "crypto");
        start(f);
        BOOST_REQUIRE(t::eventually([&] { return ready(f); }, 60s));
        BOOST_REQUIRE(unseal(f, current, 90s));
        retarget();
    }

    /// The reverse: founder f, co-located again on a fresh replica, takes
    /// its replicas back from node f + 3, which then stops.
    void store_back(std::size_t f) {
        const auto from = f + k_founders;
        untarget(f);
        stop(f);
        wipe(f);
        set_roles(f, "");
        set_voters(_store_voters);
        start(f);
        BOOST_REQUIRE(t::eventually([&] { return ready(f); }, 60s));
        move(from, f);
        BOOST_REQUIRE(unseal(f, current, 90s));
        stop(from);  // its files stay for the plaintext scan; store_off wipes them
        retarget();
    }

    /// Crypto: `slot` (a crypto-only node) admitted to the crypto member
    /// list and unsealed by the operators.
    void crypto_in(std::size_t slot) {
        const auto via = any_admin();
        const auto r = admin(via, "PUT", "/v1/crypto-members/" + escaped(at(slot).identity));
        BOOST_REQUIRE_MESSAGE(
            (r && r->status == 200),
            "admit node " << slot + 1 << " via node " << via + 1 << ": "
                          << (r ? std::to_string(r->status) + " " + boost::json::serialize(r->body)
                                : std::string("no answer")));
        if (!running(slot)) {
            start(slot);
            BOOST_REQUIRE(t::eventually([&] { return ready(slot); }, 60s));
        }
        BOOST_REQUIRE(unseal(slot, current, 90s));
        retarget();
    }

    /// Crypto: `slot` removed from the crypto member list with a rekey
    /// (Requirement 5.4), every remaining crypto node unsealed with the new
    /// shares; then `slot` runs `after` ("store", or "" to stop it). The
    /// old shares open nothing afterwards.
    void crypto_out(std::size_t slot, const std::string& after) {
        untarget(slot);
        const auto old = current;
        std::optional<t::answer> r;
        BOOST_REQUIRE(t::eventually(
            [&] {
                r = admin(other_crypto(slot), "DELETE",
                          "/v1/crypto-members/" + escaped(at(slot).identity), R"({"rekey":true})",
                          60s);
                return r && r->status == 200 && r->flag("complete");
            },
            120s));
        const auto fresh = t::shares_of(*r);
        BOOST_REQUIRE(fresh.has_value());
        BOOST_REQUIRE(fresh->generation == old.generation + 1);
        current = *fresh;
        _share_sets.push_back(current);
        stop(slot);
        if (!after.empty()) {
            set_roles(slot, after);
            start(slot);
            BOOST_REQUIRE(t::eventually([&] { return ready(slot); }, 60s));
            const auto st = status(slot);
            BOOST_REQUIRE(st.has_value());
            BOOST_TEST(st->flag("sealed"), "a removed member stays sealed");
        }
        unseal_all();
        // The removed node's old share is of a retired generation.
        for (std::size_t i = 0; i < size(); ++i) {
            if (crypto(i) && running(i)) {
                const auto s = status(i);
                BOOST_REQUIRE(s.has_value());
                BOOST_TEST(s->obj().at("generation").to_number<std::uint64_t>() ==
                           current.generation);
            }
        }
        retarget();
    }

    /// The reverse of crypto_out: `slot` runs `roles` again, is admitted and
    /// unsealed.
    void crypto_back(std::size_t slot, const std::string& roles) {
        stop(slot);
        set_roles(slot, roles);
        start(slot);
        BOOST_REQUIRE(t::eventually([&] { return ready(slot); }, 60s));
        crypto_in(slot);
    }

    void endpoint_on() {
        start(relay);
        BOOST_REQUIRE(t::eventually([&] { return ready(relay); }, 60s));
        retarget();
    }

    void endpoint_off() {
        stop(relay);
        retarget();
    }

    /// Task 7, Requirement 10.4: with the workload stopped, every node is
    /// scanned by its role for the PINs, every share of every generation
    /// and the fixed AES key's value.
    void scan() {
        stop_workload();
        auto needles = t::cluster_needles(_share_sets);
        needles.push_back({"the fixed AES key's value", _aes_value});
        t::scan_by_role(*this, needles);
    }

    // -- Requirement 9.4 -----------------------------------------------------

    void check(const std::string& after) {
        // The workload holds still while the nodes are compared, so the
        // keys it acknowledged are the keys it has.
        const paused hold(*this);
        BOOST_TEST_CONTEXT("after " << after) {
            BOOST_TEST(_hard_errors.load() == 0U, "the workload saw a wrong answer");
            std::set<std::string> kept;
            std::map<std::string, CK_OBJECT_HANDLE> gone;
            {
                const std::lock_guard lock(_mutex);
                kept = _confirmed;
                gone = _destroyed;
            }
            kept.insert(k_fixed_sign);
            std::vector<std::size_t> nodes;
            for (std::size_t i = 0; i < size(); ++i) {
                if (crypto(i) && running(i)) {
                    nodes.push_back(i);
                }
            }
            BOOST_REQUIRE(!nodes.empty());
            for (std::size_t n = 0; n < nodes.size(); ++n) {
                const auto i = nodes[n];
                BOOST_TEST_CONTEXT("node " << i + 1) {
                    check_node(i, nodes[(n + 1) % nodes.size()], kept, gone);
                }
            }
            check_shares_stay_in_the_crypto_set();
        }
    }

    workload_counts counts;

private:
    static constexpr const char* k_fixed_sign = "fixed-sign";
    static constexpr const char* k_fixed_aes = "fixed-aes";

    void move(std::size_t from, std::size_t to) {
        BOOST_REQUIRE(t::eventually(
            [&] {
                const auto r = admin(any_store(from), "POST", "/v1/store-members/move",
                                     R"({"from":")" + std::to_string(from + 1) + R"(","to":")" +
                                         std::to_string(to + 1) + "\"}",
                                     150s);
                return r && r->status == 200 && r->flag("complete");
            },
            300s));
        std::replace(_store_voters.begin(), _store_voters.end(), from, to);
    }

    /// A running store node other than `except`, to ask for a move.
    [[nodiscard]] auto any_store(std::size_t except) const -> std::size_t {
        for (const auto v : _store_voters) {
            if (v != except && running(v)) {
                return v;
            }
        }
        return _store_voters.front();
    }

    /// A running node with an operator API that serves the crypto member
    /// list (a store or crypto node).
    [[nodiscard]] auto any_admin() const -> std::size_t {
        for (std::size_t i = 0; i < size(); ++i) {
            if (running(i) && (crypto(i) || store(i))) {
                return i;
            }
        }
        return 0;
    }

    /// A running, unsealed crypto node other than `except`, to rekey
    /// through.
    [[nodiscard]] auto other_crypto(std::size_t except) const -> std::size_t {
        for (std::size_t i = 0; i < size(); ++i) {
            if (i != except && crypto(i) && running(i)) {
                if (const auto s = status(i); s && !s->flag("sealed")) {
                    return i;
                }
            }
        }
        return except;
    }

    void unseal_all() {
        for (std::size_t i = 0; i < size(); ++i) {
            if (crypto(i) && running(i)) {
                BOOST_REQUIRE_MESSAGE(unseal(i, current, 90s), "node " << i + 1 << " unsealed");
            }
        }
    }

    void wipe_if_stopped(std::size_t i) {
        if (!running(i)) {
            wipe(i);
        }
    }

    /// The fixed EC pair and AES key, and a ciphertext made with the AES
    /// key before any step.
    void make_fixed_keys() {
        auto u = t::user_session::open(*this, 0);
        BOOST_REQUIRE(u.has_value());
        BOOST_REQUIRE(u->generate(k_fixed_sign) == CKR_OK);
        hsm::attribute_map aes;
        aes.set_ulong(CKA_CLASS, CKO_SECRET_KEY);
        aes.set_ulong(CKA_KEY_TYPE, CKK_AES);
        aes.set_bool(CKA_TOKEN, true);
        aes.set_bool(CKA_SENSITIVE, true);
        aes.set_bool(CKA_ENCRYPT, true);
        aes.set_bool(CKA_DECRYPT, true);
        aes.set_bytes(CKA_ID, bytes(k_fixed_aes));
        std::vector<std::uint8_t> value(32);
        for (std::size_t k = 0; k < value.size(); ++k) {
            value[k] = static_cast<std::uint8_t>(k * 7 + 3);
        }
        aes.set_bytes(CKA_VALUE, value);
        _aes_value = value;
        const auto h = u->c->create_object(u->s, aes);
        BOOST_REQUIRE(h.has_value());
        _plain = bytes("made before the migration");
        BOOST_REQUIRE(u->c->encrypt_init(u->s, cbc(), *h).has_value());
        const auto ct = u->c->encrypt(u->s, _plain);
        BOOST_REQUIRE(ct.has_value());
        _cipher = *ct;
        const auto priv = u->by_id(CKO_PRIVATE_KEY);
        const auto pub = u->by_id(CKO_PUBLIC_KEY);
        const auto secret = u->by_id(CKO_SECRET_KEY);
        BOOST_REQUIRE((priv && pub && secret));
        _handles[std::string("priv:") + k_fixed_sign] = priv->at(k_fixed_sign);
        _handles[std::string("pub:") + k_fixed_sign] = pub->at(k_fixed_sign);
        _handles[std::string("secret:") + k_fixed_aes] = secret->at(k_fixed_aes);
        _point = ec_point(*u, pub->at(k_fixed_sign));
        BOOST_REQUIRE(!_point.empty());
    }

    [[nodiscard]] static auto cbc() -> CK_MECHANISM {
        static std::vector<std::uint8_t> iv(16, 0x24);
        return CK_MECHANISM{CKM_AES_CBC_PAD, iv.data(), iv.size()};
    }

    [[nodiscard]] static auto ec_point(t::user_session& u, CK_OBJECT_HANDLE pub)
        -> std::vector<std::uint8_t> {
        const std::array<CK_ATTRIBUTE_TYPE, 1> types{CKA_EC_POINT};
        const auto a = u.c->get_attribute_value(u.s, pub, types);
        if (!a || a->size() != 1 || !a->front().value) {
            return {};
        }
        return *a->front().value;
    }

    void check_node(std::size_t i, std::size_t peer, const std::set<std::string>& kept,
                    const std::map<std::string, CK_OBJECT_HANDLE>& gone) {
        std::optional<t::user_session> u;
        std::optional<t::user_session> v;
        std::optional<std::map<std::string, CK_OBJECT_HANDLE>> priv;
        std::optional<std::map<std::string, CK_OBJECT_HANDLE>> pub;
        std::optional<std::map<std::string, CK_OBJECT_HANDLE>> secret;
        // The node may still be catching up: everything acknowledged must
        // be visible once it has.
        std::string why;
        const bool seen = t::eventually(
            [&] {
                u = t::user_session::open(*this, i);
                v = t::user_session::open(*this, peer);
                if (!u || !v) {
                    why = !u ? "no session on the node" : "no session on the peer";
                    return false;
                }
                priv = u->by_id(CKO_PRIVATE_KEY);
                pub = u->by_id(CKO_PUBLIC_KEY);
                secret = u->by_id(CKO_SECRET_KEY);
                if (!priv || !pub || !secret) {
                    why = "the node does not list its keys";
                    return false;
                }
                for (const auto& id : kept) {
                    if (!priv->contains(id) || !pub->contains(id)) {
                        why = "key " + id + " is missing";
                        return false;
                    }
                }
                return true;
            },
            90s);
        BOOST_REQUIRE_MESSAGE(seen, "every acknowledged key is on the node: " << why);
        // Same handles and material as before the path.
        BOOST_TEST(priv->at(k_fixed_sign) == _handles.at(std::string("priv:") + k_fixed_sign));
        BOOST_TEST(pub->at(k_fixed_sign) == _handles.at(std::string("pub:") + k_fixed_sign));
        BOOST_REQUIRE(secret->contains(k_fixed_aes));
        BOOST_TEST(secret->at(k_fixed_aes) == _handles.at(std::string("secret:") + k_fixed_aes));
        BOOST_TEST((ec_point(*u, pub->at(k_fixed_sign)) == _point));
        const auto data = bytes("checked on node " + std::to_string(i + 1));
        static const CK_MECHANISM ecdsa{CKM_ECDSA_SHA256, nullptr, 0};
        const auto init_rv = t::cluster_rv(u->c->sign_init(u->s, ecdsa, priv->at(k_fixed_sign)));
        BOOST_REQUIRE_MESSAGE(init_rv == CKR_OK, "sign_init answered 0x" << std::hex << init_rv);
        const auto sig = u->c->sign(u->s, data);
        BOOST_REQUIRE_MESSAGE(sig.has_value(),
                              "sign answered 0x" << std::hex << t::cluster_rv(sig));
        const auto verify_rv =
            v->verify(_handles.at(std::string("pub:") + k_fixed_sign), data, *sig);
        BOOST_TEST(verify_rv == CKR_OK,
                   "verified on node " << peer + 1 << ": 0x" << std::hex << verify_rv);
        BOOST_REQUIRE(u->c->decrypt_init(u->s, cbc(), secret->at(k_fixed_aes)).has_value());
        const auto plain = u->c->decrypt(u->s, _cipher);
        BOOST_REQUIRE(plain.has_value());
        BOOST_TEST((*plain == _plain));
        // A destroyed key is gone for good.
        for (const auto& [id, handle] : gone) {
            BOOST_TEST(!priv->contains(id), "destroyed key " << id << " is not listed");
            BOOST_TEST(t::cluster_rv(u->c->sign_init(u->s, ecdsa, handle)) != CKR_OK,
                       "destroyed key " << id << " does not sign");
        }
    }

    /// Requirement 9.4's share rule: the crypto member list names only
    /// nodes with the crypto role, and no node without it holds a share
    /// store.
    void check_shares_stay_in_the_crypto_set() {
        std::set<std::string> crypto_identities;
        for (std::size_t i = 0; i < size(); ++i) {
            if (crypto(i)) {
                crypto_identities.insert(at(i).identity);
            }
        }
        const auto list = admin(any_admin(), "GET", "/v1/crypto-members");
        BOOST_REQUIRE((list && list->status == 200));
        for (const auto& m : list->obj().at("members").as_array()) {
            BOOST_TEST(crypto_identities.contains(std::string(m.as_string())),
                       m.as_string() << " on the crypto member list has the crypto role");
        }
        for (std::size_t i = 0; i < size(); ++i) {
            if (crypto(i) || !std::filesystem::exists(data_dir(i))) {
                continue;
            }
            const auto shares = data_dir(i) / "shares";
            const bool empty =
                !std::filesystem::exists(shares) || std::filesystem::is_empty(shares);
            BOOST_TEST(empty, "node " << i + 1 << " (" << at(i).roles << ") holds no share");
        }
    }

    // -- The workload -------------------------------------------------------

    /// Holds the workload between rounds while it lives.
    struct paused {
        explicit paused(migration_cluster& c) : _c(c) {
            std::unique_lock lock(_c._mutex);
            _c._hold = true;
            _c._held.wait(lock, [&] { return _c._idle || _c._stop; });
        }
        paused(const paused&) = delete;
        auto operator=(const paused&) -> paused& = delete;
        ~paused() {
            const std::lock_guard lock(_c._mutex);
            _c._hold = false;
            _c._held.notify_all();
        }
        migration_cluster& _c;
    };

    /// The workload's side of `paused`: waits here while held.
    void hold_point() {
        std::unique_lock lock(_mutex);
        if (!_hold) {
            return;
        }
        _idle = true;
        _held.notify_all();
        _held.wait(lock, [&] { return !_hold || _stop; });
        _idle = false;
    }

    void untarget(std::size_t i) {
        const std::lock_guard lock(_mutex);
        _targets.erase(std::remove(_targets.begin(), _targets.end(), i), _targets.end());
    }

    /// The workload's targets: the endpoint while it runs, else every
    /// running crypto node.
    void retarget() {
        std::vector<std::size_t> next;
        if (running(relay)) {
            next.push_back(relay);
        } else {
            for (std::size_t i = 0; i < size(); ++i) {
                if (crypto(i) && running(i)) {
                    next.push_back(i);
                }
            }
        }
        const std::lock_guard lock(_mutex);
        _targets = std::move(next);
    }

    [[nodiscard]] auto target(unsigned n) -> std::optional<std::size_t> {
        const std::lock_guard lock(_mutex);
        if (_targets.empty()) {
            return std::nullopt;
        }
        return _targets[n % _targets.size()];
    }

    void workload() {
        unsigned n = 0;
        while (!_stop) {
            hold_point();
            ++n;
            const auto at = target(n);
            const auto other = target(n + 1);
            if (!at || !other) {
                std::this_thread::sleep_for(100ms);
                continue;
            }
            auto u = t::user_session::open(*this, *at);
            if (!u) {
                ++counts.soft_errors;
                std::this_thread::sleep_for(100ms);
                continue;
            }
            // Sign with the fixed key; a signature must verify elsewhere.
            const auto data = bytes("workload " + std::to_string(n));
            if (const auto sig = u->sign(_handles.at(std::string("priv:") + k_fixed_sign), data)) {
                ++counts.signed_ok;
                if (auto w = t::user_session::open(*this, *other)) {
                    const auto rv =
                        w->verify(_handles.at(std::string("pub:") + k_fixed_sign), data, *sig);
                    if (rv == CKR_SIGNATURE_INVALID) {
                        ++_hard_errors;
                    }
                }
            } else {
                ++counts.soft_errors;
            }
            // Decrypt what was encrypted before the path.
            if (u->c->decrypt_init(u->s, cbc(), _handles.at(std::string("secret:") + k_fixed_aes))
                    .has_value()) {
                if (const auto p = u->c->decrypt(u->s, _cipher)) {
                    ++counts.decrypted_ok;
                    if (*p != _plain) {
                        ++_hard_errors;
                    }
                }
            }
            // Key administration: make a pair, and destroy every third.
            const auto id = "w" + std::to_string(n);
            if (u->generate(id) == CKR_OK) {
                ++counts.generated;
                const std::lock_guard lock(_mutex);
                _confirmed.insert(id);
            }
            if (n % 3 == 0) {
                destroy_one(*u, *other);
            }
            std::this_thread::sleep_for(50ms);
        }
    }

    /// Destroys the oldest acknowledged workload pair (its private half);
    /// once acknowledged, it must not sign anywhere.
    void destroy_one(t::user_session& u, std::size_t other) {
        std::string id;
        {
            const std::lock_guard lock(_mutex);
            if (_confirmed.empty()) {
                return;
            }
            id = *_confirmed.begin();
        }
        const auto priv = u.by_id(CKO_PRIVATE_KEY);
        if (!priv || !priv->contains(id)) {
            ++counts.soft_errors;
            return;
        }
        const auto h = priv->at(id);
        {
            // Out of `confirmed` before the destroy is sent: once sent it
            // may have taken effect even if the answer is lost.
            const std::lock_guard lock(_mutex);
            _confirmed.erase(id);
        }
        if (!u.c->destroy_object(u.s, h).has_value()) {
            ++counts.soft_errors;
            return;
        }
        ++counts.destroyed;
        {
            const std::lock_guard lock(_mutex);
            _destroyed[id] = h;
        }
        if (auto w = t::user_session::open(*this, other)) {
            static const CK_MECHANISM ecdsa{CKM_ECDSA_SHA256, nullptr, 0};
            if (t::cluster_rv(w->c->sign_init(w->s, ecdsa, h)) == CKR_OK) {
                ++_hard_errors;  // used after its destroy committed
            }
        }
    }

    std::vector<std::size_t> _store_voters;
    std::map<std::string, CK_OBJECT_HANDLE> _handles;
    std::vector<std::uint8_t> _point;
    std::vector<std::uint8_t> _plain;
    std::vector<std::uint8_t> _cipher;
    std::vector<std::uint8_t> _aes_value;
    /// Every share set handed out: the first, and one per rekey.
    std::vector<t::share_set> _share_sets;

    std::mutex _mutex;
    std::vector<std::size_t> _targets;
    std::set<std::string> _confirmed;
    std::map<std::string, CK_OBJECT_HANDLE> _destroyed;
    std::atomic<bool> _stop{false};
    std::condition_variable _held;
    bool _hold = false;
    bool _idle = false;
    std::atomic<unsigned> _hard_errors{0};
    std::thread _worker;
};

/// The workload's counts, then the plaintext scan.
void finish(migration_cluster& c) {
    BOOST_TEST_MESSAGE("workload: " << c.counts.generated << " generated, " << c.counts.destroyed
                                    << " destroyed, " << c.counts.signed_ok << " signed, "
                                    << c.counts.decrypted_ok << " decrypted, "
                                    << c.counts.soft_errors << " soft errors");
    c.scan();
}

/// One step of a path and its inverse.
struct step {
    std::string name;
    std::function<void()> forward;
    std::function<void()> back;
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(the_store_splits_off_and_folds_back, migration_cluster) {
    for (std::size_t f = 0; f < k_founders; ++f) {
        store_off(f);
        check("store of node " + std::to_string(f + 1) + " moved off");
    }
    for (std::size_t f = 0; f < k_founders; ++f) {
        store_back(f);
        check("store of node " + std::to_string(f + 1) + " folded back");
    }
    BOOST_TEST(counts.generated.load() > 0U);
    BOOST_TEST(counts.destroyed.load() > 0U);
    finish(*this);
}

BOOST_FIXTURE_TEST_CASE(crypto_splits_off_and_folds_back_with_rekeys, migration_cluster) {
    crypto_in(crypto_a);
    check("crypto node A admitted");
    crypto_in(crypto_b);
    check("crypto node B admitted");
    for (std::size_t f = 0; f < k_founders; ++f) {
        crypto_out(f, "store");
        check("node " + std::to_string(f + 1) + " removed from crypto");
    }
    for (std::size_t f = 0; f < k_founders; ++f) {
        crypto_back(f, "");
        check("node " + std::to_string(f + 1) + " back in crypto");
    }
    crypto_out(crypto_a, "");
    check("crypto node A removed");
    crypto_out(crypto_b, "");
    check("crypto node B removed");
    BOOST_TEST(counts.generated.load() > 0U);
    finish(*this);
}

BOOST_FIXTURE_TEST_CASE(an_endpoint_is_added_and_removed, migration_cluster) {
    endpoint_on();
    std::this_thread::sleep_for(2s);  // the workload runs through it
    check("the endpoint added");
    const auto signed_before = counts.signed_ok.load();
    BOOST_TEST(t::eventually([&] { return counts.signed_ok.load() > signed_before; }, 30s),
               "the workload signs through the endpoint");
    endpoint_off();
    std::this_thread::sleep_for(1s);
    check("the endpoint removed");
    finish(*this);
}

BOOST_FIXTURE_TEST_CASE(the_whole_path_both_ways_with_a_reversal_midway, migration_cluster) {
    // Co-located to every layer apart: the store onto nodes 4-6 (the
    // founders become crypto-only), crypto onto A and B (the founders are
    // removed with rekeys and stop), and the endpoint in front.
    std::vector<step> path;
    for (std::size_t f = 0; f < k_founders; ++f) {
        path.push_back({"store of node " + std::to_string(f + 1) + " off",
                        [this, f] { store_off(f); }, [this, f] { store_back(f); }});
    }
    path.push_back(
        {"crypto A in", [this] { crypto_in(crypto_a); }, [this] { crypto_out(crypto_a, ""); }});
    path.push_back(
        {"crypto B in", [this] { crypto_in(crypto_b); }, [this] { crypto_out(crypto_b, ""); }});
    for (std::size_t f = 0; f < k_founders; ++f) {
        path.push_back({"node " + std::to_string(f + 1) + " out of crypto",
                        [this, f] { crypto_out(f, ""); }, [this, f] { crypto_back(f, "crypto"); }});
    }
    path.push_back({"endpoint on", [this] { endpoint_on(); }, [this] { endpoint_off(); }});

    const auto forward = [&](std::size_t from, std::size_t to) {
        for (auto k = from; k < to; ++k) {
            BOOST_TEST_MESSAGE("forward: " << path[k].name);
            path[k].forward();
            check(path[k].name);
        }
    };
    const auto back = [&](std::size_t from, std::size_t to) {
        for (auto k = from; k > to; --k) {
            BOOST_TEST_MESSAGE("back: " << path[k - 1].name);
            path[k - 1].back();
            check("undo " + path[k - 1].name);
        }
    };
    // Stopped halfway and reversed.
    const auto half = path.size() / 2;
    forward(0, half);
    back(half, 0);
    // All the way out and all the way back.
    forward(0, path.size());
    back(path.size(), 0);
    BOOST_TEST(counts.generated.load() > 0U);
    finish(*this);
}
