// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file s3_placement_move_test.cpp
/// @brief The placement map in the catalog and moves between maps
///        (`s3_placement.hpp`, `s3_placement_mover.hpp`, `s3_sweeps.hpp`;
///        .kiro/specs/s3-compatible-storage/ task 18, Requirements
///        15.2-15.4).
///
/// The index keeps the map with an epoch, compared and set, and the old
/// map while a move is under way. On three metadata nodes and four blob
/// nodes (real chunk stores) the mover moves every chunk from co-located
/// placement to the pool and back: copies first, old copies released only
/// once views have settled and every new copy is verified, the move ended
/// only after a whole pass. Reads find chunks the move has not reached
/// through the old map, and a blob node that is down holds the old copies
/// and the end of the move back.

#define BOOST_TEST_MODULE s3_placement_move_test
#include <boost/test/unit_test.hpp>

#include <kythira/s3/s3_data_path.hpp>
#include <kythira/s3/s3_metadata.hpp>
#include <kythira/s3/s3_placement.hpp>
#include <kythira/s3/s3_placement_mover.hpp>
#include <kythira/s3/s3_sweeps.hpp>

#include <raft/chunk_service.hpp>
#include <raft/chunk_store.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

namespace fs = std::filesystem;
using kythira::chunk_listing;
using kythira::chunk_read_result;
using kythira::chunk_read_status;
using kythira::chunk_remove_result;
using kythira::chunk_sha;
using kythira::chunk_write_result;
using kythira::sha256_of;
using namespace kythira::s3;

constexpr std::uint64_t second = 1000;
constexpr std::uint64_t minute = 60 * second;

auto make_bytes(std::size_t n, std::uint32_t seed) -> std::vector<std::byte> {
    std::mt19937 rng(seed);
    std::vector<std::byte> out(n);
    for (auto& b : out) {
        b = static_cast<std::byte>(rng() & 0xFFU);
    }
    return out;
}

auto sha_of(std::uint32_t seed) -> chunk_sha {
    const auto b = make_bytes(64, seed);
    return sha256_of(b);
}

struct temp_dir {
    fs::path path;
    temp_dir() {
        static std::atomic<int> n{0};
        path = fs::temp_directory_path() /
               ("s3_placement_move_test_" + std::to_string(::getpid()) + "_" + std::to_string(n++));
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~temp_dir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
};

/// A real store behind an access that can be switched off.
struct switchable {
    kythira::local_chunk_access* local = nullptr;
    bool down = false;
    /// Reads answer "corrupt" (bytes that do not hash) until a write.
    bool damaged = false;

    auto write(const chunk_sha& sha, std::span<const std::byte> b) -> chunk_write_result {
        if (down) {
            return chunk_write_result::unavailable;
        }
        damaged = false;
        return local->write(sha, b);
    }
    auto read(const chunk_sha& sha) -> chunk_read_result {
        if (down) {
            return {chunk_read_status::unavailable, {}};
        }
        return damaged ? chunk_read_result{chunk_read_status::corrupt, {}} : local->read(sha);
    }
    auto list(const std::optional<chunk_sha>& after, std::size_t n)
        -> std::optional<chunk_listing> {
        return down ? std::nullopt : local->list(after, n);
    }
    auto remove(const chunk_sha& sha) -> chunk_remove_result {
        return down ? chunk_remove_result::unavailable : local->remove(sha);
    }
};

/// The pool: four blob nodes over three racks.
auto pool_map() -> placement_map {
    placement_map m;
    m.rule = placement_rule::rendezvous;
    m.nodes = {{"b0", "r1", 1}, {"b1", "r2", 1}, {"b2", "r3", 1}, {"b3", "r1", 1}};
    m.copies = 3;
    m.write_quorum = 2;
    return m;
}

/// Three metadata nodes (co-located placement) and four blob nodes, one
/// bucket, a view and a mover over the in-process metadata layer.
struct cluster {
    temp_dir dir;
    std::vector<std::string> names{"n0", "n1", "n2", "b0", "b1", "b2", "b3"};
    std::vector<std::string> replicas{"n0", "n1", "n2"};
    std::vector<std::unique_ptr<kythira::chunk_store>> stores;
    std::vector<std::unique_ptr<kythira::local_chunk_access>> locals;
    std::vector<std::unique_ptr<switchable>> nodes;
    std::vector<chunk_copy> copies;
    std::vector<std::unique_ptr<chunk_inventory>> inventories;
    local_metadata meta;
    std::uint64_t now = 10'000'000;
    std::unique_ptr<placement_view> view;
    std::unique_ptr<data_path> path;
    std::unique_ptr<chunk_sweeper<local_metadata>> sweeper;
    std::uint64_t bucket_id = 0;

    cluster() {
        for (const auto& name : names) {
            kythira::chunk_store_options o;
            o._data_dir = dir.path / name;
            stores.push_back(std::make_unique<kythira::chunk_store>(o));
            locals.push_back(std::make_unique<kythira::local_chunk_access>(*stores.back()));
            nodes.push_back(std::make_unique<switchable>(switchable{locals.back().get()}));
            copies.emplace_back(name, *nodes.back());
            inventories.push_back(std::make_unique<chunk_inventory>(name, *nodes.back()));
        }
        view = std::make_unique<placement_view>([this] { return meta.placement(); }, replicas,
                                                5 * second, [this] { return now; });
        data_path_options o;
        o.chunk_bytes = 64 * 1024;
        o.parallel_writes = false;
        path = std::make_unique<data_path>(view->writes(), resolver_for(copies), o);
        path->set_read_placement(view->reads());
        sweep_options so;
        so.grace_ms = 60 * minute;
        so.max_write_ms = 15 * minute;
        so.clock = [this] { return now; };
        sweeper = std::make_unique<chunk_sweeper<local_metadata>>(
            meta,
            [this] {
                std::vector<const chunk_inventory*> out;
                for (const auto& i : inventories) {
                    out.push_back(i.get());
                }
                return out;
            },
            view->writes(), so);
        index_command c;
        c.op = index_command::kind::create_bucket;
        c.now_ms = ++now;
        c.bucket = "b";
        c.owner = "acct";
        c.region = "us-east-1";
        BOOST_REQUIRE(meta.propose(c).ok());
        bucket_id = meta.bucket("b")->id;
    }

    auto mover(std::optional<placement_map> initial) -> placement_mover<local_metadata> {
        placement_mover_options o;
        o.initial = std::move(initial);
        o.settle_ms = 2 * 5 * second + chunk_clock_skew_ms;
        o.max_write_ms = 15 * minute;
        o.clock = [this] { return now; };
        return placement_mover<local_metadata>(meta, *sweeper, *view, o);
    }

    [[nodiscard]] auto node(std::string_view name) -> switchable& {
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (names[i] == name) {
                return *nodes[i];
            }
        }
        throw std::out_of_range("no node " + std::string(name));
    }

    /// Store a body and commit it under `key`; its manifest.
    auto put(const std::string& key, std::uint32_t seed, std::size_t bytes = 150 * 1024)
        -> std::vector<chunk_ref> {
        const auto body = make_bytes(bytes, seed);
        auto w = path->write_body(body);
        BOOST_REQUIRE(w.has_value());
        index_command c;
        c.op = index_command::kind::put_object;
        c.now_ms = ++now;
        c.written_ms = now;
        c.target = {bucket_id, versioning_state::unversioned, false};
        c.key = key;
        c.owner = "acct";
        c.content.manifest = w->manifest;
        c.content.etag = w->md5_hex;
        BOOST_REQUIRE(meta.propose(c).ok());
        return w->manifest;
    }

    /// The object's bytes through the data path, or empty on an error.
    auto get(const std::string& key) -> std::vector<std::byte> {
        const auto v = meta.version(bucket_id, key, std::nullopt);
        BOOST_REQUIRE(v.has_value());
        std::vector<std::byte> out;
        const auto r = path->read_range(
            v->content, 0, v->content.size(),
            [&](std::span<const std::byte> b) { out.insert(out.end(), b.begin(), b.end()); });
        return r ? out : std::vector<std::byte>{};
    }

    /// The nodes holding `sha`.
    [[nodiscard]] auto holders(const chunk_sha& sha) const -> std::set<std::string> {
        std::set<std::string> out;
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (stores[i]->verify(sha)) {
                out.insert(names[i]);
            }
        }
        return out;
    }

    /// Propose `m` against the current epoch.
    auto set(const placement_map& m, std::uint64_t epoch) -> index_result {
        index_command c;
        c.op = index_command::kind::set_placement;
        c.document = codec::encode_placement_map(m);
        c.change_seq = epoch;
        c.now_ms = now;
        return meta.propose(c);
    }
};

[[nodiscard]] auto as_set(const chunk_placement& p) -> std::set<std::string> {
    return {p.nodes.begin(), p.nodes.end()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(placement_codec_round_trips) {
    placement_state st;
    st.current = pool_map();
    st.current.epoch = 7;
    st.previous = placement_map{};
    st.previous->epoch = 6;
    st.set_ms = 12345;
    BOOST_TEST((codec::decode_placement(codec::encode_placement(st)) == st));
    const auto m = pool_map();
    BOOST_TEST((codec::decode_placement_map(codec::encode_placement_map(m)) == m));
    BOOST_CHECK_THROW(codec::decode_placement("\x02"), index_format_error);
    auto bad = codec::encode_placement_map(m);
    bad[1] = '\x09';  // the rule
    BOOST_CHECK_THROW(codec::decode_placement_map(bad), index_format_error);
}

BOOST_AUTO_TEST_CASE(the_catalog_compares_and_sets_the_epoch) {
    cluster c;
    auto st = c.meta.placement();
    BOOST_TEST((st.current.rule == placement_rule::co_located));
    BOOST_TEST(st.current.epoch == 0U);
    BOOST_TEST(!st.moving());

    // The same layout again is a no-op, at any time.
    BOOST_TEST(c.set(placement_map{}, 0).ok());
    BOOST_TEST(c.meta.placement().current.epoch == 0U);

    // A stale epoch is refused; a bad map too.
    auto r = c.set(pool_map(), 3);
    BOOST_TEST(r.status == 409U);
    auto too_few = pool_map();
    too_few.copies = 5;
    BOOST_TEST(c.set(too_few, 0).status == 400U);

    c.now = 50'000'000;
    BOOST_TEST(c.set(pool_map(), 0).ok());
    st = c.meta.placement();
    BOOST_TEST((st.current.rule == placement_rule::rendezvous));
    BOOST_TEST(st.current.epoch == 1U);
    BOOST_REQUIRE(st.moving());
    BOOST_TEST((st.previous->rule == placement_rule::co_located));
    BOOST_TEST(st.set_ms == c.now);

    // No new map until the move ends.
    BOOST_TEST(c.set(placement_map{}, 1).status == 409U);

    index_command fin;
    fin.op = index_command::kind::finish_placement_move;
    fin.change_seq = 0;  // the old epoch
    BOOST_TEST(c.meta.propose(fin).status == 409U);
    fin.change_seq = 1;
    BOOST_TEST(c.meta.propose(fin).ok());
    st = c.meta.placement();
    BOOST_TEST(!st.moving());
    BOOST_TEST(st.current.epoch == 1U);
    BOOST_TEST(c.meta.propose(fin).ok());  // finishing twice is harmless

    BOOST_TEST(c.set(placement_map{}, 1).ok());
    BOOST_TEST(c.meta.placement().current.epoch == 2U);
}

BOOST_AUTO_TEST_CASE(reads_try_the_new_map_then_the_old) {
    placement_state st;
    st.current = pool_map();
    const std::vector<std::string> replicas{"n0", "n1", "n2"};
    const auto sha = sha_of(1);
    auto p = read_nodes(st, sha, replicas);
    BOOST_TEST(p.nodes.size() == 3U);
    st.previous = placement_map{};
    p = read_nodes(st, sha, replicas);
    BOOST_REQUIRE(p.nodes.size() == 6U);
    BOOST_TEST((std::vector<std::string>(p.nodes.begin(), p.nodes.begin() + 3) ==
                place(st.current, sha, replicas).nodes));
    BOOST_TEST((std::vector<std::string>(p.nodes.begin() + 3, p.nodes.end()) == replicas));
    BOOST_TEST(p.write_quorum == 2U);
}

BOOST_AUTO_TEST_CASE(the_view_caches_and_survives_a_failed_read) {
    std::uint64_t now = 1000;
    int reads = 0;
    bool fail = true;
    placement_state st;
    placement_view v(
        [&] {
            ++reads;
            if (fail) {
                throw metadata_unavailable("down");
            }
            return st;
        },
        {"n0"}, 100, [&] { return now; });
    BOOST_CHECK_THROW(v.state(), metadata_unavailable);  // never read yet
    fail = false;
    BOOST_TEST(v.state().current.epoch == 0U);
    BOOST_TEST(v.state().current.epoch == 0U);
    BOOST_TEST(reads == 2);

    st.current = pool_map();
    st.current.epoch = 1;
    now += 99;
    BOOST_TEST(v.state().current.epoch == 0U);  // still fresh
    now += 1;
    BOOST_TEST(v.state().current.epoch == 1U);
    BOOST_TEST(as_set(v.write_placement(sha_of(2))).size() == 3U);

    // A failed read keeps the copy; a forced one says so.
    fail = true;
    now += 100;
    BOOST_TEST(v.state().current.epoch == 1U);
    BOOST_CHECK_THROW(v.refresh(), metadata_unavailable);

    // Epochs never go back.
    fail = false;
    st.current = placement_map{};
    BOOST_TEST(v.refresh().current.epoch == 1U);
}

BOOST_AUTO_TEST_CASE(a_move_to_the_pool_and_back_releases_only_once_placed) {
    cluster c;
    std::vector<std::vector<chunk_ref>> manifests;
    for (std::uint32_t i = 0; i < 6; ++i) {
        manifests.push_back(c.put("k" + std::to_string(i), i + 1));
    }
    const auto& first = manifests[0][0].sha;
    BOOST_TEST((c.holders(first) == std::set<std::string>{"n0", "n1", "n2"}));

    // Co-located, nothing to do.
    auto idle = c.mover(std::nullopt);
    auto r = idle.run();
    BOOST_TEST(!r.proposed);
    BOOST_TEST(!r.moving);
    BOOST_TEST(r.sweep.released == 0U);
    // The report names what the pass placed on, for an evacuation to wait
    // on (task 19).
    BOOST_TEST((r.rule == placement_rule::co_located));
    BOOST_TEST((r.replicas == std::vector<std::string>{"n0", "n1", "n2"}));
    BOOST_TEST(r.sweep.placed());

    auto to_pool = c.mover(pool_map());
    r = to_pool.run();
    BOOST_TEST(r.proposed);
    BOOST_TEST(r.moving);
    BOOST_TEST(r.epoch == 1U);
    BOOST_TEST(!r.releasing);  // views may not have seen the move yet
    BOOST_TEST(r.sweep.repaired > 0U);
    BOOST_TEST(r.sweep.released == 0U);
    BOOST_TEST(r.sweep.misplaced > 0U);
    const auto target = as_set(place(pool_map(), first, c.replicas));
    auto both = target;
    both.insert({"n0", "n1", "n2"});
    BOOST_TEST((c.holders(first) == both));

    // Everything stays readable, and new writes go to the pool alone.
    for (std::uint32_t i = 0; i < 6; ++i) {
        BOOST_TEST((c.get("k" + std::to_string(i)) == make_bytes(150 * 1024, i + 1)));
    }
    c.now += 6 * second;  // the view's refresh interval
    const auto fresh = c.put("fresh", 99);
    BOOST_TEST((c.holders(fresh[0].sha) == as_set(place(pool_map(), fresh[0].sha, {}))));

    // Settled: the old copies go, but the move waits for the longest write.
    c.now += 2 * 5 * second + chunk_clock_skew_ms;
    r = to_pool.run();
    BOOST_TEST(r.releasing);
    BOOST_TEST(r.sweep.released > 0U);
    BOOST_TEST(r.sweep.misplaced == 0U);
    BOOST_TEST(r.sweep.placed());
    BOOST_TEST(!r.finished);
    BOOST_TEST(r.moving);
    BOOST_TEST((c.holders(first) == target));

    c.now += 15 * minute + chunk_clock_skew_ms;
    r = to_pool.run();
    BOOST_TEST(r.finished);
    BOOST_TEST(!r.moving);
    for (const auto& m : manifests) {
        for (const auto& ref : m) {
            BOOST_TEST((c.holders(ref.sha) == as_set(place(pool_map(), ref.sha, {}))));
        }
    }
    r = to_pool.run();  // the layout is already so
    BOOST_TEST(!r.proposed);
    BOOST_TEST(r.epoch == 1U);

    // A configured layout is only a new cluster's first: a node set up for
    // co-located placement does not undo the move.
    auto stale = c.mover(placement_map{});
    r = stale.run();
    BOOST_TEST(!r.proposed);
    BOOST_TEST(r.epoch == 1U);

    // And back, as the placement admin call does it: a new map against
    // the current epoch, which the mover then carries out.
    BOOST_TEST(c.set(placement_map{}, 1).ok());
    auto back = c.mover(std::nullopt);
    r = back.run();
    BOOST_TEST(r.moving);
    BOOST_TEST(r.epoch == 2U);
    c.now += 2 * 5 * second + chunk_clock_skew_ms + 15 * minute + chunk_clock_skew_ms;
    r = back.run();
    BOOST_TEST(r.finished);
    for (const auto& m : manifests) {
        for (const auto& ref : m) {
            BOOST_TEST((c.holders(ref.sha) == std::set<std::string>{"n0", "n1", "n2"}));
        }
    }
    for (std::uint32_t i = 0; i < 6; ++i) {
        BOOST_TEST((c.get("k" + std::to_string(i)) == make_bytes(150 * 1024, i + 1)));
    }
}

BOOST_AUTO_TEST_CASE(reads_find_chunks_the_move_has_not_reached) {
    cluster c;
    c.put("k", 5);
    const auto sha = c.meta.version(c.bucket_id, "k", std::nullopt)->content.manifest[0].sha;
    BOOST_TEST(c.set(pool_map(), 0).ok());
    c.now += 6 * second;  // the data path's view reads the catalog again
    BOOST_TEST(c.view->state().moving());
    const auto repairs = c.path->stats().repairs;
    BOOST_TEST((c.get("k") == make_bytes(150 * 1024, 5)));
    // The new nodes said "missing" first and were filled from the old ones.
    BOOST_TEST(c.path->stats().repairs > repairs);
    auto expect = as_set(place(pool_map(), sha, {}));
    expect.insert({"n0", "n1", "n2"});
    BOOST_TEST((c.holders(sha) == expect));
}

BOOST_AUTO_TEST_CASE(a_blob_node_down_keeps_the_old_copies_and_the_move) {
    cluster c;
    std::vector<chunk_ref> all;
    for (std::uint32_t i = 0; i < 4; ++i) {
        const auto m = c.put("k" + std::to_string(i), 10 + i);
        all.insert(all.end(), m.begin(), m.end());
    }
    auto to_pool = c.mover(pool_map());
    BOOST_TEST(to_pool.run().proposed);
    c.node("b1").down = true;
    c.now += 2 * 5 * second + chunk_clock_skew_ms + 15 * minute + chunk_clock_skew_ms;
    auto r = to_pool.run();
    BOOST_TEST(r.releasing);
    BOOST_TEST(r.sweep.unreachable_nodes == 1U);
    BOOST_TEST(r.sweep.misplaced > 0U);
    BOOST_TEST(!r.finished);
    BOOST_TEST(r.moving);
    for (const auto& ref : all) {
        const auto target = as_set(place(pool_map(), ref.sha, {}));
        const auto held = c.holders(ref.sha);
        if (target.contains("b1")) {
            // Still on every metadata node: b1's copy is not confirmed.
            BOOST_TEST(held.contains("n0"));
            BOOST_TEST(held.contains("n1"));
            BOOST_TEST(held.contains("n2"));
        } else {
            BOOST_TEST((held == target));
        }
    }

    c.node("b1").down = false;
    r = to_pool.run();
    BOOST_TEST(r.finished);
    for (const auto& ref : all) {
        BOOST_TEST((c.holders(ref.sha) == as_set(place(pool_map(), ref.sha, {}))));
    }
}

BOOST_AUTO_TEST_CASE(a_corrupt_new_copy_is_rewritten_before_the_old_one_goes) {
    cluster c;
    const auto m = c.put("k", 21, 32 * 1024);
    const auto& sha = m[0].sha;
    BOOST_TEST(c.set(pool_map(), 0).ok());
    // Every new node gets a copy; then one reads back damaged.
    const auto target = place(pool_map(), sha, {});
    const auto bytes = make_bytes(32 * 1024, 21);
    for (const auto& n : target.nodes) {
        BOOST_TEST(is_durable(c.node(n).write(sha, bytes)));
    }
    auto& victim = c.node(target.nodes[0]);
    victim.damaged = true;
    c.now += 2 * 5 * second + chunk_clock_skew_ms;
    auto mover = c.mover(std::nullopt);
    const auto r = mover.run();
    BOOST_TEST(r.sweep.repaired >= 1U);
    BOOST_TEST(r.sweep.released == 3U);  // n0, n1, n2
    BOOST_TEST(!victim.damaged);
    BOOST_TEST((c.holders(sha) == as_set(target)));
}

BOOST_AUTO_TEST_CASE(pool_writes_need_the_quorum_only) {
    cluster c;
    BOOST_TEST(c.set(pool_map(), 0).ok());
    c.now += 6 * second;
    const auto body = make_bytes(10 * 1024, 31);
    const auto sha = sha256_of(body);
    const auto target = place(pool_map(), sha, {});
    c.node(target.nodes[0]).down = true;
    auto w = c.path->write_body(body);
    BOOST_TEST(w.has_value());
    c.node(target.nodes[1]).down = true;
    BOOST_TEST(!c.path->write_body(make_bytes(10 * 1024, 31)).has_value());
}
