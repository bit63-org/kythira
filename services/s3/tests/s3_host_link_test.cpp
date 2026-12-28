// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file s3_host_link_test.cpp
/// @brief Blob nodes on metal hosts (`s3_placement.hpp` host fields and
///        cordons, `s3_host_link.hpp`; .kiro/specs/s3-compatible-storage/
///        task 24, Requirements 19.1-19.5).
///
/// The placement half: one blob node per host, copies spread across power
/// domains before racks, a cordoned node that takes nothing new but keeps
/// and serves what it holds, and a map codec that still writes the old
/// format when no node is on a metal host. The link half, on three
/// metadata nodes and five blob nodes over real chunk stores, the way
/// metal's registry leader drives it: hosts join once their nodes report,
/// enter the pool at `in_service`, are cordoned at once (during a move
/// too), drained by the background move with every object readable, and
/// moved between bare metal and a service VM and back. Refusals: a drain
/// that would leave fewer nodes than copies (a forced one goes through
/// with what it leaves short), an absence with one copy or too few
/// accepting nodes for the write quorum.

#define BOOST_TEST_MODULE s3_host_link_test
#include <boost/test/unit_test.hpp>

#include <kythira/s3/s3_data_path.hpp>
#include <kythira/s3/s3_host_link.hpp>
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
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

namespace fs = std::filesystem;
using kythira::chunk_sha;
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
               ("s3_host_link_test_" + std::to_string(::getpid()) + "_" + std::to_string(n++));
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

[[nodiscard]] auto as_set(const std::vector<std::string>& v) -> std::set<std::string> {
    return {v.begin(), v.end()};
}

/// A pool of `n` nodes "b0".. over racks r0.. (one each).
auto pool(std::size_t n, std::uint32_t copies = 3, std::uint32_t quorum = 2) -> placement_map {
    placement_map m;
    m.rule = placement_rule::rendezvous;
    for (std::size_t i = 0; i < n; ++i) {
        m.nodes.push_back({"b" + std::to_string(i), "r" + std::to_string(i), 1});
    }
    m.copies = copies;
    m.write_quorum = quorum;
    return m;
}

/// Metadata nodes n0-n2 and blob nodes "11".."15" on metal hosts 11-15,
/// a view, the data path, the sweeper and mover, and S3's host link.
struct cluster {
    temp_dir dir;
    std::vector<std::string> names{"n0", "n1", "n2", "11", "12", "13", "14", "15"};
    std::vector<std::string> replicas{"n0", "n1", "n2"};
    std::vector<std::unique_ptr<kythira::chunk_store>> stores;
    std::vector<std::unique_ptr<kythira::local_chunk_access>> locals;
    std::vector<chunk_copy> copies;
    std::vector<std::unique_ptr<chunk_inventory>> inventories;
    local_metadata meta;
    std::uint64_t now = 10'000'000;
    std::unique_ptr<placement_view> view;
    std::unique_ptr<data_path> path;
    std::unique_ptr<chunk_sweeper<local_metadata>> sweeper;
    std::unique_ptr<placement_mover<local_metadata>> mover;
    /// The blob nodes that answer with their host (enrolled and serving).
    std::map<std::uint64_t, std::string> reporting;
    std::unique_ptr<host_link<local_metadata>> link;
    std::uint64_t bucket_id = 0;

    cluster() {
        for (const auto& name : names) {
            kythira::chunk_store_options o;
            o._data_dir = dir.path / name;
            stores.push_back(std::make_unique<kythira::chunk_store>(o));
            locals.push_back(std::make_unique<kythira::local_chunk_access>(*stores.back()));
            copies.emplace_back(name, *locals.back());
            inventories.push_back(std::make_unique<chunk_inventory>(name, *locals.back()));
        }
        view = std::make_unique<placement_view>([this] { return meta.placement(); }, replicas,
                                                5 * second, [this] { return now; });
        data_path_options o;
        o.chunk_bytes = 64 * 1024;
        o.parallel_writes = false;
        path = std::make_unique<data_path>(view->writes(), resolver_for(copies), o);
        path->set_read_placement(view->reads());
        sweep_options so;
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
        placement_mover_options mo;
        mo.clock = [this] { return now; };
        mover = std::make_unique<placement_mover<local_metadata>>(meta, *sweeper, *view, mo);
        link = std::make_unique<host_link<local_metadata>>(
            meta,
            [this](std::uint64_t host) -> std::optional<std::string> {
                const auto it = reporting.find(host);
                return it == reporting.end() ? std::nullopt : std::optional{it->second};
            },
            [this] { return now; });
        index_command c;
        c.op = index_command::kind::create_bucket;
        c.now_ms = ++now;
        c.bucket = "b";
        c.owner = "acct";
        c.region = "us-east-1";
        BOOST_REQUIRE(meta.propose(c).ok());
        bucket_id = meta.bucket("b")->id;
    }

    [[nodiscard]] auto store(std::string_view name) -> kythira::chunk_store& {
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (names[i] == name) {
                return *stores[i];
            }
        }
        throw std::out_of_range("no node " + std::string(name));
    }

    auto put(const std::string& key, std::uint32_t seed) -> std::vector<chunk_ref> {
        const auto body = make_bytes(150 * 1024, seed);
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

    [[nodiscard]] auto readable(const std::string& key, std::uint32_t seed) -> bool {
        const auto v = meta.version(bucket_id, key, std::nullopt);
        if (!v) {
            return false;
        }
        std::vector<std::byte> out;
        const auto r = path->read_range(
            v->content, 0, v->content.size(),
            [&](std::span<const std::byte> b) { out.insert(out.end(), b.begin(), b.end()); });
        return r && out == make_bytes(150 * 1024, seed);
    }

    /// Every object so far is readable.
    std::map<std::string, std::uint32_t> objects;
    auto put_next() -> std::vector<chunk_ref> {
        const auto seed = static_cast<std::uint32_t>(objects.size() + 1);
        const auto key = "k" + std::to_string(seed);
        objects[key] = seed;
        return put(key, seed);
    }
    [[nodiscard]] auto all_readable() -> bool {
        bool ok = true;
        for (const auto& [k, seed] : objects) {
            if (!readable(k, seed)) {
                BOOST_TEST_MESSAGE("unreadable: " << k);
                ok = false;
            }
        }
        return ok;
    }

    /// Run the mover until no move is under way, with views refreshed and
    /// the settle and write windows passed; every object readable between
    /// runs.
    auto settle() -> void {
        for (int i = 0; i < 6; ++i) {
            now += 20 * minute;
            (void)view->refresh();
            BOOST_REQUIRE(all_readable());
            if (!mover->run().moving) {
                return;
            }
        }
        BOOST_FAIL("the move did not end");
    }

    [[nodiscard]] auto holders(const chunk_sha& sha) -> std::set<std::string> {
        std::set<std::string> out;
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (stores[i]->verify(sha)) {
                out.insert(names[i]);
            }
        }
        return out;
    }

    /// Chunks of every object held by `node`.
    [[nodiscard]] auto held_by(std::string_view node) -> std::size_t {
        std::size_t n = 0;
        for (const auto& [k, seed] : objects) {
            const auto v = meta.version(bucket_id, k, std::nullopt);
            for (const auto& c : v->content.manifest) {
                n += store(node).verify(c.sha) ? 1 : 0;
            }
        }
        return n;
    }

    /// Metal joins host `h` (its node reports) and puts it in service.
    auto bring_in(std::uint64_t h, std::string rack, std::string power) -> void {
        const host_facts f{.host_id = h,
                           .state = host_state::in_service,
                           .rack = std::move(rack),
                           .power_domain = std::move(power)};
        if (!reporting.contains(h)) {
            BOOST_TEST((link->join(f).status == link_status::pending));
        }
        reporting[h] = std::to_string(h);
        BOOST_TEST((link->join(f).status == link_status::done));
        for (int i = 0; i < 3; ++i) {
            if (link->refresh(f).status == link_status::done) {
                break;
            }
            settle();
        }
        BOOST_REQUIRE(node_on_host(meta.placement().current, h) != nullptr);
    }
};

[[nodiscard]] auto facts(std::uint64_t h, host_state s, std::string rack = "",
                         std::string power = "") -> host_facts {
    return {.host_id = h, .state = s, .rack = std::move(rack), .power_domain = std::move(power)};
}

}  // namespace

// ---- the placement half -----------------------------------------------------------

BOOST_AUTO_TEST_CASE(a_host_runs_at_most_one_blob_node) {
    auto m = pool(4);
    m.nodes[0].host_id = 7;
    m.nodes[1].host_id = 8;
    BOOST_CHECK_NO_THROW(validate(m));
    m.nodes[1].host_id = 7;
    BOOST_CHECK_THROW(validate(m), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(copies_spread_across_power_domains_before_racks) {
    // Six nodes in six racks, but only two power domains: pd-a holds four
    // racks. Without domains the three copies may land in one domain; with
    // them, every chunk has copies in both.
    auto m = pool(6);
    for (std::size_t i = 0; i < m.nodes.size(); ++i) {
        m.nodes[i].domain = i < 4 ? "pd-a" : "pd-b";
    }
    const std::vector<std::string> none;
    for (std::uint32_t seed = 1; seed <= 200; ++seed) {
        const auto p = place(m, sha_of(seed), none);
        BOOST_REQUIRE(p.nodes.size() == 3U);
        std::set<std::string> domains;
        std::set<std::string> racks;
        for (const auto& id : p.nodes) {
            const auto& n = *std::ranges::find(m.nodes, id, &blob_node::id);
            domains.insert(n.domain);
            racks.insert(n.group);
        }
        BOOST_TEST(domains.size() == 2U);
        BOOST_TEST(racks.size() == 3U);
    }
}

BOOST_AUTO_TEST_CASE(placement_without_metal_fields_is_unchanged) {
    // A map with no host, domain or cordon places exactly as before task
    // 24 (best node per group, then the rest) and encodes as format 1.
    auto m = pool(4);
    m.nodes[3].group = "r0";
    const std::vector<std::string> none;
    for (std::uint32_t seed = 1; seed <= 50; ++seed) {
        const auto sha = sha_of(seed);
        const auto p = place(m, sha, none);
        BOOST_TEST(p.keep.empty());
        // The first copies are in distinct groups.
        std::set<std::string> groups;
        for (std::size_t i = 0; i < 3; ++i) {
            groups.insert(std::ranges::find(m.nodes, p.nodes[i], &blob_node::id)->group);
        }
        BOOST_TEST(groups.size() == 3U);
    }
    BOOST_TEST(codec::encode_placement_map(m).front() == '\x01');
    placement_state st;
    st.current = m;
    BOOST_TEST(codec::encode_placement(st).front() == '\x01');
}

BOOST_AUTO_TEST_CASE(the_metal_fields_round_trip_in_format_2) {
    placement_state st;
    st.current = pool(4);
    st.current.epoch = 3;
    st.current.nodes[1].host_id = 42;
    st.current.nodes[1].domain = "pd-7";
    st.current.nodes[2].cordoned = true;
    st.previous = pool(3);
    st.set_ms = 99;
    const auto bytes = codec::encode_placement(st);
    BOOST_TEST(bytes.front() == '\x02');
    BOOST_TEST((codec::decode_placement(bytes) == st));
    const auto map = codec::encode_placement_map(st.current);
    BOOST_TEST(map.front() == '\x02');
    BOOST_TEST((codec::decode_placement_map(map) == st.current));
    auto bad = map;
    bad[0] = '\x03';
    BOOST_CHECK_THROW(codec::decode_placement_map(bad), index_format_error);
}

BOOST_AUTO_TEST_CASE(a_cordoned_node_takes_nothing_new_and_keeps_what_it_has) {
    auto m = pool(5);
    const std::vector<std::string> none;
    auto cordoned = m;
    BOOST_REQUIRE(set_cordon(cordoned, "b2", true));
    BOOST_TEST(!set_cordon(cordoned, "nope", true));
    int kept = 0;
    for (std::uint32_t seed = 1; seed <= 100; ++seed) {
        const auto sha = sha_of(seed);
        const auto before = place(m, sha, none);
        const auto p = place(cordoned, sha, none);
        BOOST_TEST(p.nodes.size() == 3U);
        BOOST_TEST((std::ranges::find(p.nodes, "b2") == p.nodes.end()));
        const bool home = std::ranges::find(before.nodes, "b2") != before.nodes.end();
        BOOST_TEST(p.keeps("b2") == home);
        kept += home ? 1 : 0;
        // A read looks at the targets, then the cordoned copy, and repairs
        // only the targets.
        placement_state st;
        st.current = cordoned;
        const auto r = read_nodes(st, sha, none);
        BOOST_TEST(r.nodes.size() == (home ? 4U : 3U));
        BOOST_TEST(r.keeps("b2") == home);
    }
    BOOST_TEST(kept > 0);

    // With too few accepting nodes for a write quorum the cordon is not
    // honoured for writes.
    auto tight = pool(3);
    BOOST_REQUIRE(set_cordon(tight, "b0", true));
    BOOST_REQUIRE(set_cordon(tight, "b1", true));
    const auto p = place(tight, sha_of(1), none);
    BOOST_TEST(p.nodes.size() == 3U);
    BOOST_TEST(p.keep.empty());
}

BOOST_AUTO_TEST_CASE(cordoning_applies_in_place_even_during_a_move) {
    cluster c;
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(pool(4));
    set.change_seq = 0;
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    BOOST_REQUIRE(c.meta.placement().moving());

    index_command cordon;
    cordon.op = index_command::kind::cordon_blob_node;
    cordon.key = "b1";
    cordon.change_seq = 0;  // stale
    BOOST_TEST(c.meta.propose(cordon).status == 409U);
    cordon.change_seq = 1;
    BOOST_TEST(c.meta.propose(cordon).ok());
    const auto st = c.meta.placement();
    BOOST_TEST(st.current.epoch == 1U);  // no new epoch
    BOOST_TEST(st.moving());
    BOOST_TEST(std::ranges::find(st.current.nodes, "b1", &blob_node::id)->cordoned);
    cordon.key = "nope";
    BOOST_TEST(c.meta.propose(cordon).status == 400U);
}

// ---- the link half -------------------------------------------------------------

BOOST_AUTO_TEST_CASE(hosts_join_once_reported_and_enter_the_pool_in_service) {
    cluster c;
    // Co-located placement: nothing to do for refreshes and absences.
    BOOST_TEST((c.link->refresh(facts(11, host_state::in_service)).status == link_status::done));
    BOOST_TEST((c.link->absence(facts(11, host_state::cordoned)).status == link_status::done));

    // The operator starts the pool with three of the nodes, no hosts yet.
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    for (int i = 0; i < 4; ++i) {
        c.put_next();
    }

    // A host whose node has not reported waits; before service it is not
    // in the pool.
    const auto f14 = facts(14, host_state::before_service, "r4", "pd-b");
    BOOST_TEST((c.link->join(f14).status == link_status::pending));
    c.reporting[14] = "14";
    BOOST_TEST((c.link->join(f14).status == link_status::done));
    BOOST_TEST((c.link->refresh(f14).status == link_status::done));
    BOOST_TEST(node_on_host(c.meta.placement().current, 14) == nullptr);

    // In service, each node takes its host, rack and power domain; the
    // operator's entries are matched by the id the node reported.
    c.bring_in(11, "r1", "pd-a");
    c.bring_in(12, "r2", "pd-a");
    c.bring_in(13, "r3", "pd-b");
    c.bring_in(14, "r4", "pd-b");
    c.settle();
    const auto st = c.meta.placement();
    BOOST_TEST(st.current.nodes.size() == 4U);
    const auto* n12 = node_on_host(st.current, 12);
    BOOST_REQUIRE(n12 != nullptr);
    BOOST_TEST(n12->id == "12");
    BOOST_TEST(n12->group == "r2");
    BOOST_TEST(n12->domain == "pd-a");
    BOOST_TEST(c.all_readable());
    // A refresh with nothing new changes nothing.
    const auto epoch = st.current.epoch;
    BOOST_TEST((c.link->refresh(facts(12, host_state::in_service, "r2", "pd-a")).status ==
                link_status::done));
    BOOST_TEST(c.meta.placement().current.epoch == epoch);
}

BOOST_AUTO_TEST_CASE(a_cordon_stops_new_chunks_and_a_drain_moves_the_rest) {
    cluster c;
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    for (std::uint64_t h = 11; h <= 15; ++h) {
        c.bring_in(h, "r" + std::to_string(h), h % 2 == 0 ? "pd-a" : "pd-b");
    }
    c.settle();
    for (int i = 0; i < 8; ++i) {
        c.put_next();
    }
    const auto before = c.held_by("13");
    BOOST_REQUIRE(before > 0U);

    // Cordoned: at once, nothing new, and the sweeper releases nothing.
    BOOST_TEST((c.link->refresh(facts(13, host_state::cordoned, "r13", "pd-b")).status ==
                link_status::done));
    BOOST_TEST(node_on_host(c.meta.placement().current, 13)->cordoned);
    c.now += 6 * second;
    for (int i = 0; i < 8; ++i) {
        for (const auto& ref : c.put_next()) {
            BOOST_TEST(!c.store("13").verify(ref.sha));
        }
    }
    c.now += 20 * minute;
    const auto r = c.mover->run();
    BOOST_TEST(r.sweep.placed());
    BOOST_TEST(c.held_by("13") == before);
    BOOST_TEST(c.all_readable());

    // An absence is fine: three copies, four accepting nodes.
    BOOST_TEST((c.link->absence(facts(13, host_state::cordoned)).status == link_status::done));

    // Draining: out of the pool, pending while the move runs, then done.
    const auto f = facts(13, host_state::cordoned, "r13", "pd-b");
    BOOST_TEST((c.link->drain(f, false).status == link_status::pending));
    BOOST_TEST(c.meta.placement().moving());
    BOOST_TEST((c.link->drain(f, false).status == link_status::pending));
    BOOST_TEST((c.link->absence(f).status == link_status::pending));
    c.settle();
    BOOST_TEST((c.link->drain(f, false).status == link_status::done));
    BOOST_TEST(c.held_by("13") == 0U);
    BOOST_TEST(c.all_readable());
    // Every chunk still has three copies on the four nodes left.
    for (const auto& [k, seed] : c.objects) {
        const auto v = c.meta.version(c.bucket_id, k, std::nullopt);
        for (const auto& ref : v->content.manifest) {
            auto h = c.holders(ref.sha);
            h.erase("13");
            BOOST_TEST(h.size() == 3U);
        }
    }
    // Retired by metal afterwards: nothing more to do.
    BOOST_TEST((c.link->refresh(facts(13, host_state::retired)).status == link_status::done));
}

BOOST_AUTO_TEST_CASE(a_drain_that_would_leave_too_few_nodes_is_refused_unless_forced) {
    cluster c;
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    for (std::uint64_t h = 11; h <= 13; ++h) {
        c.bring_in(h, "r" + std::to_string(h), "pd");
    }
    c.settle();
    c.put_next();
    const auto f = facts(12, host_state::cordoned);
    const auto refused = c.link->drain(f, false);
    BOOST_TEST((refused.status == link_status::refused));
    BOOST_TEST(refused.detail.find("no target") != std::string::npos);
    const auto forced = c.link->drain(f, true);
    BOOST_TEST((forced.status == link_status::done));
    BOOST_TEST(forced.degraded.size() == 1U);
    BOOST_TEST(node_on_host(c.meta.placement().current, 12)->cordoned);
    // Lost: it cannot leave a pool this small, and stays cordoned.
    const auto lost = c.link->refresh(facts(12, host_state::lost));
    BOOST_TEST((lost.status == link_status::done));
    BOOST_TEST(node_on_host(c.meta.placement().current, 12) != nullptr);
    // A cordon with only two accepting nodes still lets writes through.
    c.put_next();
    BOOST_TEST(c.all_readable());
    // An absence of another node now would stop writes.
    BOOST_TEST((c.link->absence(facts(11, host_state::cordoned)).status == link_status::refused));
}

BOOST_AUTO_TEST_CASE(one_copy_pools_refuse_an_absence) {
    cluster c;
    auto first = pool(0, 1, 1);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    c.bring_in(11, "r1", "");
    c.settle();
    BOOST_TEST((c.link->absence(facts(11, host_state::cordoned)).status == link_status::refused));
}

BOOST_AUTO_TEST_CASE(a_host_moves_between_bare_metal_and_a_service_vm_and_back) {
    // Requirement 19.5: host 13's blob node moves from a bare-metal
    // s3_storage host to an S3 service VM on the same host (a role change:
    // metal drains S3, wipes, and hands the host back) and back again. The
    // node keeps its id and host, so each move is a drain, an absence from
    // the pool, and a rejoin, with every object readable throughout and
    // the move putting chunks back on it.
    cluster c;
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    for (std::uint64_t h = 11; h <= 14; ++h) {
        c.bring_in(h, "r" + std::to_string(h), "pd");
    }
    c.settle();
    for (int i = 0; i < 6; ++i) {
        c.put_next();
    }

    for (int leg = 0; leg < 2; ++leg) {
        BOOST_TEST_CONTEXT("leg " << leg) {
            const auto f = facts(13, host_state::cordoned, "r13", "pd");
            BOOST_TEST((c.link->refresh(f).status == link_status::done));
            BOOST_TEST((c.link->drain(f, false).status == link_status::pending));
            c.put_next();  // load during the move
            c.settle();
            BOOST_TEST((c.link->drain(f, false).status == link_status::done));
            BOOST_TEST(c.held_by("13") == 0U);
            // Wiped and reprovisioned in the other placement: its node is
            // new and has not reported yet.
            c.reporting.erase(13);
            const auto back = facts(13, host_state::in_service, "r13", "pd");
            BOOST_TEST((c.link->join(back).status == link_status::pending));
            c.put_next();
            c.reporting[13] = "13";
            BOOST_TEST((c.link->join(back).status == link_status::done));
            BOOST_TEST((c.link->refresh(back).status == link_status::done));
            c.put_next();
            c.settle();
            BOOST_TEST(c.held_by("13") > 0U);
            BOOST_TEST(c.all_readable());
        }
    }
}

BOOST_AUTO_TEST_CASE(a_lost_host_leaves_the_pool_and_its_chunks_are_copied_back) {
    cluster c;
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    c.settle();
    for (std::uint64_t h = 11; h <= 14; ++h) {
        c.bring_in(h, "r" + std::to_string(h), "pd");
    }
    c.settle();
    for (int i = 0; i < 5; ++i) {
        c.put_next();
    }
    BOOST_TEST((c.link->refresh(facts(14, host_state::lost)).status == link_status::done));
    BOOST_TEST(node_on_host(c.meta.placement().current, 14) == nullptr);
    BOOST_TEST(c.meta.placement().moving());
    c.settle();
    for (const auto& [k, seed] : c.objects) {
        const auto v = c.meta.version(c.bucket_id, k, std::nullopt);
        for (const auto& ref : v->content.manifest) {
            auto h = c.holders(ref.sha);
            h.erase("14");
            BOOST_TEST(h.size() == 3U);
        }
    }
    BOOST_TEST(c.all_readable());
}

BOOST_AUTO_TEST_CASE(a_new_map_waits_for_the_move_under_way) {
    cluster c;
    auto first = pool(0);
    first.nodes = {{"11", "x", 1}, {"12", "x", 1}, {"13", "x", 1}};
    index_command set;
    set.op = index_command::kind::set_placement;
    set.document = codec::encode_placement_map(first);
    set.now_ms = c.now;
    BOOST_REQUIRE(c.meta.propose(set).ok());
    BOOST_REQUIRE(c.meta.placement().moving());
    c.reporting[11] = "11";
    const auto f = facts(11, host_state::in_service, "r1", "pd");
    const auto a = c.link->refresh(f);
    BOOST_TEST((a.status == link_status::pending));
    BOOST_TEST(a.detail.find("move under way") != std::string::npos);
    // A cordon does not wait.
    BOOST_TEST((c.link->refresh(facts(11, host_state::cordoned)).status == link_status::done));
    c.settle();
    BOOST_TEST((c.link->refresh(f).status == link_status::done));
    BOOST_TEST(!node_on_host(c.meta.placement().current, 11)->cordoned);
}

// ---- what blob nodes report (task 24b) -----------------------------------------

BOOST_AUTO_TEST_CASE(a_blob_report_decodes_strictly) {
    const blob_report r{"13", 13};
    BOOST_TEST((decode_blob_report(encode_blob_report(r)) == r));
    BOOST_TEST(!decode_blob_report("not json"));
    BOOST_TEST(!decode_blob_report(R"({"node":"13"})"));
    BOOST_TEST(!decode_blob_report(R"({"node":"","host_id":13})"));
    BOOST_TEST(!decode_blob_report(R"({"node":"13","host_id":-1})"));
    BOOST_TEST(!decode_blob_report(R"({"node":"13","host_id":"13"})"));
    BOOST_TEST(!decode_blob_report(R"({"node":"13","host_id":13,"extra":1})"));
}

BOOST_AUTO_TEST_CASE(the_report_cache_asks_every_node_and_forgets_after_a_while) {
    std::uint64_t now = 0;
    int asks = 0;
    std::map<std::string, std::optional<std::pair<unsigned, std::string>>> answers{
        {"11", std::pair{200U, encode_blob_report({"11", 11})}},
        {"12", std::pair{200U, encode_blob_report({"99", 12})}},  // not itself
        {"13", std::nullopt},                                     // down
        {"14", std::pair{200U, encode_blob_report({"14", 0})}},   // not on metal
    };
    blob_report_cache cache(
        {{"11", "u11"}, {"12", "u12"}, {"13", "u13"}, {"14", "u14"}},
        [&](const std::string& node, const std::string&) {
            ++asks;
            return answers.at(node);
        },
        1000, [&] { return now; });
    BOOST_TEST((cache(11) == std::optional<std::string>{"11"}));
    BOOST_TEST(asks == 4);
    BOOST_TEST(!cache(12));
    BOOST_TEST(!cache(13));
    BOOST_TEST(asks == 4);  // one round answers them all
    answers["13"] = std::pair{200U, encode_blob_report({"13", 13})};
    BOOST_TEST(!cache(13));
    now += 1000;
    BOOST_TEST((cache(13) == std::optional<std::string>{"13"}));
    BOOST_TEST(asks == 8);
    // A node that stops answering stops counting as reported.
    answers["11"] = std::nullopt;
    now += 1000;
    BOOST_TEST(!cache(11));
}
