// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ec2-controller-scale task 10: usage reports on a stream. The module's
// own segment log and the Kinesis variant, committed totals, the metering
// worker's delta rules and exactly-once flushes across crashes, and the
// fleet decorator: usage acknowledged after the stream write, the
// inventory digest short-circuit, and migration between the Raft path and
// the stream with acknowledgements that stay gap-free.

#define BOOST_TEST_MODULE ec2_usage_stream_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_usage_metering.hpp>
#include <kythira/ec2/ec2_usage_stream.hpp>

#include "ec2_fleet_test_support.hpp"

#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
using namespace kythira::ec2::test::fleet;

namespace {

struct temp_dir {
    std::filesystem::path path;
    temp_dir() {
        static int n = 0;
        path = std::filesystem::temp_directory_path() /
               ("ec2_usage_" + std::to_string(::getpid()) + "_" + std::to_string(++n));
        std::filesystem::remove_all(path);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

auto rec(std::uint64_t server, std::uint64_t seq, std::size_t payload = 16) -> ec2::usage_record {
    return {._server_id = server,
            ._boot_id = 100,
            ._report_seq = seq,
            ._received_ms = 1000,
            ._report = std::vector<std::byte>(payload, std::byte{0x5A})};
}

auto read_all(ec2::usage_stream& s, std::uint32_t part, std::string& cursor)
    -> std::vector<ec2::usage_record> {
    std::vector<ec2::usage_record> out;
    for (;;) {
        auto got = s.read(part, cursor, 7);
        cursor = got._next;
        if (got._records.empty()) {
            return out;
        }
        out.insert(out.end(), got._records.begin(), got._records.end());
    }
}

auto group_usage(std::vector<p::GroupUsageEntry> entries) -> p::ReportBody {
    return p::GroupUsage{.entries = std::move(entries)};
}

auto entry(std::uint64_t nic, std::uint64_t frames, std::uint64_t bytes, bool detached = false,
           std::uint64_t attachment = 1) -> p::GroupUsageEntry {
    p::GroupUsageEntry e;
    e.slot = 1;
    e.nic_id = nic;
    e.vni = 4242;
    e.detached = detached;
    e.attachment = attachment;
    e.frames = frames;
    e.bytes = bytes;
    return e;
}

auto usage_rec(std::uint64_t server, std::uint64_t boot, std::uint64_t seq, std::int64_t ms,
               p::ReportBody body) -> ec2::usage_record {
    return {._server_id = server,
            ._boot_id = boot,
            ._report_seq = seq,
            ._received_ms = ms,
            ._report = report_bytes(server, seq, std::move(body))};
}

/// An in-memory checkpoint store that can be made to fail.
struct memory_store final : ec2::metering_checkpoint_store {
    std::optional<std::vector<std::byte>> saved;
    int fail_next = 0;
    auto save(std::span<const std::byte> bytes) -> bool override {
        if (fail_next > 0) {
            --fail_next;
            return false;
        }
        saved = std::vector<std::byte>(bytes.begin(), bytes.end());
        return true;
    }
    [[nodiscard]] auto load() const -> std::optional<std::vector<std::byte>> override {
        return saved;
    }
};

/// The account group's totals, behind a sink that can lose answers.
struct totals_group {
    ec2::usage_totals totals;
    int lose_before = 0;  ///< the proposal never commits
    int lose_after = 0;   ///< it commits, the answer is lost
    auto sink() -> ec2::usage_totals_sink {
        return [this](const ec2::usage_totals_commit& c) {
            if (lose_before > 0) {
                --lose_before;
                return false;
            }
            // The group's command path: encoded, decoded, applied.
            (void)totals.apply(ec2::decode_usage_totals_commit(ec2::encode_usage_totals_commit(c)));
            if (lose_after > 0) {
                --lose_after;
                return false;
            }
            return true;
        };
    }
};

auto nic_owner(std::uint64_t nic) -> std::optional<std::string> {
    if (nic == 9) {
        return std::nullopt;  // a NIC the catalog no longer knows
    }
    return "acct-" + std::to_string(nic % 3);
}

auto worker_config() -> ec2::metering_config {
    return {._worker = "meter/0-3", ._first = 0, ._last = 3, ._flush_every_ms = 60'000};
}

/// An in-memory Kinesis stream with evenly split shards.
struct fake_kinesis final : ec2::kinesis_client {
    std::uint32_t shards = 4;
    std::vector<std::vector<got>> data = std::vector<std::vector<got>>(4);
    std::vector<entry> last_put;
    std::uint64_t next = 1;
    bool fail = false;
    [[nodiscard]] auto shard_count() const -> std::uint32_t override { return shards; }
    auto put_records(std::span<const entry> entries) -> bool override {
        if (fail) {
            return false;
        }
        for (const auto& e : entries) {
            BOOST_REQUIRE(e._explicit_hash_key.has_value());
            // The shard whose range starts at or below the key.
            std::uint32_t shard = 0;
            for (std::uint32_t s = 0; s < shards; ++s) {
                const auto start = ec2::kinesis_usage_stream::hash_key_of(s, shards);
                const auto& k = *e._explicit_hash_key;
                if (k.size() > start.size() || (k.size() == start.size() && k >= start)) {
                    shard = s;
                }
            }
            data[shard].push_back({._sequence = std::to_string(next++), ._data = e._data});
            last_put.push_back(e);
        }
        return true;
    }
    auto get_records(std::uint32_t shard, std::string_view after, std::size_t limit)
        -> std::vector<got> override {
        std::vector<got> out;
        const auto a = after.empty() ? 0 : std::stoull(std::string{after});
        for (const auto& g : data.at(shard)) {
            if (std::stoull(g._sequence) > a && out.size() < limit) {
                out.push_back(g);
            }
        }
        return out;
    }
};

}  // namespace

// ---- the module's own log --------------------------------------------------

BOOST_AUTO_TEST_CASE(usage_log_keeps_order_per_server_across_reopen) {
    temp_dir d;
    {
        ec2::usage_log log{d.path, {._partitions = 4, ._segment_bytes = 256, ._fsync = false}};
        for (std::uint64_t seq = 1; seq <= 30; ++seq) {
            // One append is one write into one segment; rolls come between.
            BOOST_REQUIRE(log.append(std::vector{rec(1, seq), rec(5, seq), rec(2, seq)}));
        }
        BOOST_TEST(log.segments(1) > 1U);  // it rolled
    }
    ec2::usage_log log{d.path, {._partitions = 4, ._segment_bytes = 256, ._fsync = false}};
    std::string cursor;
    const auto got = read_all(log, 1, cursor);
    BOOST_REQUIRE(got.size() == 60U);
    std::map<std::uint64_t, std::uint64_t> last;
    for (const auto& r : got) {
        BOOST_TEST(r._report_seq == last[r._server_id] + 1);
        last[r._server_id] = r._report_seq;
    }
    std::string c2;
    BOOST_TEST(read_all(log, 2, c2).size() == 30U);
    // A cursor at the end reads nothing until more arrives.
    BOOST_TEST(log.read(1, cursor, 10)._records.empty());
    BOOST_REQUIRE(log.append(std::vector{rec(1, 31)}));
    const auto more = log.read(1, cursor, 10);
    BOOST_REQUIRE(more._records.size() == 1U);
    BOOST_TEST(more._records[0]._report_seq == 31U);
}

BOOST_AUTO_TEST_CASE(usage_log_cuts_a_torn_tail_and_trims_whole_segments) {
    temp_dir d;
    const ec2::usage_log_config cfg{._partitions = 1, ._segment_bytes = 200, ._fsync = false};
    std::string mid;
    {
        ec2::usage_log log{d.path, cfg};
        for (std::uint64_t seq = 1; seq <= 20; ++seq) {
            BOOST_REQUIRE(log.append(std::vector{rec(1, seq)}));
        }
        // Read 10 to get a cursor in the middle.
        mid = log.read(0, "", 10)._next;
    }
    // A crash mid-append: half a record at the end of the last segment.
    std::filesystem::path last;
    for (const auto& e : std::filesystem::directory_iterator{d.path / "0"}) {
        last = std::max(last, e.path());
    }
    {
        std::ofstream f{last, std::ios::binary | std::ios::app};
        const char torn[] = {0, 0, 0, 90, 1, 2, 3};
        f.write(torn, sizeof torn);
    }
    ec2::usage_log log{d.path, cfg};
    std::string cursor;
    BOOST_TEST(read_all(log, 0, cursor).size() == 20U);
    // The next append lands where the torn bytes were.
    BOOST_REQUIRE(log.append(std::vector{rec(1, 21)}));
    BOOST_TEST(log.read(0, cursor, 5)._records.size() == 1U);

    const auto before = log.kept_bytes();
    const auto segs = log.segments(0);
    log.trim(0, mid);
    BOOST_TEST(log.segments(0) < segs);
    BOOST_TEST(log.kept_bytes() < before);
    // Everything from the cursor on is still there.
    std::string from = mid;
    const auto rest = read_all(log, 0, from);
    BOOST_REQUIRE(rest.size() == 11U);
    BOOST_TEST(rest.front()._report_seq == 11U);
}

// ---- Kinesis ---------------------------------------------------------------

BOOST_AUTO_TEST_CASE(kinesis_stream_pins_partitions_to_shards) {
    BOOST_TEST(ec2::kinesis_usage_stream::hash_key_of(0, 4) == "0");
    BOOST_TEST(ec2::kinesis_usage_stream::hash_key_of(1, 2) ==
               "170141183460469231731687303715884105728");  // 2^127
    BOOST_TEST(ec2::kinesis_usage_stream::hash_key_of(3, 4) ==
               "255211775190703847597530955573826158592");  // 3 * 2^126

    fake_kinesis k;
    ec2::kinesis_usage_stream s{k};
    BOOST_TEST(s.partitions() == 4U);
    std::vector<ec2::usage_record> batch;
    for (std::uint64_t server = 1; server <= 12; ++server) {
        batch.push_back(rec(server, 1));
    }
    BOOST_REQUIRE(s.append(batch));
    BOOST_TEST(k.last_put.front()._partition_key == "1");
    for (std::uint32_t part = 0; part < 4; ++part) {
        std::string cursor;
        const auto got = read_all(s, part, cursor);
        BOOST_TEST(got.size() == 3U);
        for (const auto& r : got) {
            BOOST_TEST(s.partition_of(r._server_id) == part);
        }
    }
    k.fail = true;
    BOOST_TEST(!s.append(batch));
}

// ---- totals ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(totals_apply_once_per_worker_sequence) {
    ec2::usage_totals t;
    ec2::usage_totals_commit c{._worker = "w", ._sequence = 1, ._add = {{{"a", 0, "m"}, 5}}};
    BOOST_TEST(t.apply(c));
    BOOST_TEST(!t.apply(c));  // a retry
    c._sequence = 2;
    BOOST_TEST(t.apply(c));
    BOOST_TEST(t.total("a", 0, "m") == 10U);
    // Another worker's sequence 1 is its own.
    BOOST_TEST(t.apply({._worker = "x", ._sequence = 1, ._add = {{{"a", 3'600'000, "m"}, 1}}}));

    ec2::usage_totals back;
    back.restore(t.snapshot());
    BOOST_TEST(back.snapshot() == t.snapshot());
    BOOST_TEST(back.last_applied("w") == 2U);
    BOOST_TEST(back.drop_before(3'600'000) == 1U);
    BOOST_TEST(back.total("a", 0, "m") == 0U);
    BOOST_TEST(back.total("a", 3'600'000, "m") == 1U);
}

// ---- metering --------------------------------------------------------------

BOOST_AUTO_TEST_CASE(metering_turns_readings_into_deltas) {
    temp_dir d;
    ec2::usage_log log{d.path, {._partitions = 4, ._fsync = false}};
    memory_store store;
    totals_group g;
    ec2::metering_worker w{log, store, g.sink(), nic_owner, {}, worker_config()};
    constexpr std::int64_t h0 = 7 * 3'600'000;
    constexpr std::int64_t h1 = 8 * 3'600'000;

    std::vector<ec2::usage_record> in{
        // First readings count from zero.
        usage_rec(1, 100, 1, h0 + 10, group_usage({entry(4, 10, 1000), entry(5, 1, 100)})),
        usage_rec(1, 100, 2, h0 + 20, group_usage({entry(4, 15, 1500)})),
        // A replay of 2 is dropped.
        usage_rec(1, 100, 2, h0 + 25, group_usage({entry(4, 15, 1500)})),
        // Lower than before: a fault, billed as zero, new baseline.
        usage_rec(1, 100, 3, h1 + 1, group_usage({entry(4, 3, 300)})),
        usage_rec(1, 100, 4, h1 + 2, group_usage({entry(4, 4, 400)})),
        // NIC 5 detaches: its last reading, then a new attachment starts at zero.
        usage_rec(1, 100, 5, h1 + 3, group_usage({entry(5, 2, 200, true)})),
        usage_rec(1, 100, 6, h1 + 4, group_usage({entry(5, 1, 50, false, 2)})),
        // Server 2 has no known owner for NIC 9.
        usage_rec(2, 300, 1, h1 + 5, group_usage({entry(9, 7, 700)})),
    };
    BOOST_REQUIRE(log.append(in));
    BOOST_TEST(w.poll() == in.size());
    BOOST_TEST(w.duplicates() == 1U);
    BOOST_TEST(w.faults() == 2U);  // frames and bytes of NIC 4

    BOOST_REQUIRE(w.flush(h1 + 60'000));
    const auto& t = g.totals;
    // acct-1 owns NIC 4: 10 + 5 frames in h0; 0 (fault) + 1 in h1.
    BOOST_TEST(t.total("acct-1", h0, "multicast_frames") == 15U);
    BOOST_TEST(t.total("acct-1", h0, "multicast_bytes") == 1500U);
    BOOST_TEST(t.total("acct-1", h1, "multicast_frames") == 1U);
    BOOST_TEST(t.total("acct-1", h1, "multicast_bytes") == 100U);
    // acct-2 owns NIC 5: 1 + 1 (detach) + 1 (new attachment) frames.
    BOOST_TEST(t.total("acct-2", h0, "multicast_frames") == 1U);
    BOOST_TEST(t.total("acct-2", h1, "multicast_frames") == 2U);
    BOOST_TEST(t.total("unattributed", h1, "multicast_bytes") == 700U);
    BOOST_TEST(t.faults() == 2U);
    BOOST_TEST(w.committed_sequence() == 1U);

    // A new boot of server 1 restarts its counters: the first reading is new.
    BOOST_REQUIRE(log.append(std::vector{
        usage_rec(1, 200, 1, h1 + 70'000, group_usage({entry(4, 2, 20)})),
        // A late replay of the old boot is still dropped.
        usage_rec(1, 100, 6, h1 + 70'001, group_usage({entry(4, 99, 9900)})),
    }));
    BOOST_TEST(w.poll() == 2U);
    BOOST_TEST(w.duplicates() == 2U);
    BOOST_REQUIRE(w.flush(h1 + 130'000));
    BOOST_TEST(t.total("acct-1", h1, "multicast_frames") == 3U);
    // Only what a flush saw is billed: no flush until the minute is up.
    BOOST_REQUIRE(log.append(
        std::vector{usage_rec(1, 200, 2, h1 + 140'000, group_usage({entry(4, 3, 30)}))}));
    w.poll();
    BOOST_REQUIRE(w.flush(h1 + 150'000));
    BOOST_TEST(t.total("acct-1", h1, "multicast_frames") == 3U);
    BOOST_TEST(w.open_totals()._add.size() == 2U);
}

BOOST_AUTO_TEST_CASE(metering_edge_bytes_by_address) {
    temp_dir d;
    ec2::usage_log log{d.path, {._partitions = 4, ._fsync = false}};
    memory_store store;
    totals_group g;
    ec2::metering_worker w{
        log,
        store,
        g.sink(),
        nic_owner,
        [](std::uint8_t, const std::array<std::byte, 16>& a) -> std::optional<std::string> {
            return "edge-" + std::to_string(static_cast<int>(a[3]));
        },
        worker_config()};
    p::EdgeUsage u{.slot = 2, .epoch = 9, .entries = {}};
    p::EdgeUsageEntry e;
    e.address[0] = std::byte{203};
    e.address[3] = std::byte{7};
    e.bytes_out = 5000;
    e.bytes_in = 300;
    u.entries.push_back(e);
    BOOST_REQUIRE(log.append(std::vector{usage_rec(3, 1, 1, 0, u)}));
    u.entries[0].bytes_out = 6000;
    BOOST_REQUIRE(log.append(std::vector{usage_rec(3, 1, 2, 0, u)}));
    // A new epoch restarts the counters.
    u.epoch = 10;
    u.entries[0].bytes_out = 100;
    BOOST_REQUIRE(log.append(std::vector{usage_rec(3, 1, 3, 0, u)}));
    w.poll();
    BOOST_REQUIRE(w.flush(0, true));
    BOOST_TEST(g.totals.total("edge-7", 0, "edge_bytes_out") == 6100U);
    BOOST_TEST(g.totals.total("edge-7", 0, "edge_bytes_in") == 600U);
    BOOST_TEST(g.totals.faults() == 0U);
}

BOOST_AUTO_TEST_CASE(metering_bills_exactly_once_across_crashes) {
    // Random readings from 6 servers, workers that crash at random points
    // (checkpoint saves and totals commits failing or losing their answer),
    // and replays: the totals equal a straight computation over the
    // readings, every seed.
    for (std::uint32_t seed = 1; seed <= 16; ++seed) {
        std::mt19937 rng{seed};
        temp_dir d;
        ec2::usage_log log{d.path, {._partitions = 4, ._segment_bytes = 4096, ._fsync = false}};
        memory_store store;
        totals_group g;
        std::map<std::tuple<std::string, std::int64_t, std::string>, std::uint64_t> expect;
        std::map<std::uint64_t, std::map<std::uint64_t, std::uint64_t>> counter;  // server, nic
        std::map<std::uint64_t, std::uint64_t> seq;
        auto w = std::make_unique<ec2::metering_worker>(
            log, store, g.sink(), nic_owner, ec2::address_account_lookup{}, worker_config());
        std::int64_t now = 0;
        for (int step = 0; step < 400; ++step) {
            now += 5'000;
            const auto server = 1 + rng() % 6;
            const auto nic = server * 10 + rng() % 3;
            auto& c = counter[server][nic];
            const auto before = c;
            c += rng() % 50;
            const auto hour = now - (now % 3'600'000);
            if (c > before) {
                expect[{*nic_owner(nic), hour, "multicast_frames"}] += c - before;
            }
            const auto r =
                usage_rec(server, 100, ++seq[server], now, group_usage({entry(nic, c, 0)}));
            BOOST_REQUIRE(log.append(std::vector{r}));
            if (rng() % 7 == 0) {
                BOOST_REQUIRE(log.append(std::vector{r}));  // a retried append
            }
            switch (rng() % 10) {
                case 0:
                    store.fail_next = 1;
                    break;
                case 1:
                    g.lose_before = 1;
                    break;
                case 2:
                    g.lose_after = 1;
                    break;
                default:
                    break;
            }
            w->poll();
            (void)w->flush(now);
            if (rng() % 25 == 0) {
                // Crash: everything in memory is gone.
                w = std::make_unique<ec2::metering_worker>(log, store, g.sink(), nic_owner,
                                                           ec2::address_account_lookup{},
                                                           worker_config());
            }
        }
        // Drain: no more failures.
        store.fail_next = 0;
        g.lose_before = 0;
        g.lose_after = 0;
        for (int i = 0; i < 3; ++i) {
            w->poll();
            BOOST_REQUIRE(w->flush(now, true));
        }
        for (const auto& [k, v] : expect) {
            BOOST_TEST(g.totals.total(std::get<0>(k), std::get<1>(k), std::get<2>(k)) == v,
                       "seed " << seed << " " << std::get<0>(k) << " hour " << std::get<1>(k));
        }
        std::uint64_t sum = 0;
        for (const auto& [k, v] : g.totals.totals()) {
            sum += v;
        }
        std::uint64_t want = 0;
        for (const auto& [k, v] : expect) {
            want += v;
        }
        BOOST_TEST(sum == want, "seed " << seed);
        if (sum != want) {
            for (const auto& [k, v] : g.totals.totals()) {
                if (expect[k] != v) {
                    BOOST_TEST_MESSAGE(std::get<0>(k)
                                       << " " << std::get<1>(k) << " " << std::get<2>(k) << " " << v
                                       << " vs " << expect[k]);
                }
            }
        }
    }
}

// ---- the fleet decorator ---------------------------------------------------

namespace {

struct fleet {
    group_cluster g;
    std::unique_ptr<ec2::server_group_backend> inner = g.backend();
    temp_dir dir;
    ec2::usage_log log{dir.path, {._partitions = 4, ._fsync = false}};
    ec2::usage_fleet_backend backend{
        *inner,
        [this](std::uint64_t s, std::vector<std::byte> c) { return g.propose(s, std::move(c)); },
        [this](std::uint64_t s) -> std::optional<ec2::server_record> {
            const auto* r = g.leader.server(s);
            return r == nullptr ? std::nullopt : std::optional{*r};
        },
        &log};
    std::uint64_t next = 0;

    fleet() {
        g.run(register_cmd(s7));
        BOOST_REQUIRE(backend.link_up(s7, 100, 10).has_value());
    }

    auto usage() -> std::vector<std::byte> {
        const auto seq = ++next;
        return report_bytes(s7, seq, group_usage({entry(4, seq, seq * 10)}));
    }
    auto state() -> std::vector<std::byte> {
        const auto seq = ++next;
        return report_bytes(s7, seq, vm_exited(seq));
    }
    auto inv(std::vector<std::uint64_t> vms = {1}) -> std::vector<std::byte> {
        const auto seq = ++next;
        return report_bytes(s7, seq, inventory(100, std::move(vms)));
    }
    auto stream_seqs() -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        std::string c;
        for (const auto& r : read_all(log, log.partition_of(s7), c)) {
            out.push_back(r._report_seq);
        }
        return out;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(usage_is_acknowledged_after_the_stream_write) {
    fleet f;
    auto out = f.backend.submit(s7, 100, 20, {f.usage(), f.state(), f.usage(), f.usage()});
    BOOST_TEST(out._ok);
    BOOST_TEST(out._acked == 4U);
    // Only the state report is in the group; usage is on the stream.
    BOOST_TEST(f.g.leader.server(s7)->_reports.size() == 1U);
    BOOST_TEST((f.stream_seqs() == std::vector<std::uint64_t>{1, 3, 4}));
    BOOST_TEST(f.backend.counters()._to_stream.load() == 3U);
    // The group's log replays the same (the kept sequences are in the command).
    f.g.change_leader();
    BOOST_TEST(f.g.leader.server(s7)->_last_report_seq == 4U);

    // A failed stream write acknowledges nothing; helm sends again.
    fleet broken;
    ec2::usage_fleet_backend no_disk{
        *broken.inner,
        [&](std::uint64_t s, std::vector<std::byte> c) {
            return broken.g.propose(s, std::move(c));
        },
        [](std::uint64_t) -> std::optional<ec2::server_record> { return std::nullopt; }, nullptr};
    struct failing final : ec2::usage_stream {
        [[nodiscard]] auto partitions() const -> std::uint32_t override { return 1; }
        auto append(std::span<const ec2::usage_record>) -> bool override { return false; }
        auto read(std::uint32_t, std::string_view c, std::size_t) -> ec2::usage_read override {
            return {._records = {}, ._next = std::string{c}};
        }
        auto trim(std::uint32_t, std::string_view) -> void override {}
    } fail;
    no_disk.set_stream(&fail);
    const auto first = broken.usage();
    const auto second = broken.state();
    out = no_disk.submit(s7, 100, 20, {first, second});
    BOOST_TEST(!out._ok);
    BOOST_TEST(broken.g.leader.server(s7)->_last_report_seq == 0U);
    no_disk.set_stream(&broken.log);
    out = no_disk.submit(s7, 100, 30, {first, second});
    BOOST_TEST(out._ok);
    BOOST_TEST(out._acked == 2U);
}

BOOST_AUTO_TEST_CASE(an_unchanged_inventory_is_not_committed_again) {
    fleet f;
    BOOST_TEST(f.backend.submit(s7, 100, 20, {f.inv({1, 2})})._acked == 1U);
    const auto committed = f.g.leader.server(s7)->_inventory;
    const auto log_bytes = [&] {
        std::size_t n = 0;
        for (const auto& c : f.g.log) {
            n += c.size();
        }
        return n;
    };
    const auto before = log_bytes();
    // A reconnect storm: the same inventory again and again.
    for (int i = 0; i < 5; ++i) {
        const auto out = f.backend.submit(s7, 100, 30 + i, {f.inv({1, 2})});
        BOOST_TEST(out._ok);
        BOOST_TEST(out._acked == f.next);
    }
    BOOST_TEST(f.backend.counters()._inventories_kept.load() == 5U);
    BOOST_TEST(f.g.leader.server(s7)->_inventory == committed);
    // Each costs a command of sequence numbers, not the inventory.
    BOOST_TEST(log_bytes() - before < 5 * committed.size());
    // Through a reconnect (the cache is dropped, the committed one is read).
    BOOST_REQUIRE(f.backend.link_up(s7, 100, 50).has_value());
    BOOST_TEST(f.backend.submit(s7, 100, 60, {f.inv({1, 2})})._ok);
    BOOST_TEST(f.backend.counters()._inventories_kept.load() == 6U);
    // A changed one is committed.
    BOOST_TEST(f.backend.submit(s7, 100, 70, {f.inv({1, 2, 3})})._ok);
    BOOST_TEST(f.g.leader.server(s7)->_inventory != committed);
    BOOST_TEST(f.backend.counters()._inventories_kept.load() == 6U);
}

BOOST_AUTO_TEST_CASE(usage_moves_between_raft_and_the_stream) {
    // Random batches of usage, state and inventory reports, with the
    // stream switched on and off, lost proposals, replays and leader
    // changes: acknowledgements never go back or skip, every acknowledged
    // usage report is in exactly one place (committed in the group while
    // the stream was off, on the stream while it was on), and state
    // reports are always committed.
    for (std::uint32_t seed = 1; seed <= 12; ++seed) {
        std::mt19937 rng{seed};
        fleet f;
        std::uint64_t acked = 0;
        std::vector<std::vector<std::byte>> unacked;
        std::set<std::uint64_t> usage_seqs;
        std::set<std::uint64_t> usage_in_group;
        bool on = true;
        for (int step = 0; step < 300; ++step) {
            if (rng() % 20 == 0) {
                on = !on;
                f.backend.set_stream(on ? &f.log : nullptr);
            }
            for (auto n = rng() % 4; n > 0; --n) {
                switch (rng() % 3) {
                    case 0:
                        usage_seqs.insert(f.next + 1);
                        unacked.push_back(f.usage());
                        break;
                    case 1:
                        unacked.push_back(f.state());
                        break;
                    default:
                        unacked.push_back(f.inv({1 + rng() % 2}));
                        break;
                }
            }
            if (rng() % 9 == 0) {
                f.g.lose_before_commit = 1;
            } else if (rng() % 9 == 0) {
                f.g.lose_after_commit = 1;
            }
            const auto out = f.backend.submit(s7, 100, step, unacked);
            if (out._ok) {
                BOOST_TEST(out._acked >= acked);
                acked = out._acked;
                std::erase_if(unacked, [&](const auto& b) {
                    return p::decode_report(b)->report_seq <= acked;
                });
            }
            if (rng() % 30 == 0) {
                f.g.change_leader();
            }
        }
        // Usage reports the group committed: replay its log's submits,
        // kept sequences and reports in order, stopping at a gap.
        std::uint64_t last = 0;
        for (const auto& cmd : f.g.log) {
            const auto c = ec2::decode_server_command(cmd);
            const auto* sub = std::get_if<ec2::submit_reports_command>(&c);
            if (sub == nullptr) {
                continue;
            }
            std::map<std::uint64_t, bool> order;  // seq -> committed as a report
            for (const auto& r : sub->_reports) {
                order.emplace(p::decode_report(r)->report_seq, true);
            }
            for (const auto k : sub->_kept_elsewhere) {
                order.emplace(k, false);
            }
            for (const auto& [seq, committed] : order) {
                if (seq <= last) {
                    continue;
                }
                if (seq != last + 1) {
                    break;
                }
                last = seq;
                if (committed && usage_seqs.contains(seq)) {
                    usage_in_group.insert(seq);
                }
            }
        }
        f.backend.set_stream(&f.log);
        while (!unacked.empty()) {
            const auto out = f.backend.submit(s7, 100, 1000, unacked);
            BOOST_REQUIRE(out._ok);
            acked = out._acked;
            std::erase_if(unacked,
                          [&](const auto& b) { return p::decode_report(b)->report_seq <= acked; });
        }
        BOOST_TEST(acked == f.next, "seed " << seed);
        BOOST_TEST(f.g.leader.server(s7)->_last_report_seq == f.next);
        const auto streamed = f.stream_seqs();
        const std::set<std::uint64_t> on_stream(streamed.begin(), streamed.end());
        for (const auto seq : usage_seqs) {
            // Somewhere, every time; both only when a stream write was
            // retried after the group lost the answer (the worker drops
            // the stream's copy by sequence, the group's copy is unbilled).
            BOOST_TEST((on_stream.contains(seq) || usage_in_group.contains(seq)),
                       "seed " << seed << " usage " << seq << " lost");
        }
        // State reports were never streamed.
        for (const auto seq : on_stream) {
            BOOST_TEST(usage_seqs.contains(seq), "seed " << seed << " state " << seq);
        }
    }
}

BOOST_AUTO_TEST_CASE(kept_sequences_encode_only_when_present) {
    ec2::submit_reports_command plain{s7, 100, 20, {report_bytes(s7, 1, vm_exited(1))}};
    const auto a = ec2::encode_command(plain);
    auto kept = plain;
    kept._kept_elsewhere = {2, 3};
    const auto b = ec2::encode_command(kept);
    BOOST_TEST(b.size() == a.size() + 4 + 16);
    const auto back = std::get<ec2::submit_reports_command>(ec2::decode_server_command(b));
    BOOST_TEST((back._kept_elsewhere == std::vector<std::uint64_t>{2, 3}));
    BOOST_TEST(std::get<ec2::submit_reports_command>(ec2::decode_server_command(a))
                   ._kept_elsewhere.empty());

    // A gap in the kept sequences stops the acknowledgement like a gap in reports.
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(ec2::link_up_command{s7, 100, 10});
    ec2::submit_reports_command gap{s7, 100, 20, {report_bytes(s7, 2, vm_exited(2))}};
    gap._kept_elsewhere = {1, 4};
    const auto r = g.run(gap);
    BOOST_TEST(r._acked_seq == 2U);
    BOOST_TEST(r._accepted == 2U);
}
