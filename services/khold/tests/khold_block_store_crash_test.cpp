// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 6 (.kiro/specs/khold-block-service/ Requirement 20.3): crash
// consistency of the block store, with unsynced writes dropped at every
// step.
//
// Each case runs a seeded workload of writes, hydrates, zeroes (DISCARD
// and WRITE_ZEROES, so a crash lands mid-punch too), apply marks, suspect
// adds and clears, and syncs, on MemFileLayer. A first run counts the
// workload's mutating file operations; then, for every operation k, a
// fresh run stops at k (fail_after: the k-th operation and every later
// one fail with EIO, as a dying device does), checks the store reported
// the failure as a store failure, loses power (crash: a random subset of
// the unsynced operations survives, each possibly torn at 512-byte
// sectors) and reopens. The reopened store must:
//
//   - open (the header survives any torn update);
//   - return, for every block not touched since the last completed
//     sync, exactly its content at that sync;
//   - return, for every touched block, either a content it held since
//     that sync (including what the failing operation meant to write),
//     or report it bad: never bytes nobody wrote;
//   - hold an apply mark and suspect set from that sync or a later one,
//     and every suspect range add_suspect acknowledged;
//   - count its written blocks consistently and take new writes.
//
// Torn blocks being reported bad, and only inside touched ranges, is the
// contract the stripe group's suspect ranges build on (design "The log
// carries descriptors").

#define BOOST_TEST_MODULE khold_block_store_crash_test

#include <boost/test/unit_test.hpp>

#include <kythira/khold/block_store.hpp>
#include <kythira/khold/file_layer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace kh = kythira::khold;

namespace {

constexpr std::uint64_t capacity = 48;
constexpr std::size_t workload_ops = 40;
constexpr std::size_t max_run = 6;
constexpr std::uint64_t crash_seeds = 3;
constexpr const char* drive_dir = "/drive0";
constexpr const char* store_dir = "/drive0/g1.m1";

auto workloads() -> std::uint64_t {
    constexpr std::uint64_t default_workloads = 12;
    if (const char* v = std::getenv("KYTHIRA_KHOLD_CRASH_WORKLOADS")) {
        return std::strtoull(v, nullptr, 10);
    }
    return default_workloads;
}

using Content = std::vector<std::byte>;  // one block; all zeros for never written

enum class Kind : std::uint8_t {
    write,
    hydrate,
    zero,
    sync,
    mark,
    add_suspect,
    clear_suspect
};

struct Op {
    Kind kind{Kind::sync};
    std::uint64_t lba{0};
    std::uint64_t blocks{0};
    std::uint64_t seed{0};
};

auto make_workload(std::uint64_t seed) -> std::vector<Op> {
    std::mt19937_64 rng{seed};
    auto pick = [&](std::uint64_t n) {
        return std::uniform_int_distribution<std::uint64_t>(0, n - 1)(rng);
    };
    std::vector<Op> ops;
    for (std::size_t i = 0; i < workload_ops; ++i) {
        Op op;
        static constexpr std::uint64_t kinds = 10;
        switch (pick(kinds)) {
            case 0:
            case 1:
            case 2:
                op.kind = Kind::write;
                break;
            case 3:
                op.kind = Kind::hydrate;
                break;
            case 4:
                op.kind = Kind::zero;
                break;
            case 5:
            case 6:
                op.kind = Kind::sync;
                break;
            case 7:
                op.kind = Kind::mark;
                break;
            case 8:
                op.kind = Kind::add_suspect;
                break;
            default:
                op.kind = Kind::clear_suspect;
                break;
        }
        op.blocks = 1 + pick(max_run);
        op.lba = pick(capacity - op.blocks + 1);
        op.seed = rng();
        ops.push_back(op);
    }
    return ops;
}

auto block_payload(std::uint32_t bs, std::uint64_t blocks, std::uint64_t seed)
    -> std::pair<std::vector<std::byte>, std::vector<std::uint32_t>> {
    std::mt19937_64 rng{seed};
    std::vector<std::byte> data(blocks * bs);
    for (auto& b : data) {
        b = static_cast<std::byte>(rng());
    }
    std::vector<std::uint32_t> crcs;
    for (std::uint64_t i = 0; i < blocks; ++i) {
        crcs.push_back(ak::crc32c::of(std::span{data}.subspan(i * bs, bs)));
    }
    return {std::move(data), std::move(crcs)};
}

// What the store must hold, tracked beside it.
struct Model {
    explicit Model(std::uint32_t bs) : _bs{bs} {
        for (std::uint64_t b = 0; b < capacity; ++b) {
            _current[b] = Content(bs);
            _written[b] = false;
            _history[b] = {_current[b]};
        }
    }

    auto set(std::uint64_t b, Content c, bool written) -> void {
        _history[b].insert(c);
        _current[b] = std::move(c);
        _written[b] = written;
        _touched.insert(b);
    }

    // The store said a sync completed: what it holds is now durable.
    auto synced() -> void {
        for (std::uint64_t b = 0; b < capacity; ++b) {
            _history[b] = {_current[b]};
        }
        _touched.clear();
        _marks = {_mark};
        _suspects = {_suspect};
    }

    std::uint32_t _bs;
    std::map<std::uint64_t, Content> _current;
    std::map<std::uint64_t, bool> _written;
    std::map<std::uint64_t, std::set<Content>> _history;  // since the last sync
    std::set<std::uint64_t> _touched;
    std::uint64_t _mark{0};
    std::set<std::uint64_t> _marks{0};
    std::vector<kh::BlockRange> _suspect;
    std::vector<std::vector<kh::BlockRange>> _suspects{{}};
};

// Runs `ops` until the first error; returns whether all completed.
auto run(kh::BlockStore& s, Model& m, const std::vector<Op>& ops) -> bool {
    const auto bs = s.block_size();
    std::uint64_t mark = 0;
    for (const auto& op : ops) {
        std::expected<void, kh::StoreError> r;
        switch (op.kind) {
            case Kind::write: {
                auto [data, crcs] = block_payload(bs, op.blocks, op.seed);
                for (std::uint64_t i = 0; i < op.blocks; ++i) {
                    auto block = std::span{data}.subspan(i * bs, bs);
                    m.set(op.lba + i, Content(block.begin(), block.end()), true);
                }
                r = s.write(op.lba, data, crcs);
                break;
            }
            case Kind::hydrate: {
                auto [data, crcs] = block_payload(bs, op.blocks, op.seed);
                for (std::uint64_t i = 0; i < op.blocks; ++i) {
                    if (!m._written[op.lba + i]) {
                        auto block = std::span{data}.subspan(i * bs, bs);
                        m.set(op.lba + i, Content(block.begin(), block.end()), true);
                    }
                }
                auto filled = s.hydrate(op.lba, data, crcs);
                r = filled ? std::expected<void, kh::StoreError>{}
                           : std::expected<void, kh::StoreError>{std::unexpected(filled.error())};
                break;
            }
            case Kind::zero:
                for (std::uint64_t i = 0; i < op.blocks; ++i) {
                    m.set(op.lba + i, Content(bs), false);
                }
                r = s.zero(op.lba, op.blocks);
                break;
            case Kind::sync:
                r = s.sync();
                if (r) {
                    m.synced();
                }
                break;
            case Kind::mark:
                mark += op.blocks;
                m._mark = mark;
                m._marks.insert(mark);
                s.set_apply_mark(mark);
                break;
            case Kind::add_suspect: {
                const std::array<kh::BlockRange, 1> add{{{op.lba, op.blocks}}};
                kh::block_store_format::add_range(m._suspect, add[0],
                                                  kh::block_store_format::max_suspect);
                m._suspects.push_back(m._suspect);
                r = s.add_suspect(add);
                if (r) {
                    m.synced();
                }
                break;
            }
            case Kind::clear_suspect:
                kh::block_store_format::remove_range(m._suspect, {op.lba, op.blocks});
                m._suspects.push_back(m._suspect);
                r = s.clear_suspect({op.lba, op.blocks});
                break;
        }
        if (!r) {
            BOOST_CHECK(r.error() == kh::StoreError::failed);
            BOOST_CHECK(s.failed());
            return false;
        }
    }
    return true;
}

auto check_after_crash(kh::MemFileLayer& files, const Model& m, const std::string& where) -> void {
    BOOST_TEST_CONTEXT(where) {
        auto opened = kh::BlockStore::open(files, store_dir);
        BOOST_REQUIRE_MESSAGE(opened.has_value(), "the store did not reopen");
        auto& s = **opened;
        const auto bs = s.block_size();
        std::vector<std::byte> out(capacity * bs);
        std::vector<std::uint32_t> crcs(capacity);
        auto bad = s.read(0, out, crcs);
        BOOST_REQUIRE(bad.has_value());
        const std::set<std::uint64_t> bad_set(bad->begin(), bad->end());
        for (std::uint64_t b = 0; b < capacity; ++b) {
            auto block = std::span{out}.subspan(b * bs, bs);
            if (bad_set.contains(b)) {
                BOOST_CHECK_MESSAGE(m._touched.contains(b),
                                    "untouched block " << b << " reads bad");
                continue;
            }
            const Content got(block.begin(), block.end());
            BOOST_CHECK_MESSAGE(m._history.at(b).contains(got),
                                "block " << b << " holds bytes nobody wrote since the last sync");
            if (!m._touched.contains(b)) {
                BOOST_CHECK_MESSAGE(got == *m._history.at(b).begin(),
                                    "untouched block " << b << " changed");
            }
        }
        BOOST_CHECK_LE(s.written_blocks(), capacity);
        BOOST_CHECK_MESSAGE(m._marks.contains(s.apply_mark()),
                            "apply mark " << s.apply_mark() << " was never set");
        // Every range add_suspect acknowledged is in version 0 of the list,
        // and later versions differ only by what the workload added or
        // cleared since.
        BOOST_CHECK_MESSAGE(std::ranges::find(m._suspects, s.suspect()) != m._suspects.end(),
                            "suspect set is no version the store held since the last sync");
        // The store takes writes again and they hold.
        auto [data, wcrcs] = block_payload(bs, capacity, 1);
        BOOST_REQUIRE(s.write(0, data, wcrcs).has_value());
        BOOST_REQUIRE(s.sync().has_value());
        auto again = s.read(0, out, crcs);
        BOOST_REQUIRE(again.has_value());
        BOOST_CHECK(again->empty());
        BOOST_CHECK(std::ranges::equal(out, data));
        BOOST_CHECK_EQUAL(s.written_blocks(), capacity);
    }
}

auto crash_everywhere(std::uint32_t bs) -> void {
    for (std::uint64_t w = 0; w < workloads(); ++w) {
        const auto ops = make_workload(w * 1000 + bs);
        // Count the workload's file operations on a clean run.
        std::uint64_t total = 0;
        {
            kh::MemFileLayer files;
            BOOST_REQUIRE(files.make_dir(drive_dir).has_value());
            auto s = kh::BlockStore::create(files, store_dir, {1, 1, capacity, bs});
            BOOST_REQUIRE(s.has_value());
            const auto before = files.ops();
            Model m{bs};
            BOOST_REQUIRE(run(**s, m, ops));
            total = files.ops() - before;
        }
        BOOST_TEST_MESSAGE("block size " << bs << " workload " << w << ": " << total << " steps");
        for (std::uint64_t k = 1; k <= total + 1; ++k) {
            for (std::uint64_t c = 0; c < crash_seeds; ++c) {
                kh::MemFileLayer files;
                BOOST_REQUIRE(files.make_dir(drive_dir).has_value());
                auto s = kh::BlockStore::create(files, store_dir, {1, 1, capacity, bs});
                BOOST_REQUIRE(s.has_value());
                Model m{bs};
                files.fail_after(k);
                const bool all = run(**s, m, ops);
                BOOST_CHECK(all == (k > total));
                s->reset();
                files.crash(k * crash_seeds + c);
                check_after_crash(files, m,
                                  "bs " + std::to_string(bs) + " workload " + std::to_string(w) +
                                      " step " + std::to_string(k) + " crash " + std::to_string(c));
            }
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(crash_at_every_step_512, *boost::unit_test::timeout(300)) {
    crash_everywhere(512);
}

BOOST_AUTO_TEST_CASE(crash_at_every_step_4096, *boost::unit_test::timeout(300)) {
    crash_everywhere(4096);
}

BOOST_AUTO_TEST_CASE(crash_during_create_leaves_no_store_or_an_empty_one,
                     *boost::unit_test::timeout(60)) {
    constexpr std::uint32_t bs = 4096;
    for (std::uint64_t k = 1; k < 16; ++k) {
        kh::MemFileLayer files;
        BOOST_REQUIRE(files.make_dir(drive_dir).has_value());
        files.fail_after(k);
        auto s = kh::BlockStore::create(files, store_dir, {1, 1, capacity, bs});
        const bool made = s.has_value();
        s = std::unexpected(kh::StoreError::failed);
        files.crash(k);
        auto o = kh::BlockStore::open(files, store_dir);
        if (made) {
            BOOST_REQUIRE(o.has_value());
        }
        if (o) {
            BOOST_CHECK_EQUAL((*o)->written_blocks(), 0U);
            BOOST_CHECK_EQUAL((*o)->apply_mark(), 0U);
        } else {
            // The owner destroys what is left and creates it again.
            BOOST_CHECK(o.error() == kh::StoreError::bad_meta);
            BOOST_REQUIRE(kh::BlockStore::destroy(files, store_dir).has_value());
            BOOST_REQUIRE(
                kh::BlockStore::create(files, store_dir, {1, 1, capacity, bs}).has_value());
        }
    }
}
