// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The mirror migration's copier (.kiro/specs/khold-block-service/ task 18,
// Requirement 15.3) against in-memory source and target volumes whose
// target honours hydrate's written bits: everything arrives, guest writes
// racing the copy win, the progress mark never passes an unfinished
// chunk, failed chunks are retried, holes are skipped, and a copier
// started at a mark resumes there.
#define BOOST_TEST_MODULE khold_copier_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/copier.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace kh = kythira::khold;
using namespace std::chrono_literals;

constexpr std::size_t bs = 16;  // tiny blocks: the copier never looks inside

struct Volume {
    std::vector<std::vector<std::byte>> blocks;
    std::vector<bool> written;
    explicit Volume(std::uint64_t n) : blocks(n, std::vector<std::byte>(bs)), written(n) {}
    auto write(std::uint64_t lba, std::byte v) -> void {
        blocks[lba].assign(bs, v);
        written[lba] = true;
    }
};

// Source and target; operations queue until pump() so that completions
// come out of order and later, as from a network.
struct Rig {
    Volume source;
    Volume target;
    std::deque<std::function<void()>> queue;
    std::set<std::uint64_t> fail_reads_once;
    std::uint64_t reads{0};
    std::vector<std::uint64_t> marks;
    bool finished{false};

    explicit Rig(std::uint64_t n) : source{n}, target{n} {}

    auto io(bool holes = false) -> kh::CopierIo {
        kh::CopierIo io;
        io.read = [this](std::uint64_t lba, std::uint32_t n, kh::CopierIo::ReadDone done) {
            ++reads;
            queue.emplace_back([this, lba, n, done = std::move(done)] {
                if (fail_reads_once.erase(lba) != 0) {
                    done(std::nullopt);
                    return;
                }
                std::vector<std::byte> out;
                for (std::uint64_t b = lba; b < lba + n; ++b) {
                    out.insert(out.end(), source.blocks[b].begin(), source.blocks[b].end());
                }
                done(std::move(out));
            });
        };
        io.hydrate = [this](std::uint64_t lba, std::uint32_t n, std::vector<std::byte> data,
                            kh::CopierIo::WriteDone done) {
            queue.emplace_back([this, lba, n, data = std::move(data), done = std::move(done)] {
                for (std::uint32_t i = 0; i < n; ++i) {
                    if (!target.written[lba + i]) {  // hydrate fills unwritten blocks only
                        target.blocks[lba + i].assign(
                            data.begin() + static_cast<long>(i * bs),
                            data.begin() + static_cast<long>((i + 1) * bs));
                        target.written[lba + i] = true;
                    }
                }
                done(true);
            });
        };
        if (holes) {
            io.next_allocated = [this](std::uint64_t lba) -> std::optional<std::uint64_t> {
                for (auto b = lba; b < source.blocks.size(); ++b) {
                    if (source.written[b]) {
                        return b;
                    }
                }
                return std::nullopt;
            };
        }
        return io;
    }

    auto copier(std::uint64_t from, kh::CopierOptions o) -> std::unique_ptr<kh::Copier> {
        return std::make_unique<kh::Copier>(
            source.blocks.size(), from, io(), o, [this](std::uint64_t m) { marks.push_back(m); },
            [this] { finished = true; });
    }

    // Runs queued operations newest first (out of order) until idle.
    auto pump(kh::Copier& c, int rounds = 10'000) -> void {
        for (int i = 0; i < rounds && !c.done(); ++i) {
            c.tick();
            if (!queue.empty()) {
                auto fn = std::move(queue.back());
                queue.pop_back();
                fn();
            } else {
                std::this_thread::sleep_for(1ms);
            }
        }
    }
};

auto options(std::uint32_t chunk, std::size_t in_flight = 4) -> kh::CopierOptions {
    kh::CopierOptions o;
    o.chunk_blocks = chunk;
    o.in_flight = in_flight;
    o.retry = 5ms;
    o.progress_every = 1;
    return o;
}

}  // namespace

BOOST_AUTO_TEST_CASE(everything_arrives_and_the_mark_only_moves_over_finished_chunks) {
    Rig r{100};
    for (std::uint64_t b = 0; b < 100; ++b) {
        r.source.write(b, std::byte{static_cast<unsigned char>(b + 1)});
    }
    auto c = r.copier(0, options(8));
    r.pump(*c);
    BOOST_REQUIRE(c->done());
    BOOST_CHECK(r.finished);
    BOOST_CHECK(r.target.blocks == r.source.blocks);
    BOOST_CHECK_EQUAL(c->mark(), 100U);
    // Marks rise, end at the capacity, and each is a chunk boundary or the end.
    BOOST_REQUIRE(!r.marks.empty());
    BOOST_CHECK(std::ranges::is_sorted(r.marks));
    BOOST_CHECK_EQUAL(r.marks.back(), 100U);
    for (const auto m : r.marks) {
        BOOST_CHECK(m % 8 == 0 || m == 100);
    }
}

BOOST_AUTO_TEST_CASE(a_guest_write_racing_the_copy_wins) {
    Rig r{32};
    for (std::uint64_t b = 0; b < 32; ++b) {
        r.source.write(b, std::byte{1});
    }
    auto c = r.copier(0, options(8, 1));
    c->tick();  // the first chunk's read is queued
    // The guest writes block 3 through the mirror after the copier read
    // was issued but before its hydrate lands: both ends get it.
    r.queue.front()();  // the read runs: it holds the old bytes
    r.queue.pop_front();
    r.source.write(3, std::byte{9});
    r.target.write(3, std::byte{9});
    r.pump(*c);
    BOOST_REQUIRE(c->done());
    BOOST_CHECK(r.target.blocks[3] == std::vector<std::byte>(bs, std::byte{9}));
    BOOST_CHECK(r.target.blocks == r.source.blocks);
}

BOOST_AUTO_TEST_CASE(failed_chunks_are_retried) {
    Rig r{40};
    for (std::uint64_t b = 0; b < 40; ++b) {
        r.source.write(b, std::byte{7});
    }
    r.fail_reads_once = {0, 16};
    auto c = r.copier(0, options(8));
    r.pump(*c);
    BOOST_REQUIRE(c->done());
    BOOST_CHECK_EQUAL(c->stats().retries, 2U);
    BOOST_CHECK(r.target.blocks == r.source.blocks);
}

BOOST_AUTO_TEST_CASE(holes_are_skipped) {
    Rig r{64};
    r.source.write(40, std::byte{5});
    auto c = std::make_unique<kh::Copier>(64, 0, r.io(true), options(8), nullptr, nullptr);
    r.pump(*c);
    BOOST_REQUIRE(c->done());
    BOOST_CHECK_EQUAL(c->stats().chunks, 1U);
    BOOST_CHECK_EQUAL(c->stats().skipped, 7U);
    BOOST_CHECK(r.target.blocks[40] == r.source.blocks[40]);
}

BOOST_AUTO_TEST_CASE(a_copier_started_at_a_mark_resumes_there) {
    Rig r{64};
    for (std::uint64_t b = 0; b < 64; ++b) {
        r.source.write(b, std::byte{3});
    }
    auto c = r.copier(32, options(8));
    r.pump(*c);
    BOOST_REQUIRE(c->done());
    BOOST_CHECK_EQUAL(r.reads, 4U);  // [32, 64) only
    BOOST_CHECK(!r.target.written[0]);
    BOOST_CHECK(r.target.blocks[63] == r.source.blocks[63]);
}
