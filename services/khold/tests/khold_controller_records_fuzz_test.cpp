// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 21 (Requirement 18.1): seeded mutations of khold's committed
// records, the state a new leader decodes from the EC2 module's volume
// group (controller_records.hpp). Each mutation flips, truncates or
// extends one record's value or changes its key. The decode refuses it or
// yields a state whose records decode back to the same state, without
// reading out of bounds (the sanitizer legs run this test). A host whose
// group holds a refused state does not lead.
// KYTHIRA_KHOLD_FUZZ_ITERATIONS overrides the count.

#define BOOST_TEST_MODULE khold_controller_records_fuzz_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/controller/controller_records.hpp>
#include <kythira/khold/controller/hosted_controller.hpp>

#include <raft/committed_records.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
using namespace std::chrono_literals;

namespace {

constexpr std::uint64_t fuzz_seed = 0x6B686F6C6432;
constexpr std::uint64_t gib = std::uint64_t{1} << 30U;

auto iterations() -> int {
    constexpr int default_iterations = 4000;
    if (const char* v = std::getenv("KYTHIRA_KHOLD_FUZZ_ITERATIONS")) {
        return std::max(1, std::atoi(v));
    }
    return default_iterations;
}

struct Quiet final : kc::Transport {
    auto propose(const kc::Decision&) -> void override {}
    auto send_layout(const proto::VolumeLayout&) -> void override {}
    auto send_volume_deleted(std::uint64_t, std::uint64_t) -> void override {}
    auto send_volume_key(const kc::KeyGrant&) -> void override {}
    auto destroy_lineage_key(std::uint64_t) -> void override {}
};

// Records with every prefix: servers, volumes of both classes with an
// attachment, a drained server, a deleted volume's erased lineage, a
// migration from hold with its attachment, and snapshots.
auto sample_records() -> kythira::record_map {
    kythira::record_view view;
    Quiet sink;
    kc::Time now{1000};
    kc::HostedController host{
        sink,
        [&](const kythira::record_batch& b) -> std::optional<kythira::record_status> {
            return kythira::apply_record_batch(view, b);
        },
        [&]() -> std::optional<kythira::record_view> { return view; }, [&] { return now; }};
    BOOST_REQUIRE(host.take_leadership(now));
    for (std::uint64_t id = 1; id <= 6; ++id) {
        kc::StorageServer s;
        s.server_id = id;
        s.port = 7000;
        s.endpoint[0] = std::byte{0xfd};
        s.endpoint[15] = static_cast<std::byte>(id);
        s.host_id = 100 + id;
        s.rack = static_cast<std::uint32_t>(id);
        s.link_mbps = 25'000;
        s.drives.push_back({.index = 0,
                            .capacity_bytes = 4096 * gib,
                            .read_iops = 400'000,
                            .write_iops = 200'000});
        s.drives.push_back({.index = 1,
                            .capacity_bytes = 2048 * gib,
                            .read_iops = 400'000,
                            .write_iops = 200'000});
        BOOST_REQUIRE(host.add_server(s, now).has_value());
    }
    for (std::uint64_t id = 1; id <= 3; ++id) {
        kythira::block_volume_spec spec{._id = id,
                                        ._lineage = id + 1000,
                                        ._capacity_blocks = id * gib / 512,
                                        ._provisioned = id == 2,
                                        ._iops = 3000,
                                        ._mib_per_s = 125,
                                        ._multi_attach = id == 2};
        BOOST_REQUIRE((host.create(spec) == kythira::block_volume_refusal::none));
    }
    BOOST_REQUIRE(host.call(
        now, [&](kc::Controller& c) { return c.attach(1, 77, 9, proto::AttachMode::rw, now); }));
    BOOST_REQUIRE((host.destroy(3) == kythira::block_volume_refusal::none));
    BOOST_REQUIRE(host.call(now, [&](kc::Controller& c) { return c.drain(4, now); }));
    // A migration from hold, with the attachment it started with.
    BOOST_REQUIRE(host.call(now, [&](kc::Controller& c) {
        const kc::VolumeSpec target{
            .volume_id = 5, .lineage_id = 1005, .capacity_blocks = gib / 4096};
        return c.start_migration({.id = 1,
                                  .source = {proto::MirrorBackend::hold, 60},
                                  .target = {proto::MirrorBackend::khold, 5},
                                  .target_volume = target,
                                  .capacity_blocks = target.capacity_blocks,
                                  .attachments = {{.attachment_id = 78,
                                                   .server_id = 9,
                                                   .generation = 3,
                                                   .mode = proto::AttachMode::rw}}},
                                 now);
    }));
    BOOST_REQUIRE(view._records.contains("m/0000000000000001"));
    // Snapshot records (task 27f): a completed snapshot of volume 1 with
    // its cut as the volume's part floor, a queued one, the next cut ID
    // and the lineage's stored flag.
    auto records = view._records;
    const auto geometry =
        kythira::khold::SnapshotGeometry::of(host.controller()->volume(1)->layout);
    BOOST_REQUIRE(geometry.has_value());
    kc::SnapshotRecord done{.id = 50,
                            .volume_id = 1,
                            .lineage_id = 1001,
                            .set_id = 50,
                            .state = kc::SnapshotState::completed,
                            .cut_id = 5,
                            .attempts = 1,
                            .geometry = *geometry,
                            .parent = {},
                            .name = {}};
    done.name.fill(std::byte{0x5A});
    kc::SnapshotRecord queued{.id = 51,
                              .volume_id = 2,
                              .lineage_id = 1002,
                              .set_id = 51,
                              .state = kc::SnapshotState::queued,
                              .cut_id = 0,
                              .attempts = 0,
                              .geometry = {},
                              .parent = {},
                              .name = {}};
    records.emplace("s/0000000000000032", kc::encode_snapshot(done).value());
    records.emplace("s/0000000000000033", kc::encode_snapshot(queued).value());
    records.emplace("n/0000000000000000", kc::encode_u64(6));
    records.emplace("f/0000000000000001", kc::encode_u64(5));
    records.emplace("o/00000000000003e9", std::vector<std::byte>{});
    return records;
}

}  // namespace

BOOST_AUTO_TEST_CASE(mutated_records_are_refused_or_stable, *boost::unit_test::timeout(300)) {
    const auto base = sample_records();
    BOOST_REQUIRE(kc::hosted_state_of(base).has_value());
    std::mt19937_64 rng{fuzz_seed};
    int refused = 0;
    const int n = iterations();
    for (int i = 0; i < n; ++i) {
        auto records = base;
        auto it = records.begin();
        std::advance(it, static_cast<std::ptrdiff_t>(rng() % records.size()));
        auto& value = it->second;
        switch (rng() % 5) {
            case 0:  // flip a byte
                if (!value.empty()) {
                    value[rng() % value.size()] ^= static_cast<std::byte>(1 + rng() % 255);
                }
                break;
            case 1:  // truncate
                value.resize(value.empty() ? 0 : rng() % value.size());
                break;
            case 2:  // extend
                value.push_back(static_cast<std::byte>(rng()));
                break;
            case 3: {  // several flips
                for (int k = 0; k < 4 && !value.empty(); ++k) {
                    value[rng() % value.size()] = static_cast<std::byte>(rng());
                }
                break;
            }
            default: {  // a different key for the same value
                auto key = it->first;
                key[rng() % key.size()] = static_cast<char>(0x20 + rng() % 0x5F);
                auto moved = std::move(value);
                records.erase(it);
                records.insert_or_assign(key, std::move(moved));
                break;
            }
        }
        const auto state = kc::hosted_state_of(records);
        if (!state) {
            ++refused;
            continue;
        }
        const auto again = kc::hosted_records(*state);
        BOOST_REQUIRE(again.has_value());
        const auto twice = kc::hosted_state_of(*again);
        BOOST_REQUIRE(twice.has_value());
        BOOST_TEST((*twice == *state));
    }
    BOOST_TEST(refused > n / 4);  // most mutations are caught
}
