// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The volume master's link side (`.kiro/specs/ec2-compatible-api/` task
// 12a-3c): what the master releases reaches the servers' outboxes signed
// (configs per epoch, ops), lease grants wait for the primary's next
// report and go on its link uncommitted, a fleet node passes only volume
// reports on and only once they commit, storage servers register through
// the admin call, and the forwarded messages' codecs refuse what does not
// decode. Task 12a-3d: khold's layouts go out the same way, signed per
// epoch, and khold's controller leads, ticks and reads reports beside the
// master.

#define BOOST_TEST_MODULE ec2_volume_link_test
#include <boost/test/unit_test.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_fleet_layer.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>
#include <kythira/ec2/ec2_volume_host.hpp>
#include <kythira/ec2/ec2_volume_link.hpp>

#include "proto/link.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"

#include <arpa/inet.h>

#include <boost/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace m = ak::hold::master;

namespace {

constexpr std::uint16_t hold_port = 7300;
constexpr std::uint64_t gib = 1ULL << 30U;

auto address(std::uint64_t server) -> std::string {
    return "fd00::" + std::to_string(server);
}

auto signing() -> ec2::signing_key {
    return ec2::signing_key{._key_id = ec2::test::fleet::key1,
                            ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                            ._backend = ec2::key_backend::local,
                            ._ref = "k1",
                            ._state = ec2::key_state::signing};
}

/// Three storage servers in three racks, a volume group led here, and the
/// master's sink over the server group.
struct world {
    ec2::local_data_group servers{ec2::group_kind::server};
    ec2::local_data_group catalog{ec2::group_kind::catalog};
    ec2::local_data_group volume{ec2::group_kind::volume};
    ec2::replicated_volume_record_store records{volume};
    ec2::local_signer signer;
    std::unique_ptr<ec2::link_volume_sink> sink;
    std::unique_ptr<ec2::volume_host> host;
    std::int64_t ms = 1000;

    world() {
        BOOST_REQUIRE(signer.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        const auto propose = ec2::server_group_proposer(servers);
        for (const std::uint64_t s : {21U, 22U, 23U}) {
            ec2::register_server_command r{
                ._server_id = s,
                ._domain = {._cell = 1, ._spine = 1, ._rack = static_cast<std::uint32_t>(s)},
                ._storage_addresses = {address(s)}};
            BOOST_REQUIRE(propose(s, ec2::encode_command(ec2::server_command{r})));
        }
        sink = std::make_unique<ec2::link_volume_sink>(
            ec2::link_volume_sink_config{._propose = propose,
                                         ._read = ec2::server_group_reader(servers),
                                         ._signer = &signer,
                                         ._signing_key = [] { return std::optional{signing()}; },
                                         ._records = &records,
                                         ._keys = nullptr});
        host = std::make_unique<ec2::volume_host>(
            volume, *sink, [] { return true; }, [] { return true; }, ec2::volume_backend_classes{},
            [this] { return m::Time{ms}; });
        host->step();
        BOOST_REQUIRE(host->leading());
    }

    auto add(std::uint64_t s) -> ec2::storage_server_answer {
        m::StorageServer srv{.server_id = s,
                             .port = hold_port,
                             .rack = static_cast<std::uint32_t>(s),
                             .capacity_bytes = 100 * gib};
        BOOST_REQUIRE(inet_pton(AF_INET6, address(s).c_str(), srv.endpoint.data()) == 1);
        ec2::storage_server_answer a;
        BOOST_REQUIRE(host->with_master([&](ec2::volume_master& vm, m::Time now) {
            const auto r = vm.add_server(srv, now);
            a._outcome =
                r ? ec2::storage_server_outcome::added : ec2::storage_server_outcome::refused;
        }));
        return a;
    }

    [[nodiscard]] auto record(std::uint64_t s) const -> ec2::server_record {
        auto r = ec2::server_group_reader(servers)(s);
        BOOST_REQUIRE(r.has_value());
        return *r;
    }
};

auto spec(std::uint64_t id) -> ec2::volume_spec {
    return {._id = id,
            ._lineage = id,
            ._capacity_blocks = (8 * gib) / 512,
            ._iops = 3000,
            ._mib_per_s = 125};
}

/// The config stored for `volume` on `server`, decoded and its signature
/// checked against the controller key.
auto config_on(const world& w, std::uint64_t server, std::uint64_t volume)
    -> std::optional<p::ReplicaConfig> {
    const auto rec = w.record(server);
    const auto it = rec._frames.find(ec2::volume_config_frame_key(volume));
    if (it == rec._frames.end()) {
        return std::nullopt;
    }
    BOOST_TEST(it->second._type == static_cast<std::uint16_t>(p::RecordType::replica_config));
    const auto& f = it->second._payload;
    BOOST_REQUIRE(f.size() > 64U);
    const auto pub = ec2::test::fixed<32>(ec2::test::rfc_test1_public);
    BOOST_TEST(ec2::ed25519_verify(pub, std::span(f).first(f.size() - 64), std::span(f).last(64)));
    auto c = p::decode_replica_config(f);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->key_id == ec2::test::fleet::key1);
    BOOST_TEST(c->server_id == server);
    BOOST_TEST(it->second._version == c->epoch);
    return *c;
}

auto status(std::uint64_t server, std::uint64_t seq, const p::ReplicaConfig& c, p::ReplicaRole role)
    -> std::vector<std::byte> {
    std::uint32_t gen = 0;
    for (const auto& mem : c.members) {
        if (mem.server_id == server) {
            gen = mem.replica_gen;
        }
    }
    p::ReplicaStatus rs;
    rs.entries.push_back({.volume_id = c.volume_id,
                          .epoch = c.epoch,
                          .replica_gen = gen,
                          .role = role,
                          .state = p::ReplicaState::in_sync});
    return ec2::test::fleet::report_bytes(server, seq, rs);
}

auto primary_of(const p::ReplicaConfig& c) -> std::uint64_t {
    for (const auto& mem : c.members) {
        if (mem.role == p::ReplicaRole::primary) {
            return mem.server_id;
        }
    }
    return 0;
}

}  // namespace

BOOST_AUTO_TEST_CASE(configs_reach_the_members_signed_and_leases_wait_for_the_primary) {
    world w;
    // Without storage servers nothing is placed.
    BOOST_TEST((w.host->backend().create(spec(0x31)) == ec2::volume_refusal::no_placement));
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        BOOST_TEST((w.add(s)._outcome == ec2::storage_server_outcome::added));
    }
    BOOST_TEST((w.add(21)._outcome == ec2::storage_server_outcome::refused));

    BOOST_TEST((w.host->backend().create(spec(0x31)) == ec2::volume_refusal::none));
    w.ms += 100;
    w.host->step();
    // General class: two members, each with its config at the same epoch.
    std::vector<std::uint64_t> members;
    std::optional<p::ReplicaConfig> config;
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        if (auto c = config_on(w, s, 0x31)) {
            members.push_back(s);
            if (config) {
                BOOST_TEST(c->epoch == config->epoch);
            }
            config = c;
        }
    }
    BOOST_REQUIRE(config.has_value());
    BOOST_TEST(members.size() == 2U);
    BOOST_TEST(w.sink->failed() == 0U);
    BOOST_TEST(w.sink->stored() >= 2U);

    // The primary's status is its lease request: a grant waits for it and
    // leaves once; a secondary's status grants nothing.
    const auto primary = primary_of(*config);
    BOOST_REQUIRE(primary != 0U);
    const auto secondary = members.front() == primary ? members.back() : members.front();
    BOOST_TEST(
        w.host->on_reports(secondary, {status(secondary, 1, *config, p::ReplicaRole::secondary)}));
    BOOST_TEST(w.sink->take_grants(secondary).empty());
    BOOST_TEST(w.host->on_reports(primary, {status(primary, 1, *config, p::ReplicaRole::primary)}));
    const auto grants = w.sink->take_grants(primary);
    BOOST_REQUIRE(grants.size() == 1U);
    BOOST_TEST(grants.front()._volume == 0x31U);
    BOOST_TEST(grants.front()._epoch == config->epoch);
    BOOST_TEST(w.sink->take_grants(primary).empty());
    // A report naming another server does not count as this one's.
    BOOST_TEST(
        w.host->on_reports(primary, {status(secondary, 2, *config, p::ReplicaRole::primary)}));
    BOOST_TEST(w.sink->take_grants(primary).empty());
}

BOOST_AUTO_TEST_CASE(without_the_leader_lease_no_grant_is_decided) {
    world w;
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        (void)w.add(s);
    }
    BOOST_REQUIRE((w.host->backend().create(spec(0x32)) == ec2::volume_refusal::none));
    std::optional<p::ReplicaConfig> config;
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        if (auto c = config_on(w, s, 0x32)) {
            config = c;
        }
    }
    BOOST_REQUIRE(config.has_value());
    // A second host on the same group whose lease lapsed.
    ec2::volume_host lapsed(
        w.volume, *w.sink, [] { return true; }, [] { return false; }, ec2::volume_backend_classes{},
        [&w] { return m::Time{w.ms}; });
    w.host->stop();
    lapsed.step();
    BOOST_REQUIRE(lapsed.leading());
    const auto primary = primary_of(*config);
    (void)lapsed.on_reports(primary, {status(primary, 1, *config, p::ReplicaRole::primary)});
    BOOST_TEST(w.sink->take_grants(primary).empty());
}

BOOST_AUTO_TEST_CASE(a_fleet_node_passes_on_committed_volume_reports_and_sends_their_grants) {
    world w;
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        (void)w.add(s);
    }
    BOOST_REQUIRE((w.host->backend().create(spec(0x33)) == ec2::volume_refusal::none));
    std::optional<p::ReplicaConfig> config;
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        if (auto c = config_on(w, s, 0x33)) {
            config = c;
        }
    }
    BOOST_REQUIRE(config.has_value());
    const auto primary = primary_of(*config);

    ec2::server_group_backend inner(ec2::server_group_proposer(w.servers),
                                    ec2::server_group_reader(w.servers));
    std::size_t sent = 0;
    std::size_t sent_reports = 0;
    ec2::volume_link_backend link(
        inner,
        [&](std::uint64_t server, const std::vector<std::vector<std::byte>>& reports)
            -> std::optional<std::vector<ec2::volume_lease_grant>> {
            ++sent;
            sent_reports += reports.size();
            // Through the forwarded encoding, as from another member.
            return ec2::decode_lease_grants(ec2::serve_volume_reports(
                [&](std::uint64_t s, const std::vector<std::vector<std::byte>>& r) {
                    (void)w.host->on_reports(s, r);
                    return w.sink->take_grants(s);
                },
                ec2::encode_volume_reports(server, reports)));
        });
    BOOST_REQUIRE(link.link_up(primary, 1, w.ms).has_value());
    // Frames already stored go out; no lease yet.
    auto out = link.outbound(primary);
    BOOST_TEST(std::ranges::none_of(
        out, [](const auto& r) { return r._type == p::RecordType::lease_grant; }));
    BOOST_TEST(std::ranges::any_of(
        out, [](const auto& r) { return r._type == p::RecordType::replica_config; }));

    // A batch with a VM report and the primary's status: only the status
    // goes on, after the batch commits.
    const auto r =
        link.submit(primary, 1, w.ms,
                    {ec2::test::fleet::report_bytes(primary, 1, ec2::test::fleet::vm_exited(9)),
                     status(primary, 2, *config, p::ReplicaRole::primary)});
    BOOST_TEST(r._ok);
    BOOST_TEST(sent == 1U);
    BOOST_TEST(sent_reports == 1U);
    out = link.outbound(primary);
    BOOST_REQUIRE(!out.empty());
    BOOST_TEST((out.front()._type == p::RecordType::lease_grant));
    const auto g = p::decode_lease_grant(out.front()._payload);
    BOOST_REQUIRE(g.has_value());
    BOOST_TEST(g->server_id == primary);
    BOOST_TEST(g->volume_id == 0x33U);
    BOOST_TEST(g->epoch == config->epoch);
    // Sent once.
    out = link.outbound(primary);
    BOOST_TEST(std::ranges::none_of(
        out, [](const auto& x) { return x._type == p::RecordType::lease_grant; }));
    BOOST_TEST(link.granted() == 1U);

    // A batch with no volume report sends nothing on; a batch that does not
    // commit (a gap) sends nothing either.
    (void)link.submit(primary, 1, w.ms,
                      {ec2::test::fleet::report_bytes(primary, 3, ec2::test::fleet::vm_exited(9))});
    BOOST_TEST(sent == 1U);
    w.ms += 1;
    (void)link.submit(primary, 1, w.ms, {status(primary, 9, *config, p::ReplicaRole::primary)});
    BOOST_TEST(sent == 1U);
}

BOOST_AUTO_TEST_CASE(storage_servers_register_through_the_admin_call) {
    world w;
    std::optional<m::StorageServer> seen;
    std::optional<ec2::volume_backend_kind> seen_backend;
    ec2::admin_context ctx{
        ._servers = &w.servers,
        ._catalog = &w.catalog,
        ._signer = nullptr,
        ._now_ms = [] { return std::int64_t{1}; },
        ._add_storage_server =
            [&](const m::StorageServer& s, ec2::volume_backend_kind backend) {
                seen = s;
                // Through the forwarding codec, as a follower sends it.
                return ec2::decode_storage_server_answer(ec2::serve_add_storage_server(
                    [&](const m::StorageServer& x, ec2::volume_backend_kind b) {
                        seen_backend = b;
                        ec2::storage_server_answer a;
                        if (b == ec2::volume_backend_kind::khold) {
                            a._outcome = ec2::storage_server_outcome::refused;
                            a._reason = "no volume class uses khold";
                            return a;
                        }
                        (void)w.host->with_master([&](ec2::volume_master& vm, m::Time now) {
                            const auto r = vm.add_server(x, now);
                            a._outcome = r ? ec2::storage_server_outcome::added
                                           : ec2::storage_server_outcome::refused;
                            if (!r) {
                                a._reason = m::to_string(r.error()._error);
                            }
                        });
                        return a;
                    },
                    ec2::encode_add_storage_server(s, backend)));
            }};
    const auto call = [&](const std::string& body) { return ec2::serve_admin(ctx, body); };
    auto a =
        call(R"({"Op":"AddStorageServer","Server":22,"Port":7300,"CapacityBytes":107374182400})");
    BOOST_TEST_INFO(a._body);
    BOOST_TEST(a._status == 200U);
    BOOST_REQUIRE(seen.has_value());
    BOOST_TEST(seen->rack == 22U);
    BOOST_TEST(seen->port == hold_port);
    BOOST_TEST(seen->capacity_bytes == 100 * gib);
    BOOST_TEST(std::to_integer<int>(seen->endpoint[15]) == 0x22);
    BOOST_TEST((seen_backend == ec2::volume_backend_kind::hold));
    // Again: the master refuses a duplicate, naming why.
    a = call(R"({"Op":"AddStorageServer","Server":22,"Port":7300,"CapacityBytes":1})");
    BOOST_TEST(a._status == 409U);
    BOOST_TEST(a._body.find("Refused") != std::string::npos);
    BOOST_TEST(a._body.find(m::to_string(m::Error::duplicate_server)) != std::string::npos);
    // khold: no CapacityBytes needed, the backend reaches the controller.
    a = call(R"({"Op":"AddStorageServer","Server":23,"Port":7400,"Backend":"khold"})");
    BOOST_TEST((seen_backend == ec2::volume_backend_kind::khold));
    BOOST_TEST(seen->capacity_bytes == 0U);
    BOOST_TEST(a._status == 409U);
    BOOST_TEST(a._body.find("no volume class uses khold") != std::string::npos);
    BOOST_TEST(
        call(R"({"Op":"AddStorageServer","Server":23,"Port":7400,"Backend":"zfs"})")._status ==
        400U);
    BOOST_TEST(call(R"({"Op":"AddStorageServer","Server":23,"Port":7400,"Backend":1})")._status ==
               400U);
    BOOST_TEST(
        call(R"({"Op":"AddStorageServer","Server":99,"Port":7300,"CapacityBytes":1})")._status ==
        404U);
    BOOST_TEST(call(R"({"Op":"AddStorageServer","Server":22,"CapacityBytes":1})")._status == 400U);
    BOOST_TEST(
        call(R"({"Op":"AddStorageServer","Server":22,"Port":7300,"CapacityBytes":0})")._status ==
        400U);
    ctx._add_storage_server = nullptr;
    BOOST_TEST(
        call(R"({"Op":"AddStorageServer","Server":23,"Port":7300,"CapacityBytes":1})")._status ==
        503U);
}

namespace {

/// A khold layout for `server` (task 12a-3d), as khold's controller hands
/// it to the transport: unsigned, its key id the controller's default.
auto layout_for(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
    -> p::VolumeLayout {
    p::VolumeLayout l;
    l.key_id = 1;
    l.server_id = server;
    l.volume_id = volume;
    l.epoch = epoch;
    l.lineage_id = volume + 1000;
    l.capacity_blocks = (8 * gib) / 4096;
    l.qos = {.iops = 3000, .mib_per_s = 125, .burst_iops = 3000, .burst_mib = 125};
    l.timings = {.member_deadline_ms = 1000, .election_min_ms = 1000, .resync_window_s = 900};
    p::StripeGroup g{.group_id = 1, .members = {}};
    for (const std::uint64_t s : {21U, 22U, 23U}) {
        p::LayoutMember mem{.server_id = s,
                            .endpoint = {},
                            .port = 7400,
                            .kind = s == 23U ? p::MemberKind::witness : p::MemberKind::data,
                            .drive = 0};
        BOOST_REQUIRE(inet_pton(AF_INET6, address(s).c_str(), mem.endpoint.data()) == 1);
        g.members.push_back(mem);
    }
    l.groups.push_back(g);
    return l;
}

/// A khold controller as volume_host drives it: what it was asked.
struct fake_khold final : kythira::hosted_block_volume_backend {
    bool lead = false;
    bool refuse_takeover = false;
    int takeovers = 0;
    int step_downs = 0;
    int ticks = 0;
    std::vector<std::vector<std::byte>> reports;

    auto take_leadership(time /*now*/) -> bool override {
        ++takeovers;
        lead = !refuse_takeover;
        return lead;
    }
    auto step_down() -> void override {
        ++step_downs;
        lead = false;
    }
    [[nodiscard]] auto leading() const -> bool override { return lead; }
    auto tick(time /*now*/) -> void override { ++ticks; }
    auto on_report(std::span<const std::byte> bytes, time /*now*/) -> void override {
        reports.emplace_back(bytes.begin(), bytes.end());
    }
    auto create(const kythira::block_volume_spec& /*s*/) -> kythira::block_volume_refusal override {
        return lead ? kythira::block_volume_refusal::none
                    : kythira::block_volume_refusal::unavailable;
    }
    auto destroy(std::uint64_t /*id*/) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::unknown;
    }
    auto modify(const kythira::block_volume_spec& /*s*/) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::unknown;
    }
    auto enable_io(std::uint64_t /*id*/) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::unknown;
    }
    [[nodiscard]] auto condition(std::uint64_t /*id*/) const
        -> std::optional<kythira::block_volume_condition> override {
        return std::nullopt;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(khold_layouts_reach_their_server_signed_per_epoch) {
    world w;
    w.sink->send_layout(layout_for(22, 0x41, 3));
    BOOST_TEST(w.sink->failed() == 0U);
    const auto frame = [&](std::uint64_t server) -> std::optional<ec2::outbox_frame> {
        const auto rec = w.record(server);
        const auto it = rec._frames.find(ec2::volume_layout_frame_key(0x41));
        if (it == rec._frames.end()) {
            return std::nullopt;
        }
        return it->second;
    };
    BOOST_TEST(!frame(21).has_value());  // one frame per recipient
    auto f = frame(22);
    BOOST_REQUIRE(f.has_value());
    BOOST_TEST(f->_type == static_cast<std::uint16_t>(p::RecordType::volume_layout));
    BOOST_TEST(f->_version == 3U);
    const auto pub = ec2::test::fixed<32>(ec2::test::rfc_test1_public);
    const auto& bytes = f->_payload;
    BOOST_TEST(
        ec2::ed25519_verify(pub, p::volume_layout_signed_bytes(bytes), std::span(bytes).last(64)));
    auto l = p::decode_volume_layout(bytes);
    BOOST_REQUIRE(l.has_value());
    // Signed under the catalog's controller key, not the controller's default.
    BOOST_TEST(l->key_id == ec2::test::fleet::key1);
    BOOST_TEST(l->server_id == 22U);

    // A newer epoch replaces it; an older one is stale and leaves it.
    w.sink->send_layout(layout_for(22, 0x41, 4));
    BOOST_TEST(frame(22)->_version == 4U);
    w.sink->send_layout(layout_for(22, 0x41, 2));
    BOOST_TEST(frame(22)->_version == 4U);
    BOOST_TEST(w.sink->failed() == 0U);

    // A layout that does not encode, and an unregistered server, fail.
    auto bad = layout_for(22, 0x42, 1);
    bad.groups.clear();
    w.sink->send_layout(bad);
    BOOST_TEST(w.sink->failed() == 1U);
    w.sink->send_layout(layout_for(99, 0x42, 1));
    BOOST_TEST(w.sink->failed() == 2U);
}

BOOST_AUTO_TEST_CASE(khold_leads_ticks_and_reads_reports_with_the_master) {
    world w;
    fake_khold k;
    bool leads = true;
    ec2::volume_host host(
        w.volume, *w.sink, [&] { return leads; }, [] { return true; },
        ec2::volume_backend_classes{._general = ec2::volume_backend_kind::khold},
        [&w] { return m::Time{w.ms}; }, m::Timing{}, m::Limits{}, &k);
    host.step();
    BOOST_TEST(host.leading());
    BOOST_TEST(host.khold_leading());
    BOOST_TEST(k.takeovers == 1);
    BOOST_TEST(k.ticks == 1);
    host.step();
    BOOST_TEST(k.takeovers == 1);  // still leading: no second rebuild
    BOOST_TEST(k.ticks == 2);

    // gp3 is khold's class, io2 hold's.
    BOOST_TEST((host.backend().create(spec(0x51)) == ec2::volume_refusal::none));
    auto io2 = spec(0x52);
    io2._provisioned = true;
    BOOST_TEST((host.backend().create(io2) == ec2::volume_refusal::no_placement));

    // Reports reach both; khold keeps the bytes of the reporting server.
    p::Capacity cap;
    cap.link_mbps = 25'000;
    BOOST_TEST(host.on_reports(21, {ec2::test::fleet::report_bytes(21, 1, cap),
                                    ec2::test::fleet::report_bytes(22, 2, cap)}));
    BOOST_TEST(k.reports.size() == 1U);
    BOOST_TEST(host.reports() == 1U);
    BOOST_TEST(host.with_khold([](kythira::hosted_block_volume_backend::time) {}));

    // A refused khold rebuild is retried without holding hold back.
    leads = false;
    host.step();
    BOOST_TEST(!host.leading());
    BOOST_TEST(!host.khold_leading());
    BOOST_TEST(k.step_downs == 1);
    BOOST_TEST(!host.with_khold([](kythira::hosted_block_volume_backend::time) {}));
    leads = true;
    k.refuse_takeover = true;
    host.step();
    BOOST_TEST(host.leading());
    BOOST_TEST(!host.khold_leading());
    BOOST_TEST(host.failed_khold_takeovers() == 1U);
    BOOST_TEST((host.backend().create(spec(0x53)) == ec2::volume_refusal::unavailable));
    k.refuse_takeover = false;
    host.step();
    BOOST_TEST(host.khold_leading());
    BOOST_TEST(k.takeovers == 3);
    host.stop();
    BOOST_TEST(!host.khold_leading());
}

BOOST_AUTO_TEST_CASE(forwarded_messages_refuse_what_does_not_decode) {
    const auto never = [](std::uint64_t, const std::vector<std::vector<std::byte>>&) {
        BOOST_FAIL("must not run");
        return std::vector<ec2::volume_lease_grant>{};
    };
    BOOST_TEST(!ec2::serve_volume_reports(never, std::vector<std::byte>{}).has_value());
    auto ok = ec2::encode_volume_reports(5, {{std::byte{1}, std::byte{2}}});
    ok.pop_back();
    BOOST_TEST(!ec2::serve_volume_reports(never, ok).has_value());
    BOOST_TEST(!ec2::serve_volume_reports(never, ec2::encode_volume_reports(0, {})).has_value());
    BOOST_TEST(!ec2::decode_lease_grants(std::nullopt).has_value());
    BOOST_TEST(
        !ec2::decode_lease_grants(std::vector<std::byte>{std::byte{1}, std::byte{0}}).has_value());
    const std::vector<ec2::volume_lease_grant> gs{{._server = 1, ._volume = 2, ._epoch = 3}};
    BOOST_TEST((ec2::decode_lease_grants(ec2::encode_lease_grants(gs)) == gs));
    BOOST_TEST(
        (ec2::volume_message_kind(ec2::encode_volume_reports(5, {})) == ec2::volume_call::reports));
    BOOST_TEST(!ec2::volume_message_kind(ec2::encode_volume_call(ec2::volume_call::destroy, 1))
                    .has_value());
    BOOST_TEST((ec2::decode_storage_server_answer(std::nullopt)._outcome ==
                ec2::storage_server_outcome::unavailable));
    BOOST_TEST((ec2::decode_storage_server_answer(
                    std::vector<std::byte>{std::byte{1}, std::byte{9}, std::byte{0}})
                    ._outcome == ec2::storage_server_outcome::unavailable));
}
