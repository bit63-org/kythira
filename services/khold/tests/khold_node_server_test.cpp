// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_node's group hosting (.kiro/specs/khold-block-service/ task 13):
// three node::Server instances on the in-process multi_raft fabric, each
// with its own drive (MemFileLayer) and Raft log kept across restarts.
// From the controller's layouts alone they found the group, elect a data
// leader, take writes and read them back; a restarted member opens its
// replica rather than seeding it again; a replacement member joins as a
// learner, the leader brings it in, and the member it replaces retires;
// reports carry every hosted group. Also the peer wire's codecs.

#define BOOST_TEST_MODULE khold_node_server_test
#include <boost/test/unit_test.hpp>

#include "khold_raft_group.hpp"
#include "khold_test_layout.hpp"
#include "multi_raft_test_fabric.hpp"

#include <kythira/khold/node/peer_wire.hpp>
#include <kythira/khold/node/server.hpp>

#include <raft/future_default.hpp>
#include <raft/multi_raft_impl.hpp>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#endif

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
namespace {
struct folly_init_fixture {
    folly_init_fixture() {
        int argc = 1;
        char* argv_data[] = {const_cast<char*>("khold_node_server_test"), nullptr};
        char** argv = argv_data;
        init_ = std::make_unique<folly::Init>(&argc, &argv);
    }
    std::unique_ptr<folly::Init> init_;
};
}  // namespace
BOOST_GLOBAL_FIXTURE(folly_init_fixture);
#endif

namespace {

namespace kh = kythira::khold;
namespace kn = kythira::khold::node;
namespace krg = khold_raft_group;
namespace proto = ak::proto;
using kythira::testing::fabric_client;
using kythira::testing::fabric_server;
using kythira::testing::message_fabric;
using namespace std::chrono_literals;

using log_engine_t = krg::shared_engine;
using sink_t = kh::StripeGroupSink<log_engine_t::log_entry_t>;

struct host_types {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    using promise_type = kythira::promise_default<std::vector<std::byte>>;
    using try_type = kythira::try_default<std::vector<std::byte>>;
    using node_id_type = std::uint64_t;
    using term_id_type = std::uint64_t;
    using log_index_type = std::uint64_t;
    using group_id_type = std::uint64_t;
    using serialized_data_type = std::vector<std::byte>;
    using serializer_type = kythira::json_rpc_serializer<serialized_data_type>;
    using network_client_type = fabric_client;
    using network_server_type = fabric_server;
    using persistence_engine_type = kythira::append_sink_persistence<log_engine_t, sink_t>;
    using logger_type = kythira::console_logger;
    using metrics_type = kythira::noop_metrics;
    using membership_manager_type = kythira::default_membership_manager<node_id_type>;
    using state_machine_type = kh::StripeGroupStateMachine;
    using configuration_type = kythira::raft_configuration;
    using log_entry_type = kythira::log_entry<term_id_type, log_index_type>;
    using cluster_configuration_type = kythira::cluster_configuration<node_id_type>;
    using snapshot_type = kythira::snapshot<node_id_type, term_id_type, log_index_type>;
    using request_vote_request_type =
        kythira::request_vote_request<node_id_type, term_id_type, log_index_type, group_id_type>;
    using request_vote_response_type = kythira::request_vote_response<term_id_type, group_id_type>;
    using append_entries_request_type =
        kythira::append_entries_request<node_id_type, term_id_type, log_index_type, log_entry_type,
                                        group_id_type>;
    using append_entries_response_type =
        kythira::append_entries_response<term_id_type, log_index_type, group_id_type>;
    using install_snapshot_request_type =
        kythira::install_snapshot_request<node_id_type, term_id_type, log_index_type,
                                          group_id_type>;
    using install_snapshot_response_type =
        kythira::install_snapshot_response<term_id_type, group_id_type>;
};

using server_t = kn::Server<host_types>;
using raft_config_t = server_t::raft_config;

constexpr std::uint64_t group = khold_test::first_group_id;
constexpr std::uint32_t bs = 4096;
constexpr std::uint32_t unit = 64 * 1024;
constexpr std::uint64_t capacity = 256;
constexpr std::size_t max_servers = 5;

auto base_layout(std::uint64_t epoch) -> proto::VolumeLayout {
    return khold_test::layout(epoch, capacity, bs, unit, 1);
}

// One server's lasting state: its drive and its groups' logs.
struct Disk {
    std::shared_ptr<kh::MemFileLayer> files = std::make_shared<kh::MemFileLayer>();
    std::mutex mu;
    std::map<std::uint64_t, std::shared_ptr<krg::shared_store>> logs;

    Disk() {
        BOOST_REQUIRE(files->make_dir("/drive0").has_value());
        BOOST_REQUIRE(files->make_dir("/state").has_value());
    }
    auto log(std::uint64_t g) -> std::shared_ptr<krg::shared_store> {
        const std::lock_guard lock{mu};
        auto& l = logs[g];
        if (!l) {
            l = std::make_shared<krg::shared_store>();
        }
        return l;
    }
    auto remove(std::uint64_t g) -> void {
        const std::lock_guard lock{mu};
        logs.erase(g);
    }
};

class Cluster;

// Peer requests go straight to the target server, as the daemon's HTTPS
// link would carry them; a stopped server does not answer.
class Link final : public kn::PeerLink {
public:
    Link(Cluster& c, std::uint64_t self) : _c{&c}, _self{self} {}
    auto send(const proto::LayoutMember& to, std::vector<std::byte> request, Done done)
        -> void override;

private:
    Cluster* _c;
    std::uint64_t _self;
};

class Cluster {
public:
    message_fabric fabric;
    std::array<Disk, max_servers + 1> disks;
    std::array<std::unique_ptr<server_t>, max_servers + 1> servers;
    std::mutex mu;
    std::vector<proto::ReportBody> reports;

    auto start(std::uint64_t id) -> server_t& {
        raft_config_t cfg{.node_id = id,
                          .network_client = fabric_client{fabric, id},
                          .network_server = fabric_server{fabric, id},
                          .store_factory = {}};
        cfg.config = krg::make_config();
        cfg.config._read_lease = true;
        cfg.config._snapshot_disk_margin_bytes = 0;
        cfg.logger = kythira::console_logger(kythira::log_level::error);
        cfg.logger_factory = [](const std::uint64_t&) {
            return kythira::console_logger(kythira::log_level::error);
        };
        cfg.executor_stripes = 2;
        kn::ServerOptions<log_engine_t> o;
        o.server_id = id;
        o.drives = {"/drive0"};
        o.state_dir = "/state";
        o.files = disks[id].files;
        o.log_factory = [d = &disks[id]](std::uint64_t g) { return log_engine_t{d->log(g)}; };
        o.log_remove = [d = &disks[id]](std::uint64_t g) { d->remove(g); };
        o.peers = std::make_shared<Link>(*this, id);
        o.scrub.reset();
        o.probe_retry = 100ms;
        o.status_interval = 100ms;
        o.group.attempt_timeout = 500ms;
        o.report = [this](proto::ReportBody b) {
            const std::lock_guard lock{mu};
            reports.push_back(std::move(b));
        };
        servers[id] = std::make_unique<server_t>(std::move(cfg), std::move(o));
        servers[id]->start();
        return *servers[id];
    }

    auto stop(std::uint64_t id) -> void {
        if (servers[id]) {
            servers[id]->stop();
            servers[id].reset();
        }
    }

    ~Cluster() {
        for (std::uint64_t id = 1; id <= max_servers; ++id) {
            stop(id);
        }
    }

    auto send_layout(std::uint64_t id, const proto::VolumeLayout& l) -> void {
        auto mine = l;
        mine.server_id = id;
        servers[id]->accept_layout(mine, khold_test::frame(mine));
    }

    // Runs `fn` on server `id`'s driving thread and waits for its result.
    template<typename F> auto on(std::uint64_t id, F fn) -> decltype(fn()) {
        std::promise<decltype(fn())> p;
        auto f = p.get_future();
        servers[id]->post([&p, &fn] { p.set_value(fn()); });
        BOOST_REQUIRE(f.wait_for(5s) == std::future_status::ready);
        return f.get();
    }

    // What each server makes of the group, for a failed wait.
    auto dump() -> std::string {
        std::string out;
        for (std::uint64_t id = 1; id <= max_servers; ++id) {
            if (!servers[id]) {
                continue;
            }
            out += on(id, [&] {
                std::string s = "server " + std::to_string(id) + ":";
                auto l = servers[id]->local(group);
                auto* n = servers[id]->raft().group_node(
                    kythira::service_node::group_space::composite(
                        kythira::service_node::module_numbers::khold)
                        .to_host(group));
                if (!l || n == nullptr) {
                    return s + " no group\n";
                }
                const auto cfg = n->current_configuration();
                s += " leads=" + std::to_string(l->leadership().leading ? 1 : 0) +
                     " term=" + std::to_string(n->get_current_term()) +
                     " last=" + std::to_string(n->last_log_index()) +
                     " applied=" + std::to_string(n->last_applied_index()) +
                     " epoch=" + std::to_string(l->group()->layout_epoch()) +
                     " suspect=" + std::to_string(l->group()->suspect().size()) +
                     " joint=" + std::to_string(cfg.is_joint_consensus() ? 1 : 0) + " voters=";
                for (const auto v : cfg.nodes()) {
                    s += std::to_string(v) + ",";
                }
                s += " learners=";
                for (const auto v : cfg.learners()) {
                    s += std::to_string(v) + ",";
                }
                return s + "\n";
            });
        }
        return out;
    }

    auto leader() -> std::optional<std::uint64_t> {
        for (std::uint64_t id = 1; id <= max_servers; ++id) {
            if (!servers[id]) {
                continue;
            }
            const bool leads = on(id, [&] {
                auto l = servers[id]->local(group);
                return l && l->leadership().leading && l->settled() &&
                       l->group()->layout_epoch() != 0;
            });
            if (leads) {
                return id;
            }
        }
        return std::nullopt;
    }

    // Serves one part on the leader; nullopt when none answers.
    auto part(std::uint64_t id, proto::HoldV2Opcode op, std::uint64_t lba,
              std::vector<std::byte> data, std::uint64_t epoch) -> std::optional<kh::PartResult> {
        std::promise<kh::PartResult> p;
        auto f = p.get_future();
        servers[id]->post([&, data = std::move(data)]() mutable {
            auto l = servers[id]->local(group);
            kh::Part part;
            part.header.opcode = op;
            part.header.volume_id = khold_test::volume_id;
            part.header.epoch = epoch;
            part.header.attachment_id = khold_test::attachment_id;
            part.header.generation = khold_test::generation;
            part.header.group_id = group;
            part.header.lba = lba;
            part.header.blocks = 1;
            if (op == proto::HoldV2Opcode::write) {
                part.crcs = kh::block_crcs(data, bs);
                part.data = std::move(data);
            }
            l->serve(std::move(part), [&p](kh::PartResult r) { p.set_value(std::move(r)); });
        });
        if (f.wait_for(5s) != std::future_status::ready) {
            return std::nullopt;
        }
        return f.get();
    }

    auto write_ok(std::uint64_t lba, std::byte fill, std::uint64_t epoch) -> bool {
        return krg::wait_until([&] {
            const auto l = leader();
            if (!l) {
                return false;
            }
            const auto r =
                part(*l, proto::HoldV2Opcode::write, lba, std::vector<std::byte>(bs, fill), epoch);
            return r && r->status == proto::HoldV2Status::ok;
        });
    }

    auto reads(std::uint64_t lba, std::byte fill, std::uint64_t epoch) -> bool {
        return krg::wait_until([&] {
            const auto l = leader();
            if (!l) {
                return false;
            }
            const auto r = part(*l, proto::HoldV2Opcode::read, lba, {}, epoch);
            return r && r->status == proto::HoldV2Status::ok && r->data.size() == bs &&
                   r->data.front() == fill && r->data.back() == fill;
        });
    }
};

auto Link::send(const proto::LayoutMember& to, std::vector<std::byte> request, Done done) -> void {
    auto* target = to.server_id <= max_servers ? _c->servers[to.server_id].get() : nullptr;
    if (target == nullptr) {
        done(std::nullopt);
        return;
    }
    target->peer_request(_self, std::move(request),
                         [done = std::move(done)](std::vector<std::byte> answer) mutable {
                             done(answer.empty() ? std::nullopt : std::optional{std::move(answer)});
                         });
}

}  // namespace

BOOST_AUTO_TEST_CASE(peer_wire_round_trips) {
    const kn::PeerRequest probe = kn::ProbeRequest{7};
    const auto p = kn::decode_request(kn::encode(probe));
    BOOST_REQUIRE(p && std::holds_alternative<kn::ProbeRequest>(*p));
    BOOST_TEST(std::get<kn::ProbeRequest>(*p).group == 7U);

    const kn::PeerRequest copy = kn::CopyRequest{7, {16, 4}, 3, 99};
    const auto c = kn::decode_request(kn::encode(copy));
    BOOST_REQUIRE(c && std::holds_alternative<kn::CopyRequest>(*c));
    const auto& cr = std::get<kn::CopyRequest>(*c);
    BOOST_TEST(cr.range.lba == 16U);
    BOOST_TEST(cr.range.blocks == 4U);
    BOOST_TEST(cr.term == 3U);
    BOOST_TEST(cr.index == 99U);

    const kn::PeerRequest suspect = kn::SuspectReport{7, 2, {{1, 2}, {8, 1}}};
    const auto s = kn::decode_request(kn::encode(suspect));
    BOOST_REQUIRE(s && std::holds_alternative<kn::SuspectReport>(*s));
    BOOST_TEST(std::get<kn::SuspectReport>(*s).ranges.size() == 2U);

    auto bytes = kn::encode(copy);
    bytes.push_back(std::byte{0});
    BOOST_TEST(!kn::decode_request(bytes).has_value());
    bytes.resize(5);
    BOOST_TEST(!kn::decode_request(bytes).has_value());
    BOOST_TEST(!kn::decode_request(std::vector<std::byte>{std::byte{9}}).has_value());

    const kn::ProbeAnswer a{kn::ReplicaState::fresh, 3, 0xABC, true, false};
    BOOST_TEST((kn::decode_probe_answer(kn::encode(a)) == a));

    kh::GroupCommand cmd;
    cmd.kind = kh::CommandKind::reconcile;
    cmd.lba = 4;
    cmd.blocks = 1;
    cmd.payload.assign(bs, std::byte{0x5A});
    cmd.crcs = kh::block_crcs(cmd.payload, bs);
    const auto ca =
        kn::decode_copy_answer(kn::encode(kn::CopyAnswer{kn::CopyStatus::copied, cmd}), bs);
    BOOST_REQUIRE(ca && ca->command);
    BOOST_TEST(ca->command->lba == 4U);
    const auto nr = kn::decode_copy_answer(kn::encode(kn::CopyAnswer{}), bs);
    BOOST_REQUIRE(nr.has_value());
    BOOST_TEST((nr->status == kn::CopyStatus::not_ready));
}

BOOST_AUTO_TEST_CASE(members_found_the_group_from_layouts_and_serve_writes) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    const auto l = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    const auto leader = *c.leader();
    BOOST_TEST(leader != 3U, "the witness leads");
    for (std::uint64_t id = 1; id <= 3; ++id) {
        BOOST_TEST(c.servers[id]->stats().founded == 1U);
        BOOST_TEST(c.servers[id]->allowed_peer(id == 1 ? 2 : 1));
        BOOST_TEST(!c.servers[id]->allowed_peer(9));
    }
    BOOST_REQUIRE(c.write_ok(3, std::byte{0x11}, 1));
    BOOST_REQUIRE(c.reads(3, std::byte{0x11}, 1));
    // Every member reported the group, with its kind.
    BOOST_REQUIRE(krg::wait_until([&] {
        const std::lock_guard lock{c.mu};
        std::set<std::uint8_t> kinds;
        for (const auto& r : c.reports) {
            if (const auto* s = std::get_if<proto::GroupStatus>(&r)) {
                for (const auto& e : s->entries) {
                    if (e.group_id == group && e.epoch == 1) {
                        kinds.insert(e.kind);
                    }
                }
            }
        }
        return kinds.size() == 2;
    }));
}

BOOST_AUTO_TEST_CASE(a_restarted_member_opens_its_replica) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    const auto l = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(c.write_ok(5, std::byte{0x22}, 1));
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.stop(id);
    }
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(c.reads(5, std::byte{0x22}, 1));
    for (std::uint64_t id = 1; id <= 3; ++id) {
        BOOST_TEST(c.servers[id]->stats().founded == 0U);
        BOOST_TEST(c.servers[id]->stats().opened == 1U);
    }
    BOOST_REQUIRE(c.write_ok(6, std::byte{0x23}, 1));
}

BOOST_AUTO_TEST_CASE(a_replacement_joins_as_a_learner_and_the_old_member_retires) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    const auto l1 = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l1);
    }
    BOOST_REQUIRE(c.write_ok(7, std::byte{0x33}, 1));
    // The controller moves the data member that does not lead to server 4.
    const auto leader = *c.leader();
    const std::uint64_t moved = leader == 1 ? 2 : 1;
    auto l2 = l1;
    l2.epoch = 2;
    for (auto& m : l2.groups.front().members) {
        if (m.server_id == moved) {
            m.server_id = 4;
            m.endpoint = khold_test::endpoint(4);
        }
    }
    std::ranges::sort(l2.groups.front().members, {}, &proto::LayoutMember::server_id);
    c.start(4);
    for (const std::uint64_t id :
         {std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{3}, std::uint64_t{4}}) {
        c.send_layout(id, l2);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.servers[4]->stats().joined == 1; }));
    const bool retired = krg::wait_until([&] { return c.servers[moved]->stats().retired == 1; },
                                         std::chrono::milliseconds{20000});
    BOOST_REQUIRE_MESSAGE(retired, c.dump());
    BOOST_TEST(c.on(moved, [&] { return c.servers[moved]->hosted_groups().empty(); }));
    // The new member holds what was written before it joined.
    BOOST_REQUIRE(c.reads(7, std::byte{0x33}, 2));
    BOOST_REQUIRE(c.write_ok(8, std::byte{0x34}, 2));
    BOOST_REQUIRE(krg::wait_until([&] {
        return c.on(4, [&] {
            auto l = c.servers[4]->local(group);
            return l && l->group()->apply_mark() > kn::seed_index && l->group()->suspect().empty();
        });
    }));
}
