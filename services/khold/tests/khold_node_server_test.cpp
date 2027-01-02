// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_node's group hosting (.kiro/specs/khold-block-service/ task 13):
// three node::Server instances on the in-process multi_raft fabric, each
// with its own drive (MemFileLayer) and Raft log kept across restarts.
// From the controller's layouts alone they found the group, elect a data
// leader, take writes and read them back; a restarted member opens its
// replica rather than seeding it again; a replacement member joins as a
// learner, the leader brings it in, and the member it replaces retires;
// reports carry every hosted group; snapshot cuts hold answers (task 27d)
// and uploads store the leader's column (task 27e). Also the peer wire's
// codecs.

#define BOOST_TEST_MODULE khold_node_server_test
#include <boost/test/unit_test.hpp>

#include "khold_memory_object_store.hpp"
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

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string_view>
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
constexpr std::uint32_t snapshot_store = 1;
constexpr std::string_view snapshot_prefix = "snaps";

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
    // The snapshot store every server uploads to (task 27e).
    std::shared_ptr<khold_test::MemoryStore> store = std::make_shared<khold_test::MemoryStore>();

    auto start(std::uint64_t id, bool gateway_only = false) -> server_t& {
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
        if (gateway_only) {
            o.data_role = false;
            o.forward = [this, id](const proto::LayoutMember& to, const proto::VolumeLayout& l,
                                   const kh::Part& part, kh::ForwardDone done) {
                forward(id, to, l, part, std::move(done));
            };
        }
        o.report = [this](proto::ReportBody b) {
            const std::lock_guard lock{mu};
            reports.push_back(std::move(b));
        };
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
        o.upload = [store = store](
                       std::uint32_t store_id, kh::ColumnUploadJob job, const kh::ReadFrozen& read,
                       const std::function<void(const kh::UploadProgress&)>& progress,
                       std::stop_token stop) -> std::expected<kh::UploadResult, kh::UploadError> {
            if (store_id != snapshot_store) {
                return std::unexpected(kh::UploadError::store_failed);
            }
            job.prefix = snapshot_prefix;
            return kh::upload_column(job, *store, read, progress, stop);
        };
#endif
        o.progress_interval = 50ms;
        o.group.fetch_source = [this, id](const proto::VolumeLayout& l, std::uint64_t g,
                                          std::uint64_t chunk,
                                          std::function<void(kh::SourceChunk)> done) {
            if (source) {
                source(id, l, g, chunk, std::move(done));
            } else {
                done(std::unexpected(kh::SourceError::unavailable));
            }
        };
        servers[id] = std::make_unique<server_t>(std::move(cfg), std::move(o));
        servers[id]->start();
        return *servers[id];
    }

    // The gateway's internal session, in process: a fresh session on the
    // target server per part, opened with HELLO (role gateway) as the
    // daemon's forward link opens one per member and volume.
    auto forward(std::uint64_t self, const proto::LayoutMember& to, const proto::VolumeLayout& l,
                 const kh::Part& part, kh::ForwardDone done) -> void {
        auto* target = to.server_id <= max_servers ? servers[to.server_id].get() : nullptr;
        if (target == nullptr) {
            done(std::unexpected(std::string("down")));
            return;
        }
        const auto conn = ++next_conn;
        // `done` runs exactly once (the Forward contract). A refused HELLO
        // is the part's answer: the part frame behind it is then answered
        // `bad_request` by a session that never opened, and that second
        // answer used to reach `done` too.
        struct State {
            bool hello_done{false};
            bool answered{false};
            kh::ForwardDone done;
            auto finish(kh::ForwardResult r) -> void {
                if (!answered) {
                    answered = true;
                    done(std::move(r));
                }
            }
        };
        auto st = std::make_shared<State>(State{false, false, std::move(done)});
        target->session_open(conn, self, [st, target, conn](std::vector<std::byte> bytes) {
            const auto f = proto::decode_hold_v2_frame(bytes);
            if (!st->hello_done) {
                st->hello_done = true;
                if (!f || f->header.status != proto::HoldV2Status::ok) {
                    st->finish(std::unexpected(std::string("hello refused")));
                    target->session_close(conn);
                }
                return;
            }
            kh::ForwardAnswer a;
            if (f) {
                a.header = f->header;
                if (const auto* r = std::get_if<proto::HoldV2Redirect>(&f->payload)) {
                    a.redirect = *r;
                }
                if (const auto* d = std::get_if<proto::BlockData>(&f->payload)) {
                    a.data.assign(d->data.begin(), d->data.end());
                    for (std::size_t i = 0; i + 4 <= d->crcs.size(); i += 4) {
                        std::uint32_t c32 = 0;
                        for (std::size_t b = 0; b < 4; ++b) {
                            c32 |= std::to_integer<std::uint32_t>(d->crcs[i + b]) << (8U * b);
                        }
                        a.crcs.push_back(c32);
                    }
                }
            }
            st->finish(f ? kh::ForwardResult{std::move(a)}
                         : kh::ForwardResult{std::unexpected(std::string("bad frame"))});
            target->session_close(conn);
        });
        // A frame the target refuses (no session, or one that closed) gets
        // no answer: it fails the part, as a dropped connection would.
        const auto refused = [st] { st->finish(std::unexpected(std::string("frame refused"))); };
        proto::HoldV2Frame hello;
        hello.header.opcode = proto::HoldV2Opcode::hello;
        hello.header.volume_id = l.volume_id;
        hello.header.epoch = l.epoch;
        hello.payload = proto::HoldV2Hello{proto::HoldV2Role::gateway};
        target->session_frame(conn, *proto::encode_hold_v2_frame(hello), refused);
        proto::HoldV2Frame f;
        f.header = part.header;
        std::vector<std::byte> crcs;
        for (const auto c : part.crcs) {
            for (unsigned b = 0; b < 4; ++b) {
                crcs.push_back(std::byte{static_cast<std::uint8_t>(c >> (8U * b))});
            }
        }
        if (part.header.opcode == proto::HoldV2Opcode::write) {
            f.payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = part.data};
        }
        target->session_frame(conn, *proto::encode_hold_v2_frame(f), refused);
    }
    std::atomic<std::uint64_t> next_conn{1000};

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
                auto* n =
                    servers[id]->raft().group_node(kythira::service_node::group_space::composite(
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

    // The snapshot or image a restored volume hydrates from, asked on the
    // asking server's thread (set before that server starts).
    std::function<void(std::uint64_t server, const proto::VolumeLayout&, std::uint64_t group,
                       std::uint64_t chunk, std::function<void(kh::SourceChunk)>)>
        source;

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
    for (const auto st : {kn::CopyStatus::corrupt, kn::CopyStatus::suspect}) {
        const auto back = kn::decode_copy_answer(kn::encode(kn::CopyAnswer{st, std::nullopt}), bs);
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST((back->status == st));
    }
    const std::array<std::byte, 1> unknown{std::byte{4}};
    BOOST_TEST(!kn::decode_copy_answer(unknown, bs).has_value());

    // read_cut (task 28c): the request, and each answer's shape.
    const kn::PeerRequest rc = kn::ReadCutRequest{7, 9, 3};
    const auto rcb = kn::decode_request(kn::encode(rc));
    BOOST_REQUIRE(rcb && std::holds_alternative<kn::ReadCutRequest>(*rcb));
    BOOST_TEST(std::get<kn::ReadCutRequest>(*rcb).cut_id == 9U);
    BOOST_TEST(std::get<kn::ReadCutRequest>(*rcb).chunk == 3U);
    BOOST_TEST(!kn::decode_request(kn::encode(kn::PeerRequest{kn::ReadCutRequest{7, 0, 3}})));
    const kn::ReadCutAnswer ok{kn::ReadCutStatus::ok, 0,
                               std::vector<std::byte>(2 * bs, std::byte{7})};
    BOOST_TEST((kn::decode_read_cut_answer(kn::encode(ok), bs) == ok));
    const kn::ReadCutAnswer redirect{kn::ReadCutStatus::not_leader, 2, {}};
    BOOST_TEST((kn::decode_read_cut_answer(kn::encode(redirect), bs) == redirect));
    const kn::ReadCutAnswer gone{kn::ReadCutStatus::gone, 0, {}};
    BOOST_TEST((kn::decode_read_cut_answer(kn::encode(gone), bs) == gone));
    auto torn = kn::encode(ok);
    torn.pop_back();  // not whole blocks
    BOOST_TEST(!kn::decode_read_cut_answer(torn, bs).has_value());
    auto extra = kn::encode(gone);
    extra.push_back(std::byte{0});
    BOOST_TEST(!kn::decode_read_cut_answer(extra, bs).has_value());
    auto led = kn::encode(gone);
    led[1] = std::byte{1};  // a leader on anything but not_leader
    BOOST_TEST(!kn::decode_read_cut_answer(led, bs).has_value());
    auto bad = kn::encode(gone);
    bad[0] = std::byte{5};
    BOOST_TEST(!kn::decode_read_cut_answer(bad, bs).has_value());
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

// Task 14 (Requirements 14.3 and 14.4): a split layout. Server 4 holds no
// replica and no Raft membership; the layout names it as the volume's
// gateway, so it admits the attached initiator and forwards each part to
// the group's leader over an internal gateway session, finding the
// leader by REDIRECTs. Members refuse a gateway session from a server the
// layout does not name.
BOOST_AUTO_TEST_CASE(a_gateway_only_server_forwards_parts_to_the_leader) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    c.start(4, true);
    auto l = base_layout(1);
    l.gateways = {{4, khold_test::endpoint(4), khold_test::port}};
    for (std::uint64_t id = 1; id <= 4; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    BOOST_REQUIRE(krg::wait_until([&] { return c.servers[4]->stats().forward_groups == 1U; }));
    BOOST_TEST(c.servers[4]->hosted_groups().empty());
    BOOST_TEST(c.servers[4]->stats().founded == 0U);

    // The initiator's session on the gateway, as the attached server.
    std::mutex mu;
    std::condition_variable cv;
    std::vector<proto::HoldV2Frame> answers;
    std::vector<std::vector<std::byte>> raw;
    c.servers[4]->session_open(1, khold_test::attachment_server, [&](std::vector<std::byte> b) {
        const std::lock_guard lock{mu};
        raw.push_back(std::move(b));
        answers.push_back(*proto::decode_hold_v2_frame(raw.back()));
        cv.notify_all();
    });
    auto call = [&](proto::HoldV2Frame f) -> proto::HoldV2Frame {
        std::unique_lock lock{mu};
        const auto n = answers.size();
        lock.unlock();
        c.servers[4]->session_frame(1, *proto::encode_hold_v2_frame(f), [] {});
        lock.lock();
        BOOST_REQUIRE(cv.wait_for(lock, 10s, [&] { return answers.size() > n; }));
        return answers.back();
    };
    proto::HoldV2Frame hello;
    hello.header.opcode = proto::HoldV2Opcode::hello;
    hello.header.volume_id = khold_test::volume_id;
    hello.header.epoch = 1;
    hello.header.attachment_id = khold_test::attachment_id;
    hello.header.generation = khold_test::generation;
    hello.payload = proto::HoldV2Hello{proto::HoldV2Role::initiator};
    BOOST_REQUIRE((call(hello).header.status == proto::HoldV2Status::ok));

    auto block = [&](proto::HoldV2Opcode op, std::uint64_t lba, std::vector<std::byte> data) {
        proto::HoldV2Frame f;
        f.header.opcode = op;
        f.header.request_id = lba + 1;
        f.header.volume_id = khold_test::volume_id;
        f.header.epoch = 1;
        f.header.attachment_id = khold_test::attachment_id;
        f.header.generation = khold_test::generation;
        f.header.group_id = group;
        f.header.lba = lba;
        f.header.blocks = 1;
        std::vector<std::byte> crcs;
        if (op == proto::HoldV2Opcode::write) {
            const auto c32 = ak::crc32c::of(data);
            for (unsigned b = 0; b < 4; ++b) {
                crcs.push_back(std::byte{static_cast<std::uint8_t>(c32 >> (8U * b))});
            }
            f.payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = data};
        }
        return call(f);
    };
    // A fresh leader may still be settling: retry what says "shortly".
    BOOST_REQUIRE(krg::wait_until([&] {
        return block(proto::HoldV2Opcode::write, 5, std::vector<std::byte>(bs, std::byte{0x4D}))
                   .header.status == proto::HoldV2Status::ok;
    }));
    proto::HoldV2Frame r;
    BOOST_REQUIRE(krg::wait_until([&] {
        r = block(proto::HoldV2Opcode::read, 5, {});
        return r.header.status == proto::HoldV2Status::ok;
    }));
    const auto* d = std::get_if<proto::BlockData>(&r.payload);
    BOOST_REQUIRE(d != nullptr);
    BOOST_REQUIRE(d->data.size() == bs);
    BOOST_TEST((d->data.front() == std::byte{0x4D} && d->data.back() == std::byte{0x4D}));
    // The same block through the leader directly.
    BOOST_REQUIRE(c.reads(5, std::byte{0x4D}, 1));
    BOOST_TEST(c.servers[4]->stats().forwarded >= 2U);

    // After the leader dies, the gateway finds the new one.
    const auto old = *c.leader();
    c.stop(old);
    BOOST_REQUIRE(krg::wait_until(
        [&] {
            return block(proto::HoldV2Opcode::write, 6, std::vector<std::byte>(bs, std::byte{0x4E}))
                       .header.status == proto::HoldV2Status::ok;
        },
        30s));
    BOOST_TEST(c.servers[4]->stats().forward_failovers + c.servers[4]->stats().forward_redirects >=
               1U);

    // A server the layout does not name as a gateway is refused.
    std::vector<std::byte> refused;
    const auto other = old == 1 ? 2U : 1U;
    c.servers[other]->session_open(77, 9, [&](std::vector<std::byte> b) {
        const std::lock_guard lock{mu};
        refused = std::move(b);
        cv.notify_all();
    });
    proto::HoldV2Frame gh;
    gh.header.opcode = proto::HoldV2Opcode::hello;
    gh.header.volume_id = khold_test::volume_id;
    gh.header.epoch = 1;
    gh.payload = proto::HoldV2Hello{proto::HoldV2Role::gateway};
    c.servers[other]->session_frame(77, *proto::encode_hold_v2_frame(gh), [] {});
    std::unique_lock lock{mu};
    BOOST_REQUIRE(cv.wait_for(lock, 5s, [&] { return !refused.empty(); }));
    BOOST_TEST(
        (proto::decode_hold_v2_frame(refused)->header.status == proto::HoldV2Status::bad_request));
}

// Task 14 (Requirement 14.5): a hold wire version 1 initiator, which sees
// one endpoint per volume, served by the gateway translating to version
// 2: a request across a stripe unit boundary splits into parts, reads
// come back assembled, and the initiator's own epoch is echoed.
BOOST_AUTO_TEST_CASE(a_version_1_initiator_is_served_by_translation) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    c.start(4, true);
    auto l = base_layout(1);
    l.gateways = {{4, khold_test::endpoint(4), khold_test::port}};
    for (std::uint64_t id = 1; id <= 4; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    BOOST_REQUIRE(krg::wait_until([&] { return c.servers[4]->stats().forward_groups == 1U; }));

    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::vector<std::byte>> answers;
    c.servers[4]->session_open(1, khold_test::attachment_server, [&](std::vector<std::byte> b) {
        const std::lock_guard lock{mu};
        answers.push_back(std::move(b));
        cv.notify_all();
    });
    // Returns the raw answer: its BlockData points into it.
    auto call = [&](const proto::HoldFrame& f) -> std::vector<std::byte> {
        std::unique_lock lock{mu};
        const auto n = answers.size();
        lock.unlock();
        bool refused = false;
        c.servers[4]->session_frame(1, *proto::encode_hold_frame(f), [&] { refused = true; });
        lock.lock();
        BOOST_REQUIRE(cv.wait_for(lock, 15s, [&] { return answers.size() > n; }));
        BOOST_REQUIRE(!refused);
        return answers.back();
    };
    constexpr std::uint64_t v1_epoch = 77;  // the initiator's, not the layout's
    proto::HoldFrame hello;
    hello.header.opcode = proto::HoldOpcode::hello;
    hello.header.request_id = 1;
    hello.header.volume_id = khold_test::volume_id;
    hello.header.epoch = v1_epoch;
    hello.header.attachment_id = khold_test::attachment_id;
    hello.header.generation = khold_test::generation;
    hello.payload = proto::HoldHello{proto::HoldPeerRole::initiator, 0};
    {
        const auto raw = call(hello);
        const auto ok = proto::decode_hold_frame(raw);
        BOOST_REQUIRE(ok.has_value());
        BOOST_TEST((ok->header.status == proto::HoldStatus::ok));
        BOOST_TEST(ok->header.epoch == v1_epoch);
        BOOST_TEST(std::get<proto::HoldHelloOk>(ok->payload).capacity_blocks == capacity);
    }

    // Blocks 14..17 cross the 16-block stripe unit: two parts.
    constexpr std::uint64_t lba = 14;
    constexpr std::uint32_t blocks = 4;
    std::vector<std::byte> data(std::size_t{blocks} * bs);
    std::vector<std::byte> crcs;
    for (std::uint32_t b = 0; b < blocks; ++b) {
        std::fill_n(data.begin() + static_cast<std::ptrdiff_t>(std::size_t{b} * bs), bs,
                    std::byte{static_cast<std::uint8_t>(0x60 + b)});
        const auto c32 =
            ak::crc32c::of(std::span<const std::byte>(data).subspan(std::size_t{b} * bs, bs));
        for (unsigned i = 0; i < 4; ++i) {
            crcs.push_back(std::byte{static_cast<std::uint8_t>(c32 >> (8U * i))});
        }
    }
    auto block = [&](proto::HoldOpcode op, std::uint64_t id) {
        proto::HoldFrame f;
        f.header = hello.header;
        f.header.opcode = op;
        f.header.request_id = id;
        f.header.lba = lba;
        f.header.blocks = blocks;
        if (op == proto::HoldOpcode::write) {
            f.payload = proto::BlockData{.block_size = bs, .crcs = crcs, .data = data};
        }
        return call(f);
    };
    {
        const auto raw = block(proto::HoldOpcode::write, 2);
        const auto w = proto::decode_hold_frame(raw);
        BOOST_REQUIRE(w.has_value());
        BOOST_TEST((w->header.status == proto::HoldStatus::ok));
        BOOST_TEST(w->header.request_id == 2U);
        BOOST_TEST(w->header.epoch == v1_epoch);
    }
    {
        const auto raw = block(proto::HoldOpcode::read, 3);
        const auto r = proto::decode_hold_frame(raw);
        BOOST_REQUIRE(r.has_value());
        BOOST_REQUIRE((r->header.status == proto::HoldStatus::ok));
        const auto& d = std::get<proto::BlockData>(r->payload);
        BOOST_TEST((std::ranges::equal(d.data, data)));
        BOOST_TEST((std::ranges::equal(d.crcs, crcs)));
    }
    proto::HoldFrame flush;
    flush.header = hello.header;
    flush.header.opcode = proto::HoldOpcode::flush;
    flush.header.request_id = 4;
    BOOST_TEST((proto::decode_hold_frame(call(flush))->header.status == proto::HoldStatus::ok));
    // Past the capacity.
    proto::HoldFrame far = flush;
    far.header.opcode = proto::HoldOpcode::read;
    far.header.request_id = 5;
    far.header.lba = capacity;
    far.header.blocks = 1;
    BOOST_TEST((proto::decode_hold_frame(call(far))->header.status == proto::HoldStatus::range));
    // Another attachment's frames on this session.
    far.header.lba = 0;
    far.header.attachment_id = khold_test::attachment_id + 1;
    BOOST_TEST(
        (proto::decode_hold_frame(call(far))->header.status == proto::HoldStatus::bad_request));
}

namespace {

auto snapshot_op(std::uint64_t server, std::uint64_t op_id, proto::VolumeOpArgs args)
    -> proto::VolumeOp {
    return proto::VolumeOp{.key_id = 1,
                           .server_id = server,
                           .volume_id = khold_test::volume_id,
                           .epoch = 1,
                           .op_id = op_id,
                           .args = std::move(args),
                           .signature = {}};
}

// The outcomes reported for `op_id`, in order.
auto outcomes(Cluster& c, std::uint64_t op_id) -> std::vector<proto::OpOutcome> {
    const std::lock_guard lock{c.mu};
    std::vector<proto::OpOutcome> out;
    for (const auto& r : c.reports) {
        if (const auto* o = std::get_if<proto::OpOutcome>(&r); o != nullptr && o->op_id == op_id) {
            out.push_back(*o);
        }
    }
    return out;
}

auto outcome(Cluster& c, std::uint64_t op_id) -> std::optional<proto::OpOutcome> {
    std::optional<proto::OpOutcome> got;
    krg::wait_until([&] {
        const auto all = outcomes(c, op_id);
        if (!all.empty()) {
            got = all.front();
        }
        return got.has_value();
    });
    return got;
}

// A write part served on `id` whose answer arrives later.
auto start_write(Cluster& c, std::uint64_t id, std::uint64_t lba, std::byte fill)
    -> std::shared_ptr<std::promise<kh::PartResult>> {
    auto p = std::make_shared<std::promise<kh::PartResult>>();
    c.servers[id]->post([&c, id, lba, fill, p] {
        auto l = c.servers[id]->local(group);
        kh::Part part;
        part.header.opcode = proto::HoldV2Opcode::write;
        part.header.volume_id = khold_test::volume_id;
        part.header.epoch = 1;
        part.header.attachment_id = khold_test::attachment_id;
        part.header.generation = khold_test::generation;
        part.header.group_id = group;
        part.header.lba = lba;
        part.header.blocks = 1;
        part.data.assign(bs, fill);
        part.crcs = kh::block_crcs(part.data, bs);
        l->serve(std::move(part), [p](kh::PartResult r) { p->set_value(std::move(r)); });
    });
    return p;
}

}  // namespace

// Task 27d: snapshot_prepare holds the leader's answers while its marker
// commits; commit releases them, abort and a timeout end the cut.
BOOST_AUTO_TEST_CASE(snapshot_ops_cut_the_group_and_hold_answers_until_commit) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    const auto l = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    BOOST_REQUIRE(c.write_ok(3, std::byte{0x11}, 1));
    const auto leader = *c.leader();
    const auto follower = leader == 1 ? 2U : 1U;
    const auto open = [&](std::uint64_t id) {
        return c.on(id, [&] { return c.servers[id]->local(group)->group()->open_cuts(); });
    };

    // A server that leads none of the volume's groups, and one that does
    // not host the volume at all.
    c.servers[follower]->accept_volume_op(
        snapshot_op(follower, 1, proto::SnapshotPrepare{.cut_id = 7, .timeout_ms = 2000}));
    const auto stale = outcome(c, 1);
    BOOST_REQUIRE(stale.has_value());
    BOOST_TEST((stale->status == proto::OpStatus::stale_epoch));
    BOOST_TEST(stale->detail == 0U);
    auto other = snapshot_op(leader, 2, proto::SnapshotPrepare{.cut_id = 7, .timeout_ms = 2000});
    other.volume_id = khold_test::volume_id + 1;
    c.servers[leader]->accept_volume_op(other);
    const auto unknown = outcome(c, 2);
    BOOST_REQUIRE(unknown.has_value());
    BOOST_TEST((unknown->status == proto::OpStatus::unknown_volume));

    // Prepare: the marker commits, then a write gets no answer.
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 3, proto::SnapshotPrepare{.cut_id = 7, .timeout_ms = 3000}));
    const auto prepared = outcome(c, 3);
    BOOST_REQUIRE(prepared.has_value());
    BOOST_TEST((prepared->status == proto::OpStatus::ok));
    BOOST_TEST(prepared->detail == 1U);
    BOOST_TEST(open(leader).contains(7));
    BOOST_REQUIRE(krg::wait_until([&] { return open(follower).contains(7); }));
    BOOST_TEST(
        c.on(follower, [&] { return c.servers[follower]->local(group)->group()->holds_cut(7); }));
    auto held = start_write(c, leader, 4, std::byte{0x22});
    auto answer = held->get_future();
    BOOST_TEST((answer.wait_for(300ms) == std::future_status::timeout));

    // Commit releases it; a resent op gets its outcome again.
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 4, proto::SnapshotCommit{.cut_id = 7, .uploader = leader}));
    const auto committed = outcome(c, 4);
    BOOST_REQUIRE(committed.has_value());
    BOOST_TEST((committed->status == proto::OpStatus::ok));
    BOOST_REQUIRE((answer.wait_for(5s) == std::future_status::ready));
    BOOST_TEST((answer.get().status == proto::HoldV2Status::ok));
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 3, proto::SnapshotPrepare{.cut_id = 7, .timeout_ms = 3000}));
    BOOST_REQUIRE(krg::wait_until([&] { return outcomes(c, 3).size() == 2; }));

    // Abort ends the cut on every member.
    c.servers[leader]->accept_volume_op(snapshot_op(leader, 5, proto::SnapshotAbort{.cut_id = 7}));
    const auto aborted = outcome(c, 5);
    BOOST_REQUIRE(aborted.has_value());
    BOOST_TEST((aborted->status == proto::OpStatus::ok));
    BOOST_TEST(aborted->detail == 1U);
    BOOST_REQUIRE(krg::wait_until([&] { return open(leader).empty() && open(follower).empty(); }));

    // A hold that times out releases by itself, gives the cut up, and
    // refuses the late commit.
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 6, proto::SnapshotPrepare{.cut_id = 8, .timeout_ms = 400}));
    const auto second = outcome(c, 6);
    BOOST_REQUIRE(second.has_value());
    BOOST_TEST((second->status == proto::OpStatus::ok));
    auto late = start_write(c, leader, 5, std::byte{0x33})->get_future();
    BOOST_REQUIRE((late.wait_for(5s) == std::future_status::ready));
    BOOST_TEST((late.get().status == proto::HoldV2Status::ok));
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 7, proto::SnapshotCommit{.cut_id = 8, .uploader = leader}));
    const auto refused = outcome(c, 7);
    BOOST_REQUIRE(refused.has_value());
    BOOST_TEST((refused->status != proto::OpStatus::ok));
    BOOST_REQUIRE(krg::wait_until([&] { return open(leader).empty() && open(follower).empty(); }));
    BOOST_REQUIRE(c.reads(4, std::byte{0x22}, 1));
}

#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
// Task 27e: snapshot_upload stores the leader's column of a committed cut,
// ends the cut with its part, which becomes the group's base, and the next
// cut uploads only the chunks that changed since.
BOOST_AUTO_TEST_CASE(snapshot_upload_stores_the_column_and_ends_the_cut) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    const auto l = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    BOOST_REQUIRE(c.write_ok(3, std::byte{0x11}, 1));
    const auto leader = *c.leader();
    const auto follower = leader == 1 ? 2U : 1U;
    const auto open = [&](std::uint64_t id) {
        return c.on(id, [&] { return c.servers[id]->local(group)->group()->open_cuts(); });
    };
    const auto base = [&](std::uint64_t id) {
        return c.on(id, [&] { return c.servers[id]->local(group)->group()->cut_base(); });
    };
    std::uint64_t op = 10;
    const auto cut = [&](std::uint64_t cut_id) {
        c.servers[leader]->accept_volume_op(
            snapshot_op(leader, op, proto::SnapshotPrepare{.cut_id = cut_id, .timeout_ms = 3000}));
        const auto prepared = outcome(c, op++);
        BOOST_REQUIRE(prepared.has_value());
        BOOST_REQUIRE((prepared->status == proto::OpStatus::ok));
        c.servers[leader]->accept_volume_op(
            snapshot_op(leader, op, proto::SnapshotCommit{.cut_id = cut_id, .uploader = leader}));
        const auto committed = outcome(c, op++);
        BOOST_REQUIRE(committed.has_value());
        BOOST_REQUIRE((committed->status == proto::OpStatus::ok));
    };
    const auto upload = [&](std::uint64_t to, std::uint64_t cut_id) {
        c.servers[to]->accept_volume_op(
            snapshot_op(to, op,
                        proto::SnapshotUpload{
                            .cut_id = cut_id, .store_id = snapshot_store, .parent_manifest = {}}));
        return outcome(c, op++);
    };
    const auto part = [&](std::uint64_t cut_id) {
        const auto bytes = c.store->copy(kh::part_key(snapshot_prefix, khold_test::lineage_id,
                                                      khold_test::volume_id, cut_id, 0));
        BOOST_REQUIRE(bytes.has_value());
        auto p = kh::decode_part(*bytes);
        BOOST_REQUIRE(p.has_value());
        return std::make_pair(*p, ak::objstore::sha256_digest(*bytes).value());
    };
    // A column chunk (16 blocks at SU 64 KiB) with `blocks` set.
    const auto chunk = [&](const std::map<std::uint64_t, std::byte>& blocks) {
        std::vector<std::byte> b(std::size_t{16} * bs, std::byte{0});
        for (const auto& [lba, fill] : blocks) {
            std::fill_n(b.begin() + static_cast<std::ptrdiff_t>((lba % 16) * bs), bs, fill);
        }
        return ak::objstore::sha256_digest(b).value();
    };

    cut(7);
    // Only the leader uploads, and only a cut the group holds.
    const auto stale = upload(follower, 7);
    BOOST_REQUIRE(stale.has_value());
    BOOST_TEST((stale->status == proto::OpStatus::stale_epoch));
    const auto unknown = upload(leader, 9);
    BOOST_REQUIRE(unknown.has_value());
    BOOST_TEST((unknown->status == proto::OpStatus::unknown_cut));

    const auto first = upload(leader, 7);
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST((first->status == proto::OpStatus::ok));
    BOOST_TEST(first->detail == 1U);
    const auto [p7, d7] = part(7);
    BOOST_TEST(p7.chunks.size() == 16U);
    BOOST_TEST((p7.chunks[0] == chunk({{3, std::byte{0x11}}})));
    BOOST_TEST(std::all_of(p7.chunks.begin() + 1, p7.chunks.end(), &kh::ColumnPart::is_hole));
    // The cut is over on every data replica, and the part is the base.
    BOOST_REQUIRE(krg::wait_until([&] { return open(leader).empty() && open(follower).empty(); }));
    BOOST_TEST(base(leader).cut_id == 7U);
    BOOST_TEST((base(leader).part == d7));
    BOOST_REQUIRE(krg::wait_until([&] { return base(follower).cut_id == 7U; }));
    BOOST_TEST((base(follower).part == d7));
    {
        const std::lock_guard lock{c.mu};
        BOOST_TEST(std::ranges::any_of(c.reports, [](const proto::ReportBody& r) {
            const auto* p = std::get_if<proto::SnapshotProgress>(&r);
            return p != nullptr && p->cut_id == 7 && p->chunks_done == 16 &&
                   p->state == proto::SnapshotState::uploading;
        }));
    }

    // The next cut: chunk 1 written, chunk 0 untouched, so only chunk 1 is
    // read and sent; chunk 0's digest comes from the base.
    BOOST_REQUIRE(c.write_ok(20, std::byte{0x22}, 1));
    cut(8);
    const auto second = upload(leader, 8);
    BOOST_REQUIRE(second.has_value());
    BOOST_TEST((second->status == proto::OpStatus::ok));
    const auto [p8, d8] = part(8);
    BOOST_TEST((p8.chunks[0] == p7.chunks[0]));
    BOOST_TEST((p8.chunks[1] == chunk({{20, std::byte{0x22}}})));
    BOOST_TEST(kh::ColumnPart::is_hole(p8.chunks[2]));
    BOOST_REQUIRE(krg::wait_until([&] { return base(follower).cut_id == 8U; }));
    BOOST_TEST((base(follower).part == d8));
    {
        const std::lock_guard lock{c.mu};
        BOOST_TEST(std::ranges::any_of(c.reports, [](const proto::ReportBody& r) {
            const auto* p = std::get_if<proto::SnapshotProgress>(&r);
            return p != nullptr && p->cut_id == 8 && p->chunks_total == 1;
        }));
    }
    // An upload of a cut this group already ended answers ok at once (the
    // controller resends to every leader after a partial failure); an
    // older cut is no longer there to upload.
    const auto again = upload(leader, 8);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((again->status == proto::OpStatus::ok));
    BOOST_TEST(again->detail == 1U);
    const auto older = upload(leader, 7);
    BOOST_REQUIRE(older.has_value());
    BOOST_TEST((older->status == proto::OpStatus::unknown_cut));
    BOOST_TEST(older->detail == 0U);
}

// Task 28: a snapshot of a restored volume still hydrating. Chunk 15 is
// still to come from the source when the cut is taken, and the guest has
// written one of its blocks; the upload stores that block and, for the
// rest, the source's blocks, as a read at the cut would have returned.
BOOST_AUTO_TEST_CASE(a_snapshot_of_a_volume_still_hydrating_takes_the_source_blocks) {
    Cluster c;
    std::mutex mu;
    bool held = true;
    std::vector<std::pair<std::uint64_t, std::function<void(kh::SourceChunk)>>> waiting;
    const auto source_chunk = [](std::uint64_t chunk) {
        kh::SourceData d;
        if (chunk == 0 || chunk == 15) {
            d.data.assign(std::size_t{16} * bs, chunk == 0 ? std::byte{0x66} : std::byte{0x55});
        }
        return d;
    };
    c.source = [&](std::uint64_t server, const proto::VolumeLayout&, std::uint64_t,
                   std::uint64_t chunk, std::function<void(kh::SourceChunk)> done) {
        {
            const std::lock_guard lock{mu};
            if (chunk == 15 && held) {
                waiting.emplace_back(server, std::move(done));
                return;
            }
        }
        done(source_chunk(chunk));
    };
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.start(id);
    }
    auto l = base_layout(1);
    l.source = proto::LayoutSource{.kind = proto::LayoutSourceKind::snapshot,
                                   .chunk_shift = 16,  // 16 blocks, the column chunk
                                   .store_id = 1,
                                   .hydrate_mib_per_s = 64};
    l.source->manifest_name.fill(std::byte{0x5A});
    l.flags |= proto::layout_flags::sourced;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, l);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    const auto leader = *c.leader();
    const auto unhydrated = [&] {
        return c.on(leader,
                    [&] { return c.servers[leader]->local(group)->group()->unhydrated_chunks(); });
    };
    BOOST_REQUIRE(krg::wait_until([&] { return unhydrated() == 1; }));
    BOOST_REQUIRE(c.write_ok(240, std::byte{0x44}, 1));  // writes never wait

    std::uint64_t op = 10;
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, op, proto::SnapshotPrepare{.cut_id = 7, .timeout_ms = 3000}));
    const auto prepared = outcome(c, op++);
    BOOST_REQUIRE(prepared.has_value());
    BOOST_REQUIRE((prepared->status == proto::OpStatus::ok));
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, op, proto::SnapshotCommit{.cut_id = 7, .uploader = leader}));
    const auto committed = outcome(c, op++);
    BOOST_REQUIRE(committed.has_value());
    BOOST_REQUIRE((committed->status == proto::OpStatus::ok));
    BOOST_TEST(unhydrated() == 1U);

    // The source answers now: chunk 15 hydrates after the cut.
    {
        const std::lock_guard lock{mu};
        held = false;
        for (auto& [server, done] : waiting) {
            c.servers[server]->post(
                [done = std::move(done), d = source_chunk(15)]() mutable { done(std::move(d)); });
        }
        waiting.clear();
    }
    BOOST_REQUIRE(krg::wait_until([&] { return unhydrated() == 0; }));
    c.servers[leader]->accept_volume_op(snapshot_op(
        leader, op,
        proto::SnapshotUpload{.cut_id = 7, .store_id = snapshot_store, .parent_manifest = {}}));
    const auto uploaded = outcome(c, op++);
    BOOST_REQUIRE(uploaded.has_value());
    BOOST_TEST((uploaded->status == proto::OpStatus::ok));

    const auto bytes = c.store->copy(
        kh::part_key(snapshot_prefix, khold_test::lineage_id, khold_test::volume_id, 7, 0));
    BOOST_REQUIRE(bytes.has_value());
    const auto p = kh::decode_part(*bytes);
    BOOST_REQUIRE(p.has_value());
    BOOST_REQUIRE(p->chunks.size() == 16U);
    const auto digest = [](std::byte first, std::byte rest) {
        std::vector<std::byte> b(std::size_t{16} * bs, rest);
        std::fill_n(b.begin(), bs, first);
        return ak::objstore::sha256_digest(b).value();
    };
    BOOST_TEST((p->chunks[0] == digest(std::byte{0x66}, std::byte{0x66})));
    BOOST_TEST(std::all_of(p->chunks.begin() + 1, p->chunks.end() - 1, &kh::ColumnPart::is_hole));
    BOOST_TEST((p->chunks[15] == digest(std::byte{0x44}, std::byte{0x55})));
}
#endif

// Task 28c: a clone of the volume, on two other servers, hydrates from an
// open cut of the source through the source group's leader: it reads
// what the source held at the cut, not what was written after, and its
// own writes win. The source answers only clones' members, and only its
// leader answers.
BOOST_AUTO_TEST_CASE(a_clone_hydrates_from_the_source_cut) {
    Cluster c;
    for (std::uint64_t id = 1; id <= 5; ++id) {
        c.start(id);
    }
    const auto src = base_layout(1);
    for (std::uint64_t id = 1; id <= 3; ++id) {
        c.send_layout(id, src);
    }
    BOOST_REQUIRE(krg::wait_until([&] { return c.leader().has_value(); }));
    BOOST_REQUIRE(c.write_ok(3, std::byte{0x11}, 1));
    BOOST_REQUIRE(c.write_ok(20, std::byte{0x22}, 1));
    const auto leader = *c.leader();
    // A clone cut: CloneVolume prepares it, SnapshotCommit commits it.
    c.servers[leader]->accept_volume_op(snapshot_op(
        leader, 1,
        proto::CloneVolume{
            .cut_id = 7, .new_volume_id = khold_test::volume_id + 1, .new_replica_gen = 1}));
    const auto prepared = outcome(c, 1);
    BOOST_REQUIRE(prepared.has_value());
    BOOST_REQUIRE((prepared->status == proto::OpStatus::ok));
    c.servers[leader]->accept_volume_op(
        snapshot_op(leader, 2, proto::SnapshotCommit{.cut_id = 7, .uploader = leader}));
    const auto committed = outcome(c, 2);
    BOOST_REQUIRE(committed.has_value());
    BOOST_REQUIRE((committed->status == proto::OpStatus::ok));
    BOOST_REQUIRE(c.write_ok(3, std::byte{0x33}, 1));  // after the cut

    // Before any clone layout reached it, the source refuses to answer.
    const auto ask = [&](std::uint64_t to, std::uint64_t from) {
        std::promise<std::vector<std::byte>> p;
        auto f = p.get_future();
        c.servers[to]->peer_request(from,
                                    kn::encode(kn::PeerRequest{kn::ReadCutRequest{group, 7, 0}}),
                                    [&p](std::vector<std::byte> b) { p.set_value(std::move(b)); });
        BOOST_REQUIRE(f.wait_for(5s) == std::future_status::ready);
        return kn::decode_read_cut_answer(f.get(), bs);
    };
    BOOST_TEST((ask(leader, 4)->status == kn::ReadCutStatus::not_ready));

    constexpr std::uint64_t clone_group = 200;
    auto clone = base_layout(1);
    clone.volume_id = khold_test::volume_id + 1;
    clone.groups[0].group_id = clone_group;
    // Members in ascending server order: the witness (3), then 4 and 5.
    auto& members = clone.groups[0].members;
    members = {members[2], members[0], members[1]};
    members[1].server_id = 4;
    members[1].endpoint = khold_test::endpoint(4);
    members[2].server_id = 5;
    members[2].endpoint = khold_test::endpoint(5);
    proto::LayoutSource from;
    from.kind = proto::LayoutSourceKind::volume_cut;
    from.chunk_shift = 16;
    from.hydrate_mib_per_s = 64;
    from.source_volume = khold_test::volume_id;
    from.cut_id = 7;
    clone.source = from;
    clone.flags |= proto::layout_flags::sourced;
    for (std::uint64_t id = 1; id <= 5; ++id) {
        c.send_layout(id, clone);
    }
    for (const std::uint64_t id : {4U, 5U}) {
        c.send_layout(id, src);
    }
    // A follower of the source names its leader.
    const auto follower = leader == 1 ? 2U : 1U;
    const auto redirect = ask(follower, 4);
    BOOST_REQUIRE(redirect.has_value());
    BOOST_TEST((redirect->status == kn::ReadCutStatus::not_leader));
    BOOST_TEST(redirect->leader == leader);
    // A server that is in no clone: still refused.
    BOOST_TEST((ask(leader, 3)->status == kn::ReadCutStatus::not_ready));

    const auto clone_read = [&](std::uint64_t lba) -> std::optional<std::byte> {
        std::optional<std::byte> got;
        const bool ok = krg::wait_until([&] {
            for (const std::uint64_t id : {4U, 5U}) {
                std::promise<kh::PartResult> p;
                auto f = p.get_future();
                c.servers[id]->post([&] {
                    auto l = c.servers[id]->local(clone_group);
                    if (!l) {
                        p.set_value(kh::PartResult{proto::HoldV2Status::not_leader, 0, {}, {}});
                        return;
                    }
                    kh::Part part;
                    part.header.opcode = proto::HoldV2Opcode::read;
                    part.header.volume_id = clone.volume_id;
                    part.header.epoch = 1;
                    part.header.attachment_id = khold_test::attachment_id;
                    part.header.generation = khold_test::generation;
                    part.header.group_id = clone_group;
                    part.header.lba = lba;
                    part.header.blocks = 1;
                    l->serve(std::move(part),
                             [&p](kh::PartResult r) { p.set_value(std::move(r)); });
                });
                if (f.wait_for(5s) != std::future_status::ready) {
                    continue;
                }
                auto r = f.get();
                if (r.status == proto::HoldV2Status::ok && r.data.size() == bs) {
                    got = r.data.front();
                    return true;
                }
            }
            return false;
        });
        return ok ? got : std::nullopt;
    };
    BOOST_TEST((clone_read(3) == std::byte{0x11}));  // as at the cut
    BOOST_TEST((clone_read(20) == std::byte{0x22}));
    BOOST_TEST((clone_read(40) == std::byte{0}));
    BOOST_TEST(c.servers[leader]->stats().cut_reads_served > 0U);
    // The walker brings the whole column in on both of the clone's data
    // members.
    BOOST_REQUIRE(krg::wait_until([&] {
        return std::ranges::all_of(std::array<std::uint64_t, 2>{4, 5}, [&](std::uint64_t id) {
            return c.on(id, [&] {
                auto l = c.servers[id]->local(clone_group);
                return l && l->group()->unhydrated_chunks() == 0;
            });
        });
    }));
    // The source itself still reads its own newer write.
    BOOST_REQUIRE(c.reads(3, std::byte{0x33}, 1));
}
