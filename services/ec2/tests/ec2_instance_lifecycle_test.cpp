// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// RunInstances, StopInstances, StartInstances and TerminateInstances
// (`.kiro/specs/ec2-compatible-api/` task 13, Requirements 7.1-7.4 and
// 14.1) end to end: the front end, the instance and network groups in
// process, the launch and lifecycle workflows on simulated helms.
//
// - a launch answers pending, then runs: VM, local root from the image,
//   interface attached, described running;
// - the default VPC's subnet when no subnet is named;
// - MinCount that does not fit makes nothing, not even interfaces;
// - a refused CREATE_VM compensates: the record ends terminated with
//   EC2's capacity reason and the interface goes away;
// - stop keeps the local root and frees the server's cores, start goes
//   back to the same server;
// - terminate deletes the VM, the root and the interface;
//   DisableApiTermination and DisableApiStop refuse;
// - a workflow lost after its record moved is started by the sweep;
// - ClientToken answers the first launch again; refused features;
// - snapshot images launch on a network root, block device mappings add
//   network volumes, a refused volume makes nothing and a launch undone
//   deletes its DeleteOnTermination volumes;
// - AttachVolume plugs a network volume into a claimed storage function
//   and DetachVolume takes it out; a refused attachment undoes itself;
//   a stop retires the attachment and a start makes it again.

#define BOOST_TEST_MODULE ec2_instance_lifecycle_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_instance_lifecycle.hpp>
#include <kythira/ec2/ec2_instance_service.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_launch.hpp>
#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_sim_fleet.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;
using namespace kythira::ec2::test::fleet;

namespace {

constexpr std::string_view k_account = "111122223333";
constexpr std::uint8_t k_nic_slot = 3;
constexpr std::uint8_t k_blk_slot = 4;
constexpr std::uint64_t k_image = 0xABC;

auto sealer() -> std::shared_ptr<const kythira::aws_query::marker_sealer> {
    static const std::array<unsigned char, 32> key{9, 9, 9};
    return std::make_shared<const kythira::aws_query::marker_sealer>(key);
}

auto element(const std::string& xml, std::string_view tag, std::size_t from = 0) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open, from);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find(close, a);
    if (b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

auto all(const std::string& xml, std::string_view tag) -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto open = "<" + std::string(tag) + ">";
    for (auto at = xml.find(open); at != std::string::npos; at = xml.find(open, at + 1)) {
        out.push_back(element(xml, tag, at));
    }
    return out;
}

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = std::string(k_account);
        who.arn = "arn:aws:iam::111122223333:user/alice";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request&) -> az::authz_decision {
        az::authz_decision d;
        d.allowed = true;
        return d;
    }
};

struct healthy final : ec2::instance_environment {
    [[nodiscard]] auto health(const ec2::instance_record&) const -> ec2::instance_health override {
        return {._link = ec2::instance_health::link::reachable};
    }
};

struct one_image final : ec2::image_lookup {
    ec2::launch_image image;
    one_image() {
        image._id = k_image;
        image._owner = std::string(k_account);
        image._store = 2;
        image._name.fill(std::byte{0x5A});
        image._size_gib = 10;
    }
    [[nodiscard]] auto find(std::string_view, std::uint64_t id) const
        -> std::optional<ec2::launch_image> override {
        return id == image._id ? std::optional{image} : std::nullopt;
    }
};

auto local_key() -> ec2::signing_key {
    return {._key_id = key1,
            ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
            ._backend = ec2::key_backend::local,
            ._ref = "k1",
            ._state = ec2::key_state::signing};
}

/// The footprint group, in process.
struct footprint_group {
    ec2::footprint_state_machine sm;
    std::uint64_t index = 0;
    auto propose(std::vector<std::byte> c) -> std::optional<std::vector<std::byte>> {
        return sm.apply(c, ++index);
    }
};

/// Network volumes AttachVolume may use and launches create.
struct ebs_volumes final : ec2::volume_lookup {
    std::map<std::uint64_t, ec2::attachable_volume> volumes;
    std::map<std::uint64_t, kythira::aws_ec2::params::map_type> asked;  ///< create params
    std::uint64_t next = 0x1000;
    std::optional<std::string> refuse;  ///< an error code create answers
    std::size_t refuse_after = 0;       ///< creates that succeed first
    [[nodiscard]] auto find(std::string_view account, std::uint64_t id) const
        -> std::optional<ec2::attachable_volume> override {
        const auto it = volumes.find(id);
        if (account != k_account || it == volumes.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    auto create(const ec2::call_context&, const kythira::aws_ec2::params& p)
        -> kythira::aws_ec2::result<ec2::attachable_volume> override {
        if (refuse && refuse_after == 0) {
            return kythira::aws_ec2::make_error(*refuse, "refused");
        }
        if (refuse_after > 0) {
            --refuse_after;
        }
        const auto id = ++next;
        const auto size = p.get("Size");
        volumes[id] = {
            ._id = id,
            ._zone = std::string(p.get("AvailabilityZone").value_or("")),
            ._size_gib = size ? static_cast<std::uint32_t>(std::stoul(std::string(*size))) : 8U};
        asked[id] = p.all();
        return volumes[id];
    }
    auto remove(std::string_view, std::uint64_t id) -> bool override {
        volumes.erase(id);
        return true;
    }
};

/// The volume backend's attachments: (volume, attachment) -> server.
struct attach_backend final : kythira::block_volume_backend {
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> attached;
    std::uint32_t generation = 0;
    std::optional<kythira::block_volume_refusal> refuse;
    std::vector<std::uint64_t> deleted;
    auto create(const kythira::block_volume_spec&) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::none;
    }
    auto destroy(std::uint64_t) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::none;
    }
    auto modify(const kythira::block_volume_spec&) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::none;
    }
    auto enable_io(std::uint64_t) -> kythira::block_volume_refusal override {
        return kythira::block_volume_refusal::none;
    }
    [[nodiscard]] auto condition(std::uint64_t) const
        -> std::optional<kythira::block_volume_condition> override {
        return std::nullopt;
    }
    auto attach(const kythira::block_attach_spec& a) -> kythira::block_attach_result override {
        if (refuse) {
            return *refuse;
        }
        attached[{a._volume, a._attachment}] = a._server;
        return ++generation;
    }
    auto detach(std::uint64_t volume, std::uint64_t attachment)
        -> kythira::block_volume_refusal override {
        attached.erase({volume, attachment});  // gone counts as done
        return kythira::block_volume_refusal::none;
    }
};

struct world;

struct fleet_view final : ec2::instance_fleet {
    world* w = nullptr;
    [[nodiscard]] auto candidates(std::string_view zone) const
        -> std::vector<ec2::placement_candidate> override;
    [[nodiscard]] auto seen(std::string_view account) const -> ec2::footprint override;
    [[nodiscard]] auto spread() const -> ec2::spread_level override {
        return ec2::spread_level::off;
    }
};

/// The front end over the instance and network groups, the launch and
/// lifecycle workflows, and simulated helms for `ids`.
struct world {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::region_config region{
        "us-east-1", "ec2.us-east-1.amazonaws.com", {{"us-east-1a", "use1-az1"}}};
    ec2::local_network_store network;
    ec2::local_instance_store instances;
    healthy env;
    one_image images;
    ebs_volumes ebs;
    attach_backend volumes;
    fleet_view fleet;
    ec2::vpc_service vpcs{network, region, sealer()};
    ec2::instance_service describe{instances, network, env, ec2::instance_type_catalog::defaults(),
                                   region,    sealer()};
    std::unique_ptr<ec2::instance_lifecycle_service> lifecycle;

    group_cluster servers;
    footprint_group footprints;
    ec2::local_signer signer;
    std::unique_ptr<ec2::server_group_backend> backend;
    std::map<std::uint64_t, std::unique_ptr<ec2::sim_helm>> helms;
    std::unique_ptr<ec2::workflow_worker> worker;
    std::int64_t now = 0;

    explicit world(const std::vector<std::uint64_t>& ids, std::uint16_t cores = 64) {
        fleet.w = this;
        BOOST_REQUIRE(signer.add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
        for (const auto id : ids) {
            auto reg = register_cmd(id);
            reg._domain = {._cell = 0,
                           ._spine = static_cast<std::uint32_t>(10 + id),
                           ._rack = static_cast<std::uint32_t>(100 + id)};
            reg._nic_slot = k_nic_slot;
            reg._nic_functions = 4;
            reg._blk_slot = k_blk_slot;
            reg._blk_functions = 4;
            servers.run(reg);
        }
        backend = servers.backend();
        for (const auto id : ids) {
            helms[id] = std::make_unique<ec2::sim_helm>(id, controller_keys(), 1);
            helms[id]->hull()._cores_total = cores;
            helms[id]->connect(*backend, now);
        }
        ec2::launch_context ctx;
        ctx._propose = [this](std::uint64_t s, std::vector<std::byte> c) {
            return servers.propose(s, std::move(c));
        };
        ctx._read = [this](std::uint64_t s) -> std::optional<ec2::server_record> {
            const auto* r = servers.leader.server(s);
            return r == nullptr ? std::nullopt : std::optional{*r};
        };
        ctx._footprint = [this](const std::string&, std::vector<std::byte> c) {
            return footprints.propose(std::move(c));
        };
        ctx._signing_key = [] { return std::optional{local_key()}; };
        ctx._signer = &signer;
        ctx._instances = [this](const ec2::instance_command& c) { return instances.submit(c); };
        ctx._finished = [this](const std::string& id) {
            const auto* wf = instances.workflows()->workflow(id);
            return wf == nullptr || wf->finished();
        };
        ctx._now_ms = [this] { return now; };
        ctx._volumes = &volumes;
        ctx._delete_volume = [this](const std::string&, std::uint64_t v) {
            volumes.deleted.push_back(v);
            return true;
        };
        worker = std::make_unique<ec2::workflow_worker>(
            [this](std::vector<std::byte> c) { return instances.propose_workflow(std::move(c)); },
            [this] { return instances.workflows(); });
        worker->define(std::string(ec2::k_launch_kind),
                       std::make_shared<ec2::launch_definition>(ctx));
        worker->define(std::string(ec2::k_stop_kind),
                       std::make_shared<ec2::lifecycle_definition>(ctx));
        worker->define(std::string(ec2::k_terminate_kind),
                       std::make_shared<ec2::lifecycle_definition>(ctx));
        worker->define(std::string(ec2::k_attach_kind),
                       std::make_shared<ec2::volume_attach_definition>(ctx));
        worker->define(std::string(ec2::k_detach_kind),
                       std::make_shared<ec2::volume_attach_definition>(ctx));
        lifecycle = std::make_unique<ec2::instance_lifecycle_service>(
            instances, network, vpcs, describe, fleet, images,
            ec2::instance_type_catalog::defaults(), region);
        lifecycle->set_volumes(&ebs);
        vpcs.register_with(fe);
        describe.register_with(fe);
        lifecycle->register_with(fe);
        // Let the helms' first inventories land.
        for (auto& [id, h] : helms) {
            h->pump(now);
        }
    }

    auto call(std::string body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }
    auto ok(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status == 200U);
        return r._body;
    }
    auto code(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status != 200U);
        return element(r._body, "Code");
    }

    auto subnet() -> std::string {
        const auto vpc = element(ok("Action=CreateVpc&CidrBlock=10.0.0.0/16"), "vpcId");
        return element(ok("Action=CreateSubnet&VpcId=" + vpc +
                          "&CidrBlock=10.0.1.0/24&AvailabilityZone=us-east-1a"),
                       "subnetId");
    }

    /// Worker passes and helm pumps until no workflow is open.
    auto settle(int rounds = 80) -> void {
        for (int i = 0; i < rounds; ++i) {
            now += 10;
            (void)worker->run(8);
            for (auto& [id, h] : helms) {
                h->pump(now);
            }
            bool open = false;
            for (const auto& [id, wf] : instances.workflows()->workflows()) {
                open = open || !wf.finished();
            }
            if (!open && i > 2) {
                return;
            }
        }
    }

    auto record(const std::string& id) -> ec2::instance_record {
        const auto n = ec2::parse_id(ec2::id_kind::instance, id);
        BOOST_REQUIRE(n.has_value());
        std::optional<ec2::instance_record> out;
        instances.read([&](const ec2::instance_state_machine& sm) {
            if (const auto* v = sm.find(std::string(k_account), *n)) {
                out = *v;
            }
        });
        BOOST_REQUIRE(out.has_value());
        return *out;
    }

    auto state(const std::string& id) -> std::string {
        return element(element(ok("Action=DescribeInstances&InstanceId.1=" + id), "instanceState"),
                       "name");
    }

    auto interface_count() -> std::size_t {
        std::size_t n = 0;
        network.read([&](const ec2::network_state_machine& sm) { n = sm.interfaces().size(); });
        return n;
    }
};

auto fleet_view::candidates(std::string_view) const -> std::vector<ec2::placement_candidate> {
    std::vector<ec2::placement_candidate> out;
    for (const auto& [id, rec] : w->servers.leader.servers()) {
        out.push_back(ec2::capacity_of(rec));
    }
    return out;
}

auto fleet_view::seen(std::string_view account) const -> ec2::footprint {
    return w->footprints.sm.of(std::string(account));
}

auto run_body(const std::string& subnet, int min, int max) -> std::string {
    return "Action=RunInstances&ImageId=" + ec2::render_id(ec2::id_kind::image, k_image) +
           "&InstanceType=k1.small&MinCount=" + std::to_string(min) +
           "&MaxCount=" + std::to_string(max) + (subnet.empty() ? "" : "&SubnetId=" + subnet);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_launch_answers_pending_then_runs) {
    world w({11, 12});
    const auto subnet = w.subnet();
    const auto xml = w.ok(run_body(subnet, 2, 2) +
                          "&TagSpecification.1.ResourceType=instance"
                          "&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=web");
    BOOST_TEST(element(xml, "reservationId").starts_with("r-"));
    const auto ids = all(xml, "instanceId");
    BOOST_REQUIRE(ids.size() == 2U);
    BOOST_TEST(element(element(xml, "instanceState"), "name") == "pending");
    BOOST_TEST(element(xml, "subnetId") == subnet);
    BOOST_TEST(w.interface_count() == 2U);
    w.settle();
    for (const auto& id : ids) {
        BOOST_TEST(w.state(id) == "running");
        const auto v = w.record(id);
        BOOST_TEST(v._workflow.empty());
        auto& hull = w.helms.at(v._server)->hull();
        BOOST_TEST(hull._vms.contains(v._id));
        BOOST_REQUIRE(v._devices.size() == 1U);
        BOOST_TEST(hull._volumes.contains(v._devices[0]._volume_id));
        BOOST_TEST(hull._volumes.at(v._devices[0]._volume_id).size_gib == 10U);
        BOOST_TEST(v._tags.at("Name") == "web");
    }
    const auto described = w.ok("Action=DescribeInstances");
    BOOST_TEST(all(described, "reservationId").size() == 1U);
    BOOST_TEST(element(described, "status") == "in-use");
}

BOOST_AUTO_TEST_CASE(no_subnet_launches_into_the_default_vpc) {
    world w({11});
    const auto xml = w.ok(run_body("", 1, 1));
    const auto id = element(xml, "instanceId");
    BOOST_TEST(!element(xml, "subnetId").empty());
    BOOST_TEST(element(xml, "availabilityZone") == "us-east-1a");
    w.settle();
    BOOST_TEST(w.state(id) == "running");
}

BOOST_AUTO_TEST_CASE(min_count_that_does_not_fit_makes_nothing) {
    world w({11}, 4);  // 4 cores, one each: 4 fit
    const auto subnet = w.subnet();
    BOOST_TEST(w.code(run_body(subnet, 5, 6)) == "InsufficientInstanceCapacity");
    BOOST_TEST(w.interface_count() == 0U);
    std::size_t n = 0;
    w.instances.read([&](const ec2::instance_state_machine& sm) { n = sm.instances().size(); });
    BOOST_TEST(n == 0U);
    const auto xml = w.ok(run_body(subnet, 1, 6));
    BOOST_TEST(all(xml, "instanceId").size() == 4U);
}

BOOST_AUTO_TEST_CASE(a_refused_vm_compensates_to_terminated) {
    world w({11});
    const auto subnet = w.subnet();
    w.helms.at(11)->fail_next(mb::Type::create_vm, p::CommandStatus::insufficient_resources);
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    const auto v = w.record(id);
    BOOST_TEST(v._state_reason == "Server.InsufficientInstanceCapacity");
    auto& hull = w.helms.at(11)->hull();
    BOOST_TEST(hull._vms.empty());
    BOOST_TEST(hull._volumes.empty());
    BOOST_TEST(w.servers.leader.server(11)->_reservations.empty());
    w.lifecycle->resume();
    BOOST_TEST(w.interface_count() == 0U);  // DeleteOnTermination
}

BOOST_AUTO_TEST_CASE(stop_keeps_the_root_and_start_returns_to_its_server) {
    world w({11, 12});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    const auto before = w.record(id);
    auto& hull = w.helms.at(before._server)->hull();
    const auto root = before._devices[0]._volume_id;

    // Starting a running instance answers its state.
    const auto again = w.ok("Action=StartInstances&InstanceId.1=" + id);
    BOOST_TEST(element(element(again, "currentState"), "name") == "running");

    const auto stop = w.ok("Action=StopInstances&InstanceId.1=" + id);
    BOOST_TEST(element(element(stop, "currentState"), "name") == "stopping");
    BOOST_TEST(element(element(stop, "previousState"), "name") == "running");
    BOOST_TEST(w.code("Action=StartInstances&InstanceId.1=" + id) == "IncorrectInstanceState");
    w.settle();
    BOOST_TEST(w.state(id) == "stopped");
    BOOST_TEST(!hull._vms.contains(before._id));
    BOOST_TEST(hull._volumes.contains(root));
    BOOST_TEST(w.servers.leader.server(before._server)->_reservations.empty());

    const auto start = w.ok("Action=StartInstances&InstanceId.1=" + id);
    BOOST_TEST(element(element(start, "currentState"), "name") == "pending");
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    const auto after = w.record(id);
    BOOST_TEST(after._server == before._server);
    BOOST_TEST(after._generation == before._generation + 1);
    BOOST_TEST(hull._vms.contains(before._id));
    BOOST_TEST(hull._volumes.size() == 1U);  // the same root, not a new one
}

BOOST_AUTO_TEST_CASE(terminate_removes_the_vm_root_and_interface) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    const auto term = w.ok("Action=TerminateInstances&InstanceId.1=" + id);
    BOOST_TEST(element(element(term, "currentState"), "name") == "shutting-down");
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    auto& hull = w.helms.at(11)->hull();
    BOOST_TEST(hull._vms.empty());
    BOOST_TEST(hull._volumes.empty());
    w.lifecycle->resume();
    BOOST_TEST(w.interface_count() == 0U);
    // A second terminate answers terminated; a stop refuses.
    const auto twice = w.ok("Action=TerminateInstances&InstanceId.1=" + id);
    BOOST_TEST(element(element(twice, "currentState"), "name") == "terminated");
    BOOST_TEST(w.code("Action=StopInstances&InstanceId.1=" + id) == "IncorrectInstanceState");
}

BOOST_AUTO_TEST_CASE(api_protection_refuses_stop_and_terminate) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id =
        element(w.ok(run_body(subnet, 1, 1) + "&DisableApiTermination=true&DisableApiStop=true"),
                "instanceId");
    w.settle();
    BOOST_TEST(w.code("Action=TerminateInstances&InstanceId.1=" + id) == "OperationNotPermitted");
    BOOST_TEST(w.code("Action=StopInstances&InstanceId.1=" + id) == "OperationNotPermitted");
    BOOST_TEST(w.state(id) == "running");
    w.ok("Action=ModifyInstanceAttribute&InstanceId=" + id + "&DisableApiTermination.Value=false");
    w.ok("Action=TerminateInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
}

BOOST_AUTO_TEST_CASE(the_sweep_starts_a_lost_workflow) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    const auto v = w.record(id);
    // The record moved but the workflow's proposal was lost.
    ec2::transition_instance_command t;
    t._account = std::string(k_account);
    t._id = v._id;
    t._from = ec2::phases(ec2::instance_phase::running);
    t._to = ec2::instance_phase::stopping;
    t._workflow = "stop/" + std::to_string(v._id) + "/" + std::to_string(v._generation);
    BOOST_TEST((w.instances.submit(t) == ec2::instance_status::ok));
    w.settle();
    BOOST_TEST(w.state(id) == "stopping");
    w.lifecycle->resume();
    w.settle();
    BOOST_TEST(w.state(id) == "stopped");
    BOOST_TEST(w.helms.at(11)->hull()._vms.empty());
}

BOOST_AUTO_TEST_CASE(client_token_answers_the_first_launch) {
    world w({11, 12});
    const auto subnet = w.subnet();
    const auto a = w.ok(run_body(subnet, 1, 1) + "&ClientToken=tok-1");
    const auto b = w.ok(run_body(subnet, 1, 1) + "&ClientToken=tok-1");
    BOOST_TEST(element(a, "instanceId") == element(b, "instanceId"));
    std::size_t n = 0;
    w.instances.read([&](const ec2::instance_state_machine& sm) { n = sm.instances().size(); });
    BOOST_TEST(n == 1U);
}

BOOST_AUTO_TEST_CASE(refusals) {
    world w({11});
    const auto subnet = w.subnet();
    // A mapping with neither Ebs nor NoDevice.
    BOOST_TEST(w.code(run_body(subnet, 1, 1) + "&BlockDeviceMapping.1.DeviceName=/dev/sdb") ==
               "InvalidParameterValue");
    BOOST_TEST(w.code(run_body(subnet, 1, 1) + "&InstanceMarketOptions.MarketType=spot") ==
               "UnsupportedOperation");
    BOOST_TEST(w.code(run_body(subnet, 1, 1) + "&SecurityGroupId.1=sg-0123456789abcdef0") ==
               "UnsupportedOperation");
    BOOST_TEST(w.code("Action=RunInstances&ImageId=" + ec2::render_id(ec2::id_kind::image, 0x999) +
                      "&MinCount=1&MaxCount=1") == "InvalidAMIID.NotFound");
    BOOST_TEST(w.code(run_body(subnet, 2, 1)) == "InvalidParameterValue");
    BOOST_TEST(
        w.code("Action=RunInstances&ImageId=" + ec2::render_id(ec2::id_kind::image, k_image) +
               "&InstanceType=k9.huge&MinCount=1&MaxCount=1") == "InvalidParameterValue");
    BOOST_TEST(w.code("Action=StopInstances&InstanceId.1=" +
                      ec2::render_id(ec2::id_kind::instance, 0xFFF)) ==
               "InvalidInstanceID.NotFound");
    BOOST_TEST(w.code("Action=StopInstances") == "MissingParameter");
    BOOST_TEST(w.interface_count() == 0U);
}

BOOST_AUTO_TEST_CASE(storage_functions_are_reserved_and_kept_in_snapshots) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    const auto v = w.record(id);
    const auto* s = w.servers.leader.server(11);
    BOOST_TEST(s->_blk_slot == k_blk_slot);
    BOOST_TEST(s->_blk_functions == 4U);
    BOOST_REQUIRE(s->_reservations.size() == 1U);
    BOOST_TEST(s->_reservations.begin()->second._blk_functions.size() == 1U);
    BOOST_TEST(ec2::capacity_of(*s)._free_blks == 3U);
    // Four functions: a reservation for four more does not fit.
    BOOST_TEST(
        (w.servers.run(ec2::reserve_command{11, "other", std::string(k_account), 77, 1, 0, 0, 4})
             ._status == ec2::server_group_status::insufficient));
    BOOST_TEST(
        (w.servers.run(ec2::reserve_command{11, "other", std::string(k_account), 77, 1, 0, 0, 3})
             ._status == ec2::server_group_status::ok));
    BOOST_TEST(ec2::capacity_of(*w.servers.leader.server(11))._free_blks == 0U);
    // The snapshot carries the slot, the count and each reservation's
    // functions (change_leader requires the rebuilt state to match).
    w.servers.take_snapshot();
    w.servers.change_leader();
    const auto* again = w.servers.leader.server(11);
    BOOST_TEST(again->_blk_functions == 4U);
    BOOST_TEST(again->_reservations.at("other")._blk_functions.size() == 3U);
    BOOST_TEST(v._server == 11U);
}

BOOST_AUTO_TEST_CASE(a_volume_claims_a_free_storage_function) {
    world w({11});
    const auto id = element(w.ok(run_body(w.subnet(), 1, 1)), "instanceId");
    w.settle();
    const auto v = w.record(id);
    const auto key = ec2::placement_workflow_id(v._id, v._generation);
    const auto claim = [&](std::string r, std::uint64_t volume) {
        return w.servers.run(ec2::claim_blk_command{11, std::move(r), volume})._status;
    };
    BOOST_TEST((claim(key, 0x70) == ec2::server_group_status::ok));
    BOOST_TEST((claim(key, 0x70) == ec2::server_group_status::ok));  // again: the same one
    BOOST_TEST((claim("nobody", 0x71) == ec2::server_group_status::invalid));
    BOOST_TEST((claim(key, 0) == ec2::server_group_status::invalid));
    BOOST_TEST((claim(key, 0x71) == ec2::server_group_status::ok));
    BOOST_TEST((claim(key, 0x72) == ec2::server_group_status::ok));
    // The root holds one of four: the fifth function does not exist.
    BOOST_TEST((claim(key, 0x73) == ec2::server_group_status::insufficient));
    const auto* s = w.servers.leader.server(11);
    const auto& fns = s->_reservations.at(key)._volume_functions;
    BOOST_TEST(fns.size() == 3U);
    std::set<std::uint16_t> distinct;
    for (const auto& [vol, fn] : fns) {
        distinct.insert(fn);
    }
    distinct.insert(s->_reservations.at(key)._blk_functions.front());
    BOOST_TEST(distinct.size() == 4U);
    BOOST_TEST(ec2::capacity_of(*s)._free_blks == 0U);
    BOOST_TEST((w.servers.run(ec2::free_blk_command{11, key, 0x71})._status ==
                ec2::server_group_status::ok));
    BOOST_TEST(ec2::capacity_of(*w.servers.leader.server(11))._free_blks == 1U);
    w.servers.take_snapshot();
    w.servers.change_leader();
    BOOST_TEST(w.servers.leader.server(11)->_reservations.at(key)._volume_functions.size() == 2U);
}

// ---- VM exits and server loss (Requirement 7.6) ---------------------------------

namespace {

/// The guest (or the VMM) stops instance `id` on its own: hull's model
/// drops the VM and helm reports the exit; the sweep then reads the
/// server record.
auto vm_exits(world& w, const std::string& id, p::ExitReason reason) -> void {
    const auto v = w.record(id);
    auto& helm = *w.helms.at(v._server);
    // As hull does when a VM exits: the VM and the functions it held go.
    helm.hull()._vms.erase(v._id);
    std::erase_if(helm.hull()._devices, [&](const auto& kv) { return kv.second == v._id; });
    (void)helm.report(p::VmExitedReport{.vm_id = v._id, .exit_status = 0, .reason = reason});
    for (int i = 0; i < 4; ++i) {
        w.now += 10;
        helm.pump(w.now);
    }
    w.lifecycle->observe(*w.servers.leader.server(v._server));
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_guest_power_off_stops_the_instance_once) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    vm_exits(w, id, p::ExitReason::guest_shutdown);
    BOOST_TEST(w.state(id) == "stopping");
    w.settle();
    BOOST_TEST(w.state(id) == "stopped");
    const auto v = w.record(id);
    BOOST_TEST(v._state_reason == "Client.InstanceInitiatedShutdown");
    BOOST_TEST(w.helms.at(11)->hull()._volumes.size() == 1U);  // the root stays
    BOOST_TEST(w.servers.leader.server(11)->_reservations.empty());
    // Started again, the same report read again changes nothing.
    w.ok("Action=StartInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    w.lifecycle->observe(*w.servers.leader.server(11));
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    BOOST_TEST(w.helms.at(11)->hull()._vms.contains(v._id));
}

BOOST_AUTO_TEST_CASE(a_guest_power_off_terminates_when_asked_to) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id =
        element(w.ok(run_body(subnet, 1, 1) + "&InstanceInitiatedShutdownBehavior=terminate"),
                "instanceId");
    w.settle();
    vm_exits(w, id, p::ExitReason::guest_shutdown);
    BOOST_TEST(w.state(id) == "shutting-down");
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    BOOST_TEST(w.helms.at(11)->hull()._volumes.empty());
    w.lifecycle->resume();
    BOOST_TEST(w.interface_count() == 0U);
}

BOOST_AUTO_TEST_CASE(a_host_fault_stops_with_an_internal_error) {
    world w({11});
    const auto subnet = w.subnet();
    const auto id = element(w.ok(run_body(subnet, 1, 1)), "instanceId");
    w.settle();
    vm_exits(w, id, p::ExitReason::vmm_failure);
    w.settle();
    BOOST_TEST(w.state(id) == "stopped");
    BOOST_TEST(w.record(id)._state_reason == "Server.InternalError");
}

BOOST_AUTO_TEST_CASE(a_lost_server_terminates_its_instances) {
    world w({11, 12});
    const auto subnet = w.subnet();
    const auto xml = w.ok(run_body(subnet, 2, 2));
    w.settle();
    const auto ids = all(xml, "instanceId");
    BOOST_REQUIRE(ids.size() == 2U);
    const auto on = w.record(ids[0])._server;
    const auto& other = ids[1];
    (void)w.servers.run(ec2::declare_lost_command{on, w.now});
    w.lifecycle->observe(*w.servers.leader.server(on));
    w.settle();
    BOOST_TEST(w.state(ids[0]) == "terminated");
    BOOST_TEST(w.record(ids[0])._state_reason == "Server.InternalError");
    BOOST_TEST(w.servers.leader.server(on)->_reservations.empty());
    BOOST_TEST(w.state(other) == "running");
    w.lifecycle->resume();
    BOOST_TEST(w.interface_count() == 1U);
}

namespace {

constexpr std::uint64_t k_volume = 0x77;

auto volume_id() -> std::string {
    return ec2::render_id(ec2::id_kind::volume, k_volume);
}

auto attach_body(const std::string& instance, std::string_view device = "/dev/sdf") -> std::string {
    return "Action=AttachVolume&VolumeId=" + volume_id() + "&InstanceId=" + instance +
           "&Device=" + std::string(device);
}

/// A running instance and an 8 GiB volume in its zone.
auto running(world& w) -> std::string {
    w.ebs.volumes[k_volume] = {._zone = "us-east-1a", ._size_gib = 8};
    const auto id = element(w.ok(run_body(w.subnet(), 1, 1)), "instanceId");
    w.settle();
    BOOST_REQUIRE(w.state(id) == "running");
    return id;
}

auto plugged(world& w, const ec2::instance_record& v) -> std::size_t {
    const auto& devices = w.helms.at(v._server)->hull()._devices;
    return static_cast<std::size_t>(std::ranges::count_if(devices, [&](const auto& kv) {
        return kv.second == v._id && (kv.first >> 16U) == k_blk_slot;
    }));
}

auto ebs_device(const ec2::instance_record& v) -> const ec2::instance_device* {
    for (const auto& d : v._devices) {
        if (d._volume_id == k_volume) {
            return &d;
        }
    }
    return nullptr;
}

}  // namespace

BOOST_AUTO_TEST_CASE(attach_plugs_a_volume_and_detach_takes_it_out) {
    world w({11});
    const auto id = running(w);
    const auto before = w.record(id);
    BOOST_TEST(plugged(w, before) == 1U);  // the local root

    const auto a = w.ok(attach_body(id));
    BOOST_TEST(element(a, "status") == "attaching");
    BOOST_TEST(element(a, "device") == "/dev/sdf");
    (void)w.worker->run(1);  // the workflow's first step records the device
    BOOST_REQUIRE(ebs_device(w.record(id)) != nullptr);
    BOOST_TEST((ebs_device(w.record(id))->_state == ec2::device_state::attaching));
    w.settle();

    const auto v = w.record(id);
    BOOST_REQUIRE(ebs_device(v) != nullptr);
    BOOST_TEST((ebs_device(v)->_state == ec2::device_state::attached));
    BOOST_TEST(w.volumes.attached.size() == 1U);
    BOOST_TEST(w.volumes.attached.at({k_volume, v._id}) == v._server);
    BOOST_TEST(plugged(w, v) == 2U);
    const auto* s = w.servers.leader.server(v._server);
    BOOST_REQUIRE(s != nullptr);
    const auto& res = s->_reservations.at(ec2::placement_workflow_id(v._id, v._generation));
    BOOST_TEST(res._volume_functions.count(k_volume) == 1U);
    const auto described = w.ok("Action=DescribeInstances&InstanceId.1=" + id);
    BOOST_TEST(described.find(volume_id()) != std::string::npos);
    const auto seen = w.lifecycle->attachments_of(k_account, k_volume);
    BOOST_REQUIRE(seen.size() == 1U);
    BOOST_TEST(seen.front()._instance == v._id);
    BOOST_TEST(seen.front()._device._name == "/dev/sdf");

    // The same volume again, or another volume on the same name, is refused.
    BOOST_TEST(w.code(attach_body(id, "/dev/sdg")) == "VolumeInUse");

    const auto d = w.ok("Action=DetachVolume&VolumeId=" + volume_id());
    BOOST_TEST(element(d, "status") == "detaching");
    BOOST_TEST(w.code("Action=DetachVolume&VolumeId=" + volume_id()) == "IncorrectState");
    w.settle();
    const auto after = w.record(id);
    BOOST_TEST(ebs_device(after) == nullptr);
    BOOST_TEST(w.volumes.attached.empty());
    BOOST_TEST(plugged(w, after) == 1U);
    BOOST_TEST(w.servers.leader.server(v._server)
                   ->_reservations.at(ec2::placement_workflow_id(v._id, v._generation))
                   ._volume_functions.empty());
    BOOST_TEST(w.lifecycle->attachments_of(k_account, k_volume).empty());
    BOOST_TEST(w.code("Action=DetachVolume&VolumeId=" + volume_id()) == "IncorrectState");
}

BOOST_AUTO_TEST_CASE(attach_refusals) {
    world w({11});
    const auto id = running(w);
    const auto other = ec2::render_id(ec2::id_kind::volume, 0x78);
    BOOST_TEST(w.code("Action=AttachVolume&VolumeId=" + other + "&InstanceId=" + id +
                      "&Device=/dev/sdf") == "InvalidVolume.NotFound");
    BOOST_TEST(w.code(attach_body(ec2::render_id(ec2::id_kind::instance, 0x999))) ==
               "InvalidInstanceID.NotFound");
    BOOST_TEST(w.code(attach_body(id, "sdf")) == "InvalidParameterValue");
    BOOST_TEST(w.code(attach_body(id, w.record(id)._root_device)) == "InvalidParameterValue");
    BOOST_TEST(w.code("Action=AttachVolume&VolumeId=" + volume_id() + "&InstanceId=" + id) ==
               "MissingParameter");
    w.ebs.volumes[k_volume]._zone = "us-east-1b";
    BOOST_TEST(w.code(attach_body(id)) == "InvalidVolume.ZoneMismatch");
    w.ebs.volumes[k_volume]._zone = "us-east-1a";
    // The root is a local volume: DetachVolume finds no attachment.
    BOOST_TEST(w.code("Action=DetachVolume&VolumeId=" + volume_id()) == "IncorrectState");
    w.ok("Action=StopInstances&InstanceId.1=" + id);
    BOOST_TEST(w.code(attach_body(id)) == "IncorrectInstanceState");
    BOOST_TEST(w.code("Action=DetachVolume&VolumeId=" + volume_id() + "&InstanceId=" + id) ==
               "InvalidAttachment.NotFound");

    // Without network volumes the calls are unsupported.
    world bare({12});
    bare.lifecycle->set_volumes(nullptr);
    const auto id2 = running(bare);
    BOOST_TEST(bare.code(attach_body(id2)) == "UnsupportedOperation");
}

BOOST_AUTO_TEST_CASE(a_refused_attachment_undoes_itself) {
    world w({11});
    const auto id = running(w);
    w.volumes.refuse = kythira::block_volume_refusal::attached;
    w.ok(attach_body(id));
    w.settle();
    const auto v = w.record(id);
    BOOST_TEST(ebs_device(v) == nullptr);
    BOOST_TEST(plugged(w, v) == 1U);
    BOOST_TEST(w.servers.leader.server(v._server)
                   ->_reservations.at(ec2::placement_workflow_id(v._id, v._generation))
                   ._volume_functions.empty());
    BOOST_TEST(w.state(id) == "running");
    // The name is free again.
    w.volumes.refuse.reset();
    w.ok(attach_body(id));
    w.settle();
    BOOST_TEST(w.volumes.attached.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_stop_retires_the_attachment_and_a_start_makes_it_again) {
    world w({11});
    const auto id = running(w);
    w.ok(attach_body(id));
    w.settle();
    BOOST_TEST(w.volumes.attached.size() == 1U);

    w.ok("Action=StopInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "stopped");
    BOOST_TEST(w.volumes.attached.empty());
    const auto stopped = w.record(id);
    BOOST_REQUIRE(ebs_device(stopped) != nullptr);  // still the instance's
    BOOST_TEST(w.lifecycle->attachments_of(k_account, k_volume).size() == 1U);

    const auto before = w.volumes.generation;
    w.ok("Action=StartInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    const auto v = w.record(id);
    BOOST_TEST(w.volumes.attached.size() == 1U);
    BOOST_TEST(w.volumes.generation == before + 1);
    BOOST_TEST(plugged(w, v) == 2U);
    BOOST_TEST(w.servers.leader.server(v._server)
                   ->_reservations.at(ec2::placement_workflow_id(v._id, v._generation))
                   ._volume_functions.count(k_volume) == 1U);

    // A termination retires it too; the volume stays (AttachVolume sets
    // no DeleteOnTermination) and no longer counts as attached.
    w.ok("Action=TerminateInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    BOOST_TEST(w.volumes.attached.empty());
    BOOST_TEST(w.volumes.deleted.empty());
    BOOST_TEST(w.lifecycle->attachments_of(k_account, k_volume).empty());
}

BOOST_AUTO_TEST_CASE(network_volumes_ride_in_workflow_params) {
    ec2::lifecycle_params p;
    p._account = std::string(k_account);
    p._instance = 5;
    p._server = 11;
    p._placement = "launch/5";
    p._terminate = true;
    p._ebs = {{._volume = 1, ._attachment = 5, ._delete_on_termination = true},
              {._volume = 2, ._attachment = 5, ._delete_on_termination = false}};
    BOOST_TEST((ec2::decode_lifecycle_params(ec2::encode_lifecycle_params(p)) == p));
    const auto steps = ec2::lifecycle_steps(p);
    BOOST_TEST(std::ranges::count(steps, std::string("retire/0")) == 1);
    BOOST_TEST(std::ranges::count(steps, std::string("retire/1")) == 1);
    BOOST_TEST(std::ranges::count(steps, std::string("delete_ebs/0")) == 1);
    BOOST_TEST(std::ranges::count(steps, std::string("delete_ebs/1")) == 0);
    auto none = p;
    none._ebs.clear();
    BOOST_TEST((ec2::decode_lifecycle_params(ec2::encode_lifecycle_params(none)) == none));

    ec2::launch_params l;
    l._account = std::string(k_account);
    l._vm_id = 5;
    l._instance = true;
    l._start = true;
    l._ebs = {{._volume = 1, ._attachment = 5}};
    BOOST_TEST((ec2::decode_launch_params(ec2::encode_launch_params(l)) == l));
    const auto ls = ec2::launch_steps(l);
    BOOST_TEST(std::ranges::count(ls, std::string("ebs_plug/0")) == 1);

    ec2::volume_attach_params a;
    a._account = std::string(k_account);
    a._instance = 5;
    a._server = 11;
    a._reservation = "launch/5";
    a._device = {._name = "/dev/sdf", ._volume_id = 1, ._attachment_id = 5};
    BOOST_TEST((ec2::decode_volume_attach_params(ec2::encode_volume_attach_params(a)) == a));
}

// ---- network volumes at launch ---------------------------------------------------

namespace {

constexpr std::uint64_t k_snapshot = 0x55;

/// The world's image, rooted in an EBS snapshot.
auto snapshot_root(world& w) -> void {
    w.images.image._root = ec2::launch_image::root_kind::snapshot;
    w.images.image._snapshot = k_snapshot;
    w.images.image._size_gib = 8;
}

auto ebs_of(const ec2::instance_record& v) -> std::vector<ec2::instance_device> {
    std::vector<ec2::instance_device> out;
    for (const auto& d : v._devices) {
        if (d._backing == ec2::device_backing::ebs) {
            out.push_back(d);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_snapshot_image_launches_on_a_network_root) {
    world w({11});
    snapshot_root(w);
    const auto r = w.ok(run_body(w.subnet(), 1, 1) +
                        "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                        "&BlockDeviceMapping.1.Ebs.VolumeSize=20"
                        "&BlockDeviceMapping.1.Ebs.VolumeType=gp3"
                        "&BlockDeviceMapping.2.DeviceName=/dev/sdf"
                        "&BlockDeviceMapping.2.Ebs.VolumeSize=5"
                        "&BlockDeviceMapping.2.Ebs.DeleteOnTermination=false"
                        "&BlockDeviceMapping.3.DeviceName=/dev/sdg&BlockDeviceMapping.3.NoDevice="
                        "&TagSpecification.1.ResourceType=volume"
                        "&TagSpecification.1.Tag.1.Key=team&TagSpecification.1.Tag.1.Value=db");
    const auto id = element(r, "instanceId");
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    const auto v = w.record(id);
    const auto ebs = ebs_of(v);
    BOOST_REQUIRE(ebs.size() == 2U);
    BOOST_TEST(v.pinned_server() == 0U);  // nothing local
    BOOST_TEST(ebs[0]._name == "/dev/xvda");
    BOOST_TEST(ebs[0]._size_gib == 20U);
    BOOST_TEST(ebs[0]._delete_on_termination);
    BOOST_TEST(!ebs[1]._delete_on_termination);
    const auto& root_args = w.ebs.asked.at(ebs[0]._volume_id);
    BOOST_TEST(root_args.at("SnapshotId") == ec2::render_id(ec2::id_kind::snapshot, k_snapshot));
    BOOST_TEST(root_args.at("Size") == "20");
    BOOST_TEST(root_args.at("VolumeType") == "gp3");
    BOOST_TEST(root_args.at("AvailabilityZone") == "us-east-1a");
    BOOST_TEST(root_args.at("TagSpecification.1.Tag.1.Key") == "team");
    BOOST_TEST(!w.ebs.asked.at(ebs[1]._volume_id).contains("SnapshotId"));
    // Both attached in the backend and plugged into the VM; no local root.
    BOOST_TEST(w.volumes.attached.size() == 2U);
    BOOST_TEST(plugged(w, v) == 2U);
    BOOST_TEST(w.helms.at(v._server)->hull()._volumes.empty());
    const auto d = w.ok("Action=DescribeInstances&InstanceId.1=" + id);
    BOOST_TEST(element(d, "rootDeviceType") == "ebs");

    // A stop and a start come back to the same server with both.
    w.ok("Action=StopInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.volumes.attached.empty());
    w.ok("Action=StartInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    BOOST_TEST(w.volumes.attached.size() == 2U);
    BOOST_TEST(w.record(id)._server == v._server);

    // A termination deletes the root and keeps the other.
    w.ok("Action=TerminateInstances&InstanceId.1=" + id);
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    BOOST_TEST(w.volumes.attached.empty());
    BOOST_TEST(w.volumes.deleted == std::vector<std::uint64_t>{ebs[0]._volume_id});
}

BOOST_AUTO_TEST_CASE(mappings_add_network_volumes_to_a_local_root) {
    world w({11});
    const auto id =
        element(w.ok(run_body(w.subnet(), 2, 2) + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                                                  "&BlockDeviceMapping.1.Ebs.VolumeSize=5"),
                "instanceId");
    w.settle();
    BOOST_TEST(w.state(id) == "running");
    BOOST_TEST(w.ebs.volumes.size() == 2U);  // one per instance
    BOOST_TEST(w.volumes.attached.size() == 2U);
    const auto v = w.record(id);
    BOOST_TEST(v.pinned_server() == v._server);
    BOOST_TEST(plugged(w, v) == 2U);
}

BOOST_AUTO_TEST_CASE(a_refused_volume_makes_nothing) {
    world w({11});
    snapshot_root(w);
    const auto subnet = w.subnet();
    const auto nics = w.interface_count();
    w.ebs.refuse = "InvalidSnapshot.NotFound";
    w.ebs.refuse_after = 2;  // the first instance's root and /dev/sdf
    BOOST_TEST(w.code(run_body(subnet, 2, 2) + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                                               "&BlockDeviceMapping.1.Ebs.VolumeSize=5") ==
               "InvalidSnapshot.NotFound");
    BOOST_TEST(w.ebs.volumes.empty());
    BOOST_TEST(w.interface_count() == nics);
    std::size_t records = 0;
    w.instances.read(
        [&](const ec2::instance_state_machine& sm) { records = sm.instances().size(); });
    BOOST_TEST(records == 0U);
}

BOOST_AUTO_TEST_CASE(a_launch_undone_deletes_its_volumes) {
    world w({11});
    snapshot_root(w);
    const auto subnet = w.subnet();
    w.volumes.refuse = kythira::block_volume_refusal::attached;
    const auto id = element(
        w.ok(run_body(subnet, 1, 1) + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                                      "&BlockDeviceMapping.1.Ebs.VolumeSize=5"
                                      "&BlockDeviceMapping.1.Ebs.DeleteOnTermination=false"),
        "instanceId");
    w.settle();
    BOOST_TEST(w.state(id) == "terminated");
    BOOST_TEST(w.ebs.volumes.size() == 2U);
    w.lifecycle->resume();  // the sweep deletes the DeleteOnTermination root
    BOOST_TEST(w.ebs.volumes.size() == 1U);
    BOOST_TEST(w.ebs.volumes.begin()->second._size_gib == 5U);
    BOOST_TEST(w.volumes.attached.empty());
}

BOOST_AUTO_TEST_CASE(mapping_refusals) {
    world w({11});
    const auto subnet = w.subnet();
    const auto run = run_body(subnet, 1, 1);
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                            "&BlockDeviceMapping.1.Ebs.VolumeSize=20") == "UnsupportedOperation");
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/sdb"
                            "&BlockDeviceMapping.1.VirtualName=ephemeral0") ==
               "UnsupportedOperation");
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                            "&BlockDeviceMapping.1.NoDevice=") == "InvalidParameterValue");
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                            "&BlockDeviceMapping.1.Ebs.VolumeSize=5"
                            "&BlockDeviceMapping.2.DeviceName=/dev/sdf"
                            "&BlockDeviceMapping.2.Ebs.VolumeSize=5") == "InvalidParameterValue");
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                            "&BlockDeviceMapping.1.Ebs.DeleteOnTermination=true") ==
               "MissingParameter");
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                            "&BlockDeviceMapping.1.Ebs.VolumeSize=5"
                            "&BlockDeviceMapping.1.Ebs.OutpostArn=x") == "UnsupportedOperation");
    snapshot_root(w);
    BOOST_TEST(w.code(run + "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                            "&BlockDeviceMapping.1.Ebs.SnapshotId=snap-0000000000000099") ==
               "InvalidParameterValue");
    world bare({12});
    bare.lifecycle->set_volumes(nullptr);
    snapshot_root(bare);
    BOOST_TEST(bare.code(run_body(bare.subnet(), 1, 1)) == "UnsupportedOperation");
}
