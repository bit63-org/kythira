// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The instance records and the describe and attribute calls
// (`.kiro/specs/ec2-compatible-api/` task 13, Requirements 5.6, 7.5, 7.7
// and 7.8): the state machine's puts, guarded transitions, attribute
// changes, purge and snapshot round trip; DescribeInstances grouped by
// reservation with the network group's addresses, filters and paging;
// DescribeInstanceStatus from the server's health; Describe- and
// ModifyInstanceAttribute with EC2's errors.

#define BOOST_TEST_MODULE ec2_instances_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_instance_service.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <array>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <utility>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

constexpr std::string_view k_account = "111122223333";

auto sealer() -> std::shared_ptr<const kythira::aws_query::marker_sealer> {
    static const std::array<unsigned char, 32> key{7, 7, 7};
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

auto count(const std::string& xml, std::string_view needle) -> std::size_t {
    std::size_t n = 0;
    for (auto at = xml.find(needle); at != std::string::npos; at = xml.find(needle, at + 1)) {
        ++n;
    }
    return n;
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

struct fake_environment final : ec2::instance_environment {
    std::map<std::uint64_t, ec2::instance_health> servers;
    [[nodiscard]] auto health(const ec2::instance_record& i) const
        -> ec2::instance_health override {
        const auto it = servers.find(i._server);
        return it == servers.end() ? ec2::instance_health{} : it->second;
    }
};

auto record(std::uint64_t id, std::uint64_t reservation = 0) -> ec2::instance_record {
    ec2::instance_record v;
    v._id = id;
    v._account = std::string(k_account);
    v._reservation = reservation == 0 ? id : reservation;
    v._type = "k1.small";
    v._vcpus = 1;
    v._memory_mib = 2048;
    v._pages_1g = 2;
    v._image = 0x77;
    v._zone = "us-east-1a";
    v._vpc = 1;
    v._subnet = 2;
    v._server = 5;
    v._root_device = "/dev/xvda";
    v._devices.push_back(ec2::instance_device{._name = "/dev/xvda",
                                              ._backing = ec2::device_backing::ebs,
                                              ._volume_id = 0x900 + id,
                                              ._size_gib = 8,
                                              ._delete_on_termination = true,
                                              ._attached_ms = 1000});
    v._launch_ms = 1000;
    v._changed_ms = 1000;
    return v;
}

auto submit(ec2::instance_state_machine& sm, const ec2::instance_command& c, std::uint64_t& index)
    -> ec2::instance_status {
    return ec2::instance_state_machine::decode_result(sm.apply(ec2::encode_command(c), ++index));
}

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_network_store network;
    ec2::local_instance_store instances;
    fake_environment env;
    ec2::region_config region{
        "us-east-1", "ec2.us-east-1.amazonaws.com", {{"us-east-1a", "use1-az1"}}};
    ec2::vpc_service vpcs{network, region, sealer()};
    ec2::instance_service svc{instances, network, env, ec2::instance_type_catalog::defaults(),
                              region,    sealer()};

    fixture() {
        vpcs.register_with(fe);
        svc.register_with(fe);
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

    /// A subnet and one attached interface for instance `id`; the
    /// instance's record names them.
    auto with_interface(ec2::instance_record v) -> ec2::instance_record {
        const auto vpc = element(ok("Action=CreateVpc&CidrBlock=10.0.0.0/16"), "vpcId");
        const auto subnet =
            element(ok("Action=CreateSubnet&VpcId=" + vpc + "&CidrBlock=10.0.1.0/24"), "subnetId");
        const auto eni = element(
            ok("Action=CreateNetworkInterface&SubnetId=" + subnet + "&PrivateIpAddress=10.0.1.20"),
            "networkInterfaceId");
        const auto eni_id = *ec2::parse_id(ec2::id_kind::network_interface, eni);
        ec2::attach_interface_command a;
        a._account = std::string(k_account);
        a._interface_id = eni_id;
        a._attachment = ec2::interface_attachment{._attachment_id = 0x51,
                                                  ._instance_id = v._id,
                                                  ._server_id = v._server,
                                                  ._device_index = 0,
                                                  ._delete_on_termination = true,
                                                  ._attached_ms = 2000};
        const auto r = network.submit(a);
        BOOST_REQUIRE(r.has_value());
        BOOST_TEST(r->_code.empty());
        v._vpc = *ec2::parse_id(ec2::id_kind::vpc, vpc);
        v._subnet = *ec2::parse_id(ec2::id_kind::subnet, subnet);
        v._nics.push_back(ec2::instance_nic{._interface_id = eni_id,
                                            ._attachment_id = 0x51,
                                            ._device_index = 0,
                                            ._delete_on_termination = true});
        return v;
    }

    auto put(const std::vector<ec2::instance_record>& rs) -> void {
        BOOST_TEST((instances.submit(ec2::put_instances_command{rs}) == ec2::instance_status::ok));
    }

    auto move(std::uint64_t id, ec2::phase_set from, ec2::instance_phase to,
              std::string reason = {}) -> ec2::instance_status {
        ec2::transition_instance_command t;
        t._account = std::string(k_account);
        t._id = id;
        t._from = from;
        t._to = to;
        t._state_reason = std::move(reason);
        t._now_ms = 5000;
        return *instances.submit(t);
    }
};

auto id_text(std::uint64_t id) -> std::string {
    return ec2::render_id(ec2::id_kind::instance, id);
}

}  // namespace

// ---- the state machine -------------------------------------------------------------

BOOST_AUTO_TEST_CASE(put_is_all_new_or_a_retry) {
    ec2::instance_state_machine sm;
    std::uint64_t index = 0;
    const auto a = record(1);
    const auto b = record(2, 1);
    BOOST_TEST((submit(sm, ec2::put_instances_command{{a, b}}, index) == ec2::instance_status::ok));
    BOOST_TEST(
        (submit(sm, ec2::put_instances_command{{a, b}}, index) == ec2::instance_status::duplicate));
    auto other = a;
    other._type = "k1.large";
    BOOST_TEST(
        (submit(sm, ec2::put_instances_command{{other}}, index) == ec2::instance_status::conflict));
    auto running = record(3);
    running._phase = ec2::instance_phase::running;
    BOOST_TEST((submit(sm, ec2::put_instances_command{{running}}, index) ==
                ec2::instance_status::invalid));
    auto rootless = record(4);
    rootless._root_device = "/dev/sdz";
    BOOST_TEST((submit(sm, ec2::put_instances_command{{rootless}}, index) ==
                ec2::instance_status::invalid));
    BOOST_TEST(sm.instances().size() == 2U);
}

BOOST_AUTO_TEST_CASE(transitions_only_move_from_the_phases_they_name) {
    namespace e = ec2;
    e::instance_state_machine sm;
    std::uint64_t index = 0;
    BOOST_TEST(
        (submit(sm, e::put_instances_command{{record(1)}}, index) == e::instance_status::ok));
    e::transition_instance_command run;
    run._account = std::string(k_account);
    run._id = 1;
    run._from = e::phases(e::instance_phase::pending);
    run._to = e::instance_phase::running;
    run._workflow = "launch/1";
    run._now_ms = 2000;
    BOOST_TEST((submit(sm, run, index) == e::instance_status::ok));
    BOOST_TEST((submit(sm, run, index) == e::instance_status::duplicate));
    // A late launch step after a stop began changes nothing.
    e::transition_instance_command stop = run;
    stop._from = e::phases(e::instance_phase::running);
    stop._to = e::instance_phase::stopping;
    stop._workflow = "stop/1/1";
    stop._state_reason = "Client.UserInitiatedShutdown";
    BOOST_TEST((submit(sm, stop, index) == e::instance_status::ok));
    auto late = run;
    late._workflow = "launch/1/again";
    BOOST_TEST((submit(sm, late, index) == e::instance_status::wrong_phase));
    BOOST_TEST((sm.find(1)->_phase == e::instance_phase::stopping));
    BOOST_TEST(sm.find(1)->_state_reason == "Client.UserInitiatedShutdown");
    // Another account sees nothing.
    auto theirs = stop;
    theirs._account = "999988887777";
    BOOST_TEST((submit(sm, theirs, index) == e::instance_status::not_found));
    // A start is a new generation with a new launch time and server.
    e::transition_instance_command stopped = stop;
    stopped._from = e::phases(e::instance_phase::stopping);
    stopped._to = e::instance_phase::stopped;
    stopped._workflow = {};
    BOOST_TEST((submit(sm, stopped, index) == e::instance_status::ok));
    e::transition_instance_command start = stopped;
    start._from = e::phases(e::instance_phase::stopped);
    start._to = e::instance_phase::pending;
    start._workflow = "start/1/2";
    start._server = 9;
    start._new_generation = true;
    start._now_ms = 9000;
    BOOST_TEST((submit(sm, start, index) == e::instance_status::ok));
    BOOST_TEST(sm.find(1)->_generation == 1U);
    BOOST_TEST(sm.find(1)->_server == 9U);
    BOOST_TEST(sm.find(1)->_launch_ms == 9000);
}

BOOST_AUTO_TEST_CASE(type_and_user_data_change_only_while_stopped) {
    namespace e = ec2;
    e::instance_state_machine sm;
    std::uint64_t index = 0;
    BOOST_TEST(
        (submit(sm, e::put_instances_command{{record(1)}}, index) == e::instance_status::ok));
    e::modify_instance_command m;
    m._account = std::string(k_account);
    m._id = 1;
    m._attribute = e::instance_attribute::instance_type;
    m._text = "k1.large";
    m._vcpus = 4;
    m._memory_mib = 8192;
    m._pages_1g = 8;
    BOOST_TEST((submit(sm, m, index) == e::instance_status::wrong_phase));
    e::modify_instance_command f;
    f._account = std::string(k_account);
    f._id = 1;
    f._attribute = e::instance_attribute::disable_api_termination;
    f._flag = true;
    BOOST_TEST((submit(sm, f, index) == e::instance_status::ok));
    BOOST_TEST(sm.find(1)->_disable_api_termination);
    e::transition_instance_command t;
    t._account = std::string(k_account);
    t._id = 1;
    t._from = e::phases(e::instance_phase::pending);
    t._to = e::instance_phase::stopped;
    BOOST_TEST((submit(sm, t, index) == e::instance_status::ok));
    BOOST_TEST((submit(sm, m, index) == e::instance_status::ok));
    BOOST_TEST(sm.find(1)->_vcpus == 4U);
    BOOST_TEST(sm.find(1)->_type == "k1.large");
}

BOOST_AUTO_TEST_CASE(terminated_instances_are_purged_after_an_hour) {
    namespace e = ec2;
    e::instance_state_machine sm;
    std::uint64_t index = 0;
    BOOST_TEST((submit(sm, e::put_instances_command{{record(1), record(2)}}, index) ==
                e::instance_status::ok));
    e::transition_instance_command t;
    t._account = std::string(k_account);
    t._id = 1;
    t._from = e::phases(e::instance_phase::pending);
    t._to = e::instance_phase::terminated;
    t._now_ms = 10'000;
    BOOST_TEST((submit(sm, t, index) == e::instance_status::ok));
    BOOST_TEST((submit(sm, e::purge_instances_command{10'000 + e::k_terminated_shown_ms - 1},
                       index) == e::instance_status::ok));
    BOOST_TEST(sm.instances().size() == 2U);
    BOOST_TEST((submit(sm, e::purge_instances_command{10'000 + e::k_terminated_shown_ms}, index) ==
                e::instance_status::ok));
    BOOST_TEST(sm.instances().size() == 1U);
    BOOST_TEST(sm.find(2) != nullptr);
}

BOOST_AUTO_TEST_CASE(snapshots_round_trip_and_refuse_garbage) {
    namespace e = ec2;
    e::instance_state_machine sm;
    std::uint64_t index = 0;
    auto a = record(1);
    a._tags = {{"Name", "web"}};
    a._nics.push_back(e::instance_nic{._interface_id = 4, ._attachment_id = 5});
    a._devices.push_back(e::instance_device{._name = "/dev/sdb",
                                            ._backing = e::device_backing::local,
                                            ._volume_id = 0x33,
                                            ._size_gib = 100,
                                            ._delete_on_termination = true});
    a._user_data = "aGVsbG8=";
    BOOST_TEST(
        (submit(sm, e::put_instances_command{{a, record(2, 1)}}, index) == e::instance_status::ok));
    e::instance_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 7);
    BOOST_TEST(copy.instances() == sm.instances());
    BOOST_TEST(copy.last_applied_index() == 7U);
    BOOST_TEST(copy.find(1)->pinned_server() == 5U);
    auto bytes = sm.get_state();
    bytes.pop_back();
    BOOST_CHECK_THROW(copy.restore_from_snapshot(bytes, 8), e::ec2_codec_error);
    // Random bytes never crash apply and answer invalid.
    std::mt19937 rng(13);
    for (int n = 0; n < 2000; ++n) {
        std::vector<std::byte> junk(rng() % 64);
        for (auto& b : junk) {
            b = static_cast<std::byte>(rng());
        }
        if (!junk.empty()) {
            junk[0] = std::byte{1};
        }
        const auto st = e::instance_state_machine::decode_result(sm.apply(junk, ++index));
        BOOST_TEST((st != e::instance_status::ok || junk.size() > 1));
    }
    BOOST_TEST(sm.find(1) != nullptr);
}

BOOST_AUTO_TEST_CASE(commands_round_trip) {
    namespace e = ec2;
    e::transition_instance_command t;
    t._account = "a";
    t._id = 3;
    t._from = e::phases(e::instance_phase::running, e::instance_phase::stopping);
    t._to = e::instance_phase::stopped;
    t._state_reason = "Server.InternalError";
    t._transition = "x";
    t._workflow = "w";
    t._server = 4;
    t._new_generation = true;
    t._now_ms = 99;
    const auto back =
        std::get<e::transition_instance_command>(e::decode_instance_command(e::encode_command(t)));
    BOOST_TEST(back._from == t._from);
    BOOST_TEST((back._to == t._to));
    BOOST_TEST(back._workflow == "w");
    BOOST_TEST(back._new_generation);
    BOOST_TEST(e::in(back._from, e::instance_phase::stopping));
    BOOST_TEST(!e::in(back._from, e::instance_phase::pending));
}

// ---- the operations -----------------------------------------------------------------

BOOST_FIXTURE_TEST_CASE(describe_instances_groups_reservations_with_addresses, fixture) {
    auto a = with_interface(record(0x10));
    a._tags = {{"Name", "web"}};
    a._key_name = "deploy";
    put({a, record(0x11, 0x10)});
    put({record(0x20)});
    const auto body = ok("Action=DescribeInstances");
    BOOST_TEST(count(body, "<reservationId>") == 2U);
    BOOST_TEST(count(body, "<instanceId>") == 3U);
    BOOST_TEST(element(body, "reservationId") == ec2::reservation_id_text(0x10));
    BOOST_TEST(element(body, "privateIpAddress") == "10.0.1.20");
    BOOST_TEST(element(body, "privateDnsName") == "ip-10-0-1-20.ec2.internal");
    BOOST_TEST(element(body, "keyName") == "deploy");
    BOOST_TEST(element(body, "name") == "pending");
    BOOST_TEST(element(body, "rootDeviceType") == "ebs");
    BOOST_TEST(element(body, "volumeId") == ec2::render_id(ec2::id_kind::volume, 0x910));
    BOOST_TEST(element(body, "availabilityZoneId") == "use1-az1");
    BOOST_TEST(count(body, "<networkInterfaceId>") == 1U);

    const auto by_ip =
        ok("Action=DescribeInstances&Filter.1.Name=private-ip-address&Filter.1.Value.1=10.0.1.*");
    BOOST_TEST(count(by_ip, "<instanceId>") == 1U);
    const auto by_tag = ok("Action=DescribeInstances&Filter.1.Name=tag:Name&Filter.1.Value.1=web");
    BOOST_TEST(element(by_tag, "instanceId") == id_text(0x10));
    const auto by_res =
        ok("Action=DescribeInstances&Filter.1.Name=reservation-id&Filter.1.Value.1=" +
           ec2::reservation_id_text(0x10));
    BOOST_TEST(count(by_res, "<instanceId>") == 2U);
    BOOST_TEST(count(by_res, "<reservationId>") == 1U);

    BOOST_TEST(code("Action=DescribeInstances&Filter.1.Name=bogus&Filter.1.Value.1=x") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=DescribeInstances&InstanceId.1=" + id_text(0x99)) ==
               "InvalidInstanceID.NotFound");
    BOOST_TEST(code("Action=DescribeInstances&InstanceId.1=i-xyz") ==
               "InvalidInstanceID.Malformed");
    BOOST_TEST(code("Action=DescribeInstances&MaxResults=5&InstanceId.1=" + id_text(0x10)) ==
               "InvalidParameterCombination");
}

BOOST_FIXTURE_TEST_CASE(describe_instances_pages_whole_instances, fixture) {
    std::vector<ec2::instance_record> rs;
    for (std::uint64_t i = 0; i < 12; ++i) {
        rs.push_back(record(0x100 + i, 0x100));
    }
    put(rs);
    std::size_t seen = 0;
    std::string token;
    for (int pages = 0; pages < 5; ++pages) {
        const auto body = ok("Action=DescribeInstances&MaxResults=5" +
                             (token.empty() ? std::string{} : "&NextToken=" + token));
        seen += count(body, "<instanceId>");
        BOOST_TEST(count(body, "<reservationId>") == 1U);
        token = element(body, "nextToken");
        if (token.empty()) {
            break;
        }
    }
    BOOST_TEST(seen == 12U);
}

BOOST_FIXTURE_TEST_CASE(terminated_instances_show_without_a_network, fixture) {
    auto a = with_interface(record(0x10));
    put({a});
    BOOST_TEST(
        (move(0x10, ec2::phases(ec2::instance_phase::pending), ec2::instance_phase::terminated,
              "Server.InsufficientInstanceCapacity") == ec2::instance_status::ok));
    const auto body = ok("Action=DescribeInstances");
    BOOST_TEST(element(body, "name") == "terminated");
    BOOST_TEST(element(body, "code", body.find("<instanceState>")) == "48");
    BOOST_TEST(element(body, "subnetId").empty());
    BOOST_TEST(element(element(body, "stateReason"), "code") ==
               "Server.InsufficientInstanceCapacity");
    BOOST_TEST(element(body, "status", body.find("<ebs>")) == "detached");
}

BOOST_FIXTURE_TEST_CASE(status_checks_follow_the_server, fixture) {
    auto a = record(0x10);
    a._server = 5;
    auto b = record(0x11);
    b._server = 6;
    auto c = record(0x12);
    c._server = 7;
    put({a});
    put({b});
    put({c});
    put({record(0x13)});  // stays pending
    for (const auto id : {0x10, 0x11, 0x12}) {
        BOOST_TEST((move(id, ec2::phases(ec2::instance_phase::pending),
                         ec2::instance_phase::running) == ec2::instance_status::ok));
    }
    using L = ec2::instance_health::link;
    env.servers[5] = {L::reachable, true};
    env.servers[6] = {L::unreachable, true};
    env.servers[7] = {L::lost, false};
    const auto body = ok("Action=DescribeInstanceStatus");
    BOOST_TEST(count(body, "<instanceId>") == 3U);
    const auto one = ok("Action=DescribeInstanceStatus&InstanceId.1=" + id_text(0x10));
    BOOST_TEST(element(element(one, "systemStatus"), "status") == "ok");
    BOOST_TEST(element(element(one, "instanceStatus"), "status") == "ok");
    const auto two = ok("Action=DescribeInstanceStatus&InstanceId.1=" + id_text(0x11));
    BOOST_TEST(element(element(two, "systemStatus"), "status") == "insufficient-data");
    const auto three = ok("Action=DescribeInstanceStatus&InstanceId.1=" + id_text(0x12));
    BOOST_TEST(element(element(three, "instanceStatus"), "status") == "impaired");
    env.servers[5] = {L::reachable, false};
    const auto init = ok("Action=DescribeInstanceStatus&InstanceId.1=" + id_text(0x10));
    BOOST_TEST(element(element(init, "instanceStatus"), "status") == "initializing");

    const auto all = ok("Action=DescribeInstanceStatus&IncludeAllInstances=true");
    BOOST_TEST(count(all, "<instanceId>") == 4U);
    BOOST_TEST(count(all, "not-applicable") == 2U);
    const auto impaired =
        ok("Action=DescribeInstanceStatus&Filter.1.Name=system-status.status&Filter.1.Value.1="
           "impaired");
    BOOST_TEST(element(impaired, "instanceId") == id_text(0x12));
}

BOOST_FIXTURE_TEST_CASE(attributes_change_as_ec2_allows, fixture) {
    put({record(0x10)});
    const auto id = id_text(0x10);
    BOOST_TEST(
        element(ok("Action=DescribeInstanceAttribute&InstanceId=" + id + "&Attribute=instanceType"),
                "value") == "k1.small");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id +
                    "&InstanceType.Value=k1.large") == "IncorrectInstanceState");
    ok("Action=ModifyInstanceAttribute&InstanceId=" + id + "&DisableApiTermination.Value=true");
    BOOST_TEST(element(ok("Action=DescribeInstanceAttribute&InstanceId=" + id +
                          "&Attribute=disableApiTermination"),
                       "value") == "true");
    ok("Action=ModifyInstanceAttribute&InstanceId=" + id +
       "&Attribute=instanceInitiatedShutdownBehavior&Value=terminate");
    BOOST_TEST(element(ok("Action=DescribeInstanceAttribute&InstanceId=" + id +
                          "&Attribute=instanceInitiatedShutdownBehavior"),
                       "value") == "terminate");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id +
                    "&InstanceInitiatedShutdownBehavior.Value=hibernate") ==
               "InvalidInstanceAttributeValue");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id +
                    "&SourceDestCheck.Value=false") == "UnsupportedOperation");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id +
                    "&DisableApiStop.Value=true&DisableApiTermination.Value=false") ==
               "InvalidParameterCombination");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id) == "MissingParameter");

    BOOST_TEST((move(0x10, ec2::phases(ec2::instance_phase::pending),
                     ec2::instance_phase::stopped) == ec2::instance_status::ok));
    ok("Action=ModifyInstanceAttribute&InstanceId=" + id + "&InstanceType.Value=k1.large");
    ok("Action=ModifyInstanceAttribute&InstanceId=" + id + "&UserData.Value=aGVsbG8=");
    BOOST_TEST(code("Action=ModifyInstanceAttribute&InstanceId=" + id +
                    "&InstanceType.Value=m9.huge") == "InvalidInstanceAttributeValue");
    const auto type =
        ok("Action=DescribeInstanceAttribute&InstanceId=" + id + "&Attribute=instanceType");
    BOOST_TEST(element(type, "value") == "k1.large");
    BOOST_TEST(
        element(ok("Action=DescribeInstanceAttribute&InstanceId=" + id + "&Attribute=userData"),
                "value") == "aGVsbG8=");
    BOOST_TEST(count(ok("Action=DescribeInstanceAttribute&InstanceId=" + id +
                        "&Attribute=blockDeviceMapping"),
                     "<deviceName>") == 1U);
    BOOST_TEST(code("Action=DescribeInstanceAttribute&InstanceId=" + id + "&Attribute=bogus") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=DescribeInstanceAttribute&InstanceId=" + id_text(0x55) +
                    "&Attribute=instanceType") == "InvalidInstanceID.NotFound");
    BOOST_TEST(code("Action=DescribeInstanceAttribute&InstanceId=" + id) == "MissingParameter");
}
