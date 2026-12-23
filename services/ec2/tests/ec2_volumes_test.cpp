// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The EBS volume operations (`.kiro/specs/ec2-compatible-api/` task 11,
// Requirements 9.1 and 10.1) over a fake volume master: parameter checks,
// derived states and status, modifications, EnableVolumeIO, attributes,
// the record group's codec and snapshot.

#define BOOST_TEST_MODULE ec2_volumes_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <string_view>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

auto sealer() -> std::shared_ptr<const kythira::aws_query::marker_sealer> {
    static const std::array<unsigned char, 32> key{4, 5, 6};
    return std::make_shared<const kythira::aws_query::marker_sealer>(key);
}

auto element(const std::string& xml, std::string_view tag, std::size_t from = 0) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto a = xml.find(open, from);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find("</" + std::string(tag) + ">", a);
    return xml.substr(a + open.size(), b - a - open.size());
}

auto count(const std::string& xml, std::string_view needle) -> std::size_t {
    std::size_t n = 0;
    for (auto p = xml.find(needle); p != std::string::npos; p = xml.find(needle, p + 1)) {
        ++n;
    }
    return n;
}

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = "111122223333";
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

/// The master as a map: every volume reports at once unless `_slow`.
struct fake_backend final : ec2::volume_backend {
    std::map<std::uint64_t, ec2::volume_spec> _specs;
    std::map<std::uint64_t, ec2::volume_condition> _conditions;
    ec2::volume_refusal _next = ec2::volume_refusal::none;
    bool _slow = false;
    int _enable_calls = 0;

    auto refuse() -> ec2::volume_refusal { return std::exchange(_next, ec2::volume_refusal::none); }

    auto create(const ec2::volume_spec& s) -> ec2::volume_refusal override {
        if (const auto r = refuse(); r != ec2::volume_refusal::none) {
            return r;
        }
        _specs[s._id] = s;
        const std::size_t n = s._provisioned ? 3 : 2;
        _conditions[s._id] = {._members = n,
                              ._reported = _slow ? 0 : n,
                              ._in_sync = n,
                              ._replicas = n,
                              ._capacity_blocks = s._capacity_blocks,
                              ._primary_leased = true};
        return ec2::volume_refusal::none;
    }
    auto destroy(std::uint64_t id) -> ec2::volume_refusal override {
        if (const auto r = refuse(); r != ec2::volume_refusal::none) {
            return r;
        }
        _specs.erase(id);
        return _conditions.erase(id) != 0 ? ec2::volume_refusal::none
                                          : ec2::volume_refusal::unknown;
    }
    auto modify(const ec2::volume_spec& s) -> ec2::volume_refusal override {
        if (const auto r = refuse(); r != ec2::volume_refusal::none) {
            return r;
        }
        _specs[s._id] = s;
        auto& c = _conditions[s._id];
        c._replicas = s._provisioned ? 3 : 2;
        c._in_sync = 2;  // a third replica, if any, is still copying
        return ec2::volume_refusal::none;
    }
    auto enable_io(std::uint64_t id) -> ec2::volume_refusal override {
        ++_enable_calls;
        if (const auto r = refuse(); r != ec2::volume_refusal::none) {
            return r;
        }
        auto& c = _conditions[id];
        c._io_suspended = false;
        c._loss_possible = true;
        return ec2::volume_refusal::none;
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<ec2::volume_condition> override {
        const auto it = _conditions.find(id);
        return it == _conditions.end() ? std::nullopt : std::optional{it->second};
    }
};

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_network_store catalog;
    ec2::local_volume_record_store records;
    fake_backend backend;
    ec2::volume_service svc{
        catalog,
        records,
        backend,
        ec2::region_config{"us-east-1",
                           "ec2.us-east-1.amazonaws.com",
                           {{"us-east-1a", "use1-az1"}, {"us-east-1b", "use1-az2"}}},
        sealer(),
        [](const ec2::call_context& c) {
            return "arn:aws:kms:us-east-1:" + c._principal.account + ":alias/aws/ebs";
        }};

    fixture() { svc.register_with(fe); }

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
        return element(call(std::move(body))._body, "Code");
    }
    auto make(std::string extra = {}) -> std::string {
        return element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10" + extra),
                       "volumeId");
    }
    auto id_of(const std::string& text) -> std::uint64_t {
        return ec2::parse_id(ec2::id_kind::volume, text).value();
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(create_maps_types_to_classes, fixture) {
    const auto gp3 =
        ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=100&VolumeType=gp3"
           "&TagSpecification.1.ResourceType=volume&TagSpecification.1.Tag.1.Key=team"
           "&TagSpecification.1.Tag.1.Value=db");
    BOOST_TEST(element(gp3, "volumeType") == "gp3");
    BOOST_TEST(element(gp3, "iops") == "3000");
    BOOST_TEST(element(gp3, "throughput") == "125");
    BOOST_TEST(element(gp3, "encrypted") == "true");
    BOOST_TEST(element(gp3, "kmsKeyId") == "arn:aws:kms:us-east-1:111122223333:alias/aws/ebs");
    BOOST_TEST(element(gp3, "availabilityZoneId") == "use1-az1");
    BOOST_TEST(element(gp3, "status") == "available");
    BOOST_TEST(element(gp3, "value") == "db");
    const auto id = id_of(element(gp3, "volumeId"));
    BOOST_TEST(backend._specs.at(id)._capacity_blocks == 100ULL * (1ULL << 30U) / 512);
    BOOST_TEST(!backend._specs.at(id)._provisioned);
    BOOST_TEST(backend._specs.at(id)._lineage == id);

    // gp2's IOPS follow its size.
    BOOST_TEST(element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=1000"), "iops") ==
               "3000");
    BOOST_TEST(element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=1"), "iops") ==
               "100");

    const auto io2 =
        ok("Action=CreateVolume&AvailabilityZoneId=use1-az2&Size=100&VolumeType=io2"
           "&Iops=20000&MultiAttachEnabled=true&KmsKeyId=alias/team");
    const auto io2_id = id_of(element(io2, "volumeId"));
    BOOST_TEST(backend._specs.at(io2_id)._provisioned);
    BOOST_TEST(backend._specs.at(io2_id)._multi_attach);
    BOOST_TEST(backend._specs.at(io2_id)._iops == 20000U);
    BOOST_TEST(element(io2, "availabilityZone") == "us-east-1b");
    BOOST_TEST(element(io2, "kmsKeyId") == "arn:aws:kms:us-east-1:111122223333:alias/team");
}

BOOST_FIXTURE_TEST_CASE(create_refuses_what_it_cannot_serve, fixture) {
    const std::string base = "Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10";
    BOOST_TEST(code(base + "&VolumeType=st1") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&VolumeType=magnetic") == "InvalidParameterValue");
    BOOST_TEST(code(base + "&SnapshotId=snap-0123456789abcdef0") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&OutpostArn=arn:aws:outposts:x") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&VolumeType=io1") == "MissingParameter");
    BOOST_TEST(code(base + "&VolumeType=io1&Iops=5000") == "InvalidParameterValue");  // > 50/GiB
    BOOST_TEST(code(base + "&MultiAttachEnabled=true") == "InvalidParameterCombination");
    BOOST_TEST(code(base + "&Iops=3000") == "InvalidParameterValue");  // gp2
    BOOST_TEST(code(base + "&VolumeType=gp3&Throughput=1001") == "InvalidParameterValue");
    BOOST_TEST(code(base + "&VolumeType=gp3&Iops=3000&Throughput=800") ==
               "InvalidParameterValue");  // > 0.25 MiB/s per IOPS
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=16385") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a") == "MissingParameter");
    BOOST_TEST(code("Action=CreateVolume&Size=10") == "MissingParameter");
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=eu-west-1a&Size=10") ==
               "InvalidParameterValue");
    BOOST_TEST(backend._specs.empty());

    // The master's refusal leaves a record in `error` and answers EC2's code.
    backend._next = ec2::volume_refusal::no_placement;
    BOOST_TEST(code(base) == "InsufficientVolumeCapacity");
    const auto all = ok("Action=DescribeVolumes");
    BOOST_TEST(count(all, "<item>") == 1U);
    BOOST_TEST(element(all, "status") == "error");
    // ...which can be deleted without asking the master.
    ok("Action=DeleteVolume&VolumeId=" + element(all, "volumeId"));
}

BOOST_FIXTURE_TEST_CASE(states_follow_the_master, fixture) {
    backend._slow = true;
    const auto id = make();
    const auto n = id_of(id);
    BOOST_TEST(element(ok("Action=DescribeVolumes&VolumeId.1=" + id), "status") == "creating");
    BOOST_TEST(element(ok("Action=DescribeVolumeStatus"), "status") == "insufficient-data");
    backend._conditions[n]._reported = 2;
    BOOST_TEST(element(ok("Action=DescribeVolumes&VolumeId.1=" + id), "status") == "available");
    BOOST_TEST(element(ok("Action=DescribeVolumeStatus"), "status") == "ok");
    backend._conditions[n]._attachments = 1;
    BOOST_TEST(element(ok("Action=DescribeVolumes&Filter.1.Name=status&Filter.1.Value.1=in-use"),
                       "volumeId") == id);
    backend._next = ec2::volume_refusal::attached;
    BOOST_TEST(code("Action=DeleteVolume&VolumeId=" + id) == "VolumeInUse");
    backend._conditions[n]._attachments = 0;
    backend._conditions[n]._in_sync = 1;
    BOOST_TEST(element(ok("Action=DescribeVolumeStatus"), "status") == "warning");
    backend._conditions[n]._in_sync = 2;

    ok("Action=DeleteVolume&VolumeId=" + id);
    BOOST_TEST(element(ok("Action=DescribeVolumes&VolumeId.1=" + id), "status") == "deleted");
    BOOST_TEST(count(ok("Action=DescribeVolumeStatus"), "<volumeId>") == 0U);
    BOOST_TEST(code("Action=DeleteVolume&VolumeId=" + id) == "InvalidVolume.NotFound");
    // An hour later the record is purged.
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    svc.purge(now + 2 * ec2::k_deleted_shown_ms);
    BOOST_TEST(code("Action=DescribeVolumes&VolumeId.1=" + id) == "InvalidVolume.NotFound");
    BOOST_TEST(code("Action=DescribeVolumes&VolumeId.1=vol-0123") == "InvalidVolumeID.Malformed");
}

BOOST_FIXTURE_TEST_CASE(enable_io_resumes_suspended_volumes, fixture) {
    const auto id = make();
    const auto n = id_of(id);
    ok("Action=EnableVolumeIO&VolumeId=" + id);
    BOOST_TEST(backend._enable_calls == 0);  // nothing was suspended
    backend._conditions[n]._io_suspended = true;
    auto status = ok("Action=DescribeVolumeStatus&VolumeId.1=" + id);
    BOOST_TEST(element(status, "status") == "impaired");
    BOOST_TEST(element(status, "code") == "enable-volume-io");
    BOOST_TEST(element(status, "eventType") == "potential-data-inconsistency");
    BOOST_TEST(element(ok("Action=DescribeVolumeStatus&Filter.1.Name=action.code"
                          "&Filter.1.Value.1=enable-volume-io"),
                       "volumeId") == id);
    backend._next = ec2::volume_refusal::no_candidate;
    BOOST_TEST(code("Action=EnableVolumeIO&VolumeId=" + id) == "IncorrectState");
    ok("Action=EnableVolumeIO&VolumeId=" + id);
    status = ok("Action=DescribeVolumeStatus&VolumeId.1=" + id);
    BOOST_TEST(element(status, "status") == "ok");
    BOOST_TEST(element(status, "code").empty());
    BOOST_TEST(element(status, "eventType") == "potential-data-inconsistency");

    ok("Action=ModifyVolumeAttribute&VolumeId=" + id + "&AutoEnableIO.Value=true");
    const auto attr =
        ok("Action=DescribeVolumeAttribute&VolumeId=" + id + "&Attribute=autoEnableIO");
    BOOST_TEST(element(attr, "value") == "true");
    BOOST_TEST(code("Action=DescribeVolumeAttribute&VolumeId=" + id + "&Attribute=size") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=ModifyVolumeAttribute&VolumeId=" + id) == "MissingParameter");
}

BOOST_FIXTURE_TEST_CASE(modifications_optimize_then_complete, fixture) {
    const auto id = make("&VolumeType=gp3");
    const auto n = id_of(id);
    BOOST_TEST(code("Action=ModifyVolume&VolumeId=" + id + "&Size=5") == "InvalidParameterValue");
    BOOST_TEST(code("Action=ModifyVolume&VolumeId=" + id + "&Size=10") == "InvalidParameterValue");
    BOOST_TEST(code("Action=DescribeVolumesModifications&VolumeId.1=" + id).empty());

    // gp3 -> io2 moves the volume to the provisioned class: optimizing until
    // the third replica is in sync.
    auto m = ok("Action=ModifyVolume&VolumeId=" + id + "&VolumeType=io2&Iops=4000&Size=20");
    BOOST_TEST(element(m, "modificationState") == "optimizing");
    BOOST_TEST(element(m, "originalVolumeType") == "gp3");
    BOOST_TEST(element(m, "targetVolumeType") == "io2");
    BOOST_TEST(element(m, "targetSize") == "20");
    BOOST_TEST(backend._specs.at(n)._provisioned);
    BOOST_TEST(backend._specs.at(n)._capacity_blocks == 20ULL * (1ULL << 30U) / 512);
    BOOST_TEST(code("Action=ModifyVolume&VolumeId=" + id + "&Size=30") ==
               "IncorrectModificationState");
    const auto v = ok("Action=DescribeVolumes&VolumeId.1=" + id);
    BOOST_TEST(element(v, "volumeType") == "io2");
    BOOST_TEST(element(v, "size") == "20");

    backend._conditions[n]._capacity_blocks = 20ULL * (1ULL << 30U) / 512;
    backend._conditions[n]._in_sync = 3;
    const auto d = ok("Action=DescribeVolumesModifications&VolumeId.1=" + id);
    BOOST_TEST(element(d, "modificationState") == "completed");
    BOOST_TEST(element(ok("Action=DescribeVolumesModifications&Filter.1.Name=modification-state"
                          "&Filter.1.Value.1=optimizing"),
                       "volumeId")
                   .empty());

    // Same type: an IOPS-only change keeps the volume's other values.
    backend._next = ec2::volume_refusal::busy;
    BOOST_TEST(code("Action=ModifyVolume&VolumeId=" + id + "&Iops=5000") ==
               "IncorrectModificationState");
    m = ok("Action=ModifyVolume&VolumeId=" + id + "&Iops=5000");
    BOOST_TEST(element(m, "targetIops") == "5000");
    BOOST_TEST(element(m, "targetSize") == "20");
    BOOST_TEST(element(m, "originalIops") == "4000");
}

BOOST_FIXTURE_TEST_CASE(volumes_stay_in_their_account, fixture) {
    const auto mine = make();
    auth.who.account = "444455556666";
    BOOST_TEST(count(ok("Action=DescribeVolumes"), "<item>") == 0U);
    BOOST_TEST(code("Action=DescribeVolumes&VolumeId.1=" + mine) == "InvalidVolume.NotFound");
    BOOST_TEST(code("Action=DeleteVolume&VolumeId=" + mine) == "InvalidVolume.NotFound");
    BOOST_TEST(code("Action=ModifyVolumeAttribute&VolumeId=" + mine + "&AutoEnableIO.Value=true") ==
               "InvalidVolume.NotFound");
    auth.who.account = "111122223333";
    for (int i = 0; i < 6; ++i) {
        make();
    }
    const auto page = ok("Action=DescribeVolumes&MaxResults=5");
    BOOST_TEST(count(page, "<item>") == 5U);
    const auto token = element(page, "nextToken");
    BOOST_TEST(!token.empty());
    BOOST_TEST(count(ok("Action=DescribeVolumes&MaxResults=5&NextToken=" + token), "<item>") == 2U);
}

BOOST_FIXTURE_TEST_CASE(client_token_creates_once, fixture) {
    const std::string req =
        "Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10&ClientToken=t1";
    const auto a = element(ok(req), "volumeId");
    BOOST_TEST(element(ok(req), "volumeId") == a);
    BOOST_TEST(backend._specs.size() == 1U);
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=11&ClientToken=t1") ==
               "IdempotentParameterMismatch");
}

BOOST_AUTO_TEST_CASE(record_group_round_trips) {
    ec2::volume_record_state_machine sm;
    ec2::volume_record v;
    v._id = 7;
    v._account = "111122223333";
    v._zone = "us-east-1a";
    v._type = ec2::volume_type::io2;
    v._size_gib = 10;
    v._iops = 500;
    v._kms_key = "arn:aws:kms:us-east-1:111122223333:alias/aws/ebs";
    v._lineage = 7;
    v._tags = {{"a", "b"}};
    const auto st = [&](const ec2::volume_record_command& c, std::uint64_t i) {
        return std::to_integer<int>(sm.apply(ec2::encode_command(c), i).front());
    };
    BOOST_TEST(st(ec2::put_volume_command{v}, 1) == 0);
    BOOST_TEST(st(ec2::put_volume_command{v}, 2) == 2);  // retried create
    ec2::volume_modification m;
    m._target_type = ec2::volume_type::io2;
    m._target_size = 20;
    m._target_iops = 1000;
    BOOST_TEST(st(ec2::modify_volume_record_command{v._account, 7, m}, 3) == 0);
    BOOST_TEST(st(ec2::modify_volume_record_command{v._account, 7, m}, 4) == 0);
    BOOST_TEST(sm.find(v._account, 7)->_modifications.size() == 1U);
    BOOST_TEST(st(ec2::set_auto_enable_io_command{"444455556666", 7, true}, 5) == 1);
    BOOST_TEST(st(ec2::delete_volume_record_command{v._account, 7, 1000}, 6) == 0);
    BOOST_TEST(std::to_integer<int>(sm.apply({std::byte{9}}, 7).front()) == 3);

    ec2::volume_record_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 7);
    BOOST_TEST((copy.volumes() == sm.volumes()));
    BOOST_TEST(copy.find(v._account, 7)->_size_gib == 20U);
    BOOST_TEST(copy.find(v._account, 7)->_deleted_ms == 1000);

    BOOST_TEST(st(ec2::purge_volumes_command{1000 + ec2::k_deleted_shown_ms + 1}, 8) == 0);
    BOOST_TEST(sm.volumes().empty());
}
