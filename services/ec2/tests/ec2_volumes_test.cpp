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
#include <functional>
#include <span>
#include <vector>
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
                              ._serving = true};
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

/// KMS as maps: ciphertexts name their key, so a test can see which key
/// sealed what; the recipient frame is the inner blob, the recipient and
/// the AAD side by side.
struct fake_kms final : ec2::kms_client {
    std::map<std::string, bool, std::less<>> _keys;  ///< ARN -> enabled
    std::map<std::string, std::uint32_t, std::less<>> _scheduled;
    std::map<std::string, std::string, std::less<>> _grants;  ///< grant -> key
    std::vector<std::string> _calls;
    int _created = 0;
    bool _down = false;

    static auto bytes(std::string_view s) -> ec2::kms_bytes {
        ec2::kms_bytes b;
        for (const char c : s) {
            b.push_back(static_cast<std::byte>(c));
        }
        return b;
    }
    static auto text(std::span<const std::byte> b) -> std::string {
        std::string s;
        for (const auto c : b) {
            s.push_back(static_cast<char>(c));
        }
        return s;
    }
    static auto ctx_text(const ec2::kms_context& c) -> std::string {
        std::string s;
        for (const auto& [k, v] : c) {
            s += k + "=" + v + ";";
        }
        return s;
    }
    template<class T> auto check(std::string_view key) -> std::optional<ec2::kms_result<T>> {
        if (_down) {
            return ec2::kms_result<T>{ec2::kms_failure::unavailable};
        }
        const auto it = _keys.find(key);
        if (it == _keys.end()) {
            return ec2::kms_result<T>{ec2::kms_failure::not_found};
        }
        if (!it->second || _scheduled.contains(key)) {
            return ec2::kms_result<T>{ec2::kms_failure::disabled};
        }
        return std::nullopt;
    }

    auto create_key(std::string_view description) -> ec2::kms_result<std::string> override {
        _calls.emplace_back("CreateKey " + std::string(description));
        if (_down) {
            return ec2::kms_failure::unavailable;
        }
        auto arn = "arn:aws:kms:us-east-1:000000000000:key/lineage-" + std::to_string(++_created);
        _keys[arn] = true;
        return arn;
    }
    auto generate_data_key_without_plaintext(std::string_view key, const ec2::kms_context& c)
        -> ec2::kms_result<ec2::kms_bytes> override {
        if (auto e = check<ec2::kms_bytes>(key)) {
            return *e;
        }
        return bytes("W[" + std::string(key) + "|" + ctx_text(c) + "]");
    }
    auto create_grant(std::string_view key, const kythira::aws_auth::principal_context& caller,
                      const ec2::kms_context&) -> ec2::kms_result<std::string> override {
        if (auto e = check<std::string>(key)) {
            return *e;
        }
        // The grant is the caller's, never the account's root.
        if (caller.account != "111122223333" || caller.arn.empty() ||
            caller.type == kythira::aws_auth::principal_type::root) {
            return ec2::kms_failure::access_denied;
        }
        auto id = "grant-" + std::to_string(_grants.size() + 1);
        _grants[id] = std::string(key);
        return id;
    }
    auto encrypt(std::string_view key, std::span<const std::byte> plain, const ec2::kms_context&)
        -> ec2::kms_result<ec2::kms_bytes> override {
        if (auto e = check<ec2::kms_bytes>(key)) {
            return *e;
        }
        return bytes("E[" + std::string(key) + "|" + text(plain) + "]");
    }
    auto decrypt(std::string_view key, std::span<const std::byte> cipher, const ec2::kms_context&)
        -> ec2::kms_result<ec2::kms_bytes> override {
        if (auto e = check<ec2::kms_bytes>(key)) {
            return *e;
        }
        const auto t = text(cipher);
        const auto prefix = "E[" + std::string(key) + "|";
        if (!t.starts_with(prefix)) {
            return ec2::kms_failure::access_denied;
        }
        return bytes(t.substr(prefix.size(), t.size() - prefix.size() - 1));
    }
    auto decrypt_for_recipient(std::string_view key, std::span<const std::byte> cipher,
                               const ec2::kms_context&, std::span<const std::byte> recipient,
                               std::span<const std::byte> aad)
        -> ec2::kms_result<ec2::kms_bytes> override {
        if (auto e = check<ec2::kms_bytes>(key)) {
            return *e;
        }
        if (!text(cipher).starts_with("W[" + std::string(key) + "|")) {
            return ec2::kms_failure::access_denied;
        }
        return bytes("H[" + text(recipient) + "|" + text(aad) + "|" + text(cipher) + "]");
    }
    auto retire_grant(std::string_view, std::string_view grant) -> ec2::kms_result<bool> override {
        if (_down) {
            return ec2::kms_failure::unavailable;
        }
        _grants.erase(std::string(grant));
        return true;
    }
    auto schedule_key_deletion(std::string_view key, std::uint32_t days)
        -> ec2::kms_result<bool> override {
        if (_down) {
            return ec2::kms_failure::unavailable;
        }
        _scheduled[std::string(key)] = days;
        return true;
    }
};

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_network_store catalog;
    ec2::local_volume_record_store records;
    fake_backend backend;
    fake_kms kms;
    ec2::lineage_keys keys{records, kms};
    ec2::volume_service svc{
        catalog,
        records,
        backend,
        keys,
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

    kms._keys["arn:aws:kms:us-east-1:111122223333:alias/team"] = true;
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
    BOOST_TEST(code(base + "&SnapshotId=snap-0123456789abcdef0") == "InvalidSnapshot.NotFound");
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
    // A fast snapshot restore stays creating until it is hydrated (khold).
    backend._conditions[n]._creating = true;
    BOOST_TEST(element(ok("Action=DescribeVolumes&VolumeId.1=" + id), "status") == "creating");
    backend._conditions[n]._creating = false;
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

BOOST_FIXTURE_TEST_CASE(each_lineage_gets_its_own_key, fixture) {
    const auto a = id_of(make());
    const auto b = id_of(make());
    BOOST_TEST(kms._created == 2);
    const auto la = records.lineage("111122223333", a).value();
    BOOST_TEST((la._state == ec2::lineage_state::ready));
    BOOST_TEST(la._tenant_key.empty());  // the AWS managed key: no tenant layer
    BOOST_TEST(la._grant.empty());
    BOOST_TEST(fake_kms::text(la._wrapped).starts_with("W[" + la._key + "|"));
    BOOST_TEST(fake_kms::text(la._wrapped).find("kythira:ec2:lineage=" + std::to_string(a)) !=
               std::string::npos);
    BOOST_TEST(records.lineage("111122223333", b)->_key != la._key);
    BOOST_TEST(kms._calls.front() == "CreateKey kythira ec2 volume lineage " + std::to_string(a));

    // The VolumeKey leaves KMS sealed to the recipient with the AAD.
    const auto recipient = fake_kms::bytes("helm-x25519");
    const auto aad = fake_kms::bytes("server|volume|attachment|gen");
    const auto frame = keys.volume_key("111122223333", a, recipient, aad);
    BOOST_REQUIRE(frame.index() == 0U);
    BOOST_TEST(fake_kms::text(std::get<0>(frame)) ==
               "H[helm-x25519|server|volume|attachment|gen|" + fake_kms::text(la._wrapped) + "]");

    // The last volume of a lineage gone: its key is scheduled for deletion
    // with the shortest window.
    ok("Action=DeleteVolume&VolumeId=" + ec2::render_id(ec2::id_kind::volume, a));
    BOOST_TEST(kms._scheduled.at(la._key) == 7U);
    BOOST_TEST((records.lineage("111122223333", a)->_state == ec2::lineage_state::retired));
    BOOST_TEST(records.lineage("111122223333", a)->_wrapped.empty());
    BOOST_TEST(keys.volume_key("111122223333", a, recipient, aad).index() == 1U);
    BOOST_TEST(!kms._scheduled.contains(records.lineage("111122223333", b)->_key));
}

BOOST_FIXTURE_TEST_CASE(tenant_keys_wrap_the_data_key_through_a_grant, fixture) {
    const std::string tenant = "arn:aws:kms:us-east-1:111122223333:key/tenant";
    kms._keys[tenant] = true;
    const auto id = id_of(make("&KmsKeyId=" + tenant));
    const auto l = records.lineage("111122223333", id).value();
    BOOST_TEST(l._tenant_key == tenant);
    BOOST_TEST(kms._grants.at(l._grant) == tenant);
    // Only W' is kept: the inner blob under the tenant key.
    BOOST_TEST(fake_kms::text(l._wrapped).starts_with("E[" + tenant + "|W[" + l._key));

    const auto recipient = fake_kms::bytes("helm");
    const auto aad = fake_kms::bytes("aad");
    BOOST_TEST(keys.volume_key("111122223333", id, recipient, aad).index() == 0U);
    // Disabling the tenant key stops every later attach of the lineage.
    kms._keys[tenant] = false;
    const auto refused = keys.volume_key("111122223333", id, recipient, aad);
    BOOST_REQUIRE(refused.index() == 1U);
    BOOST_TEST(std::get<1>(refused).code == "InvalidKMSKey.InvalidState");
    // ...and every create under it.
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10&KmsKeyId=" + tenant) ==
               "InvalidKMSKey.InvalidState");
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10&KmsKeyId="
                    "arn:aws:kms:us-east-1:111122223333:key/missing") ==
               "InvalidKMSKey.InvalidState");
    BOOST_TEST(backend._specs.size() == 1U);  // the master was never asked

    // Deleting retires the grant before the lineage key.
    ok("Action=DeleteVolume&VolumeId=" + ec2::render_id(ec2::id_kind::volume, id));
    BOOST_TEST(kms._grants.empty());
    BOOST_TEST(kms._scheduled.contains(l._key));
    BOOST_TEST(!kms._scheduled.contains(tenant));
}

BOOST_FIXTURE_TEST_CASE(kms_outages_are_retried, fixture) {
    kms._down = true;
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10") == "InternalError");
    BOOST_TEST(backend._specs.empty());
    kms._down = false;
    const auto id = id_of(make());
    const auto l = records.lineage("111122223333", id).value();

    kms._down = true;
    ok("Action=DeleteVolume&VolumeId=" + ec2::render_id(ec2::id_kind::volume, id));
    BOOST_TEST((records.lineage("111122223333", id)->_state == ec2::lineage_state::retiring));
    BOOST_TEST(kms._scheduled.empty());
    kms._down = false;
    svc.purge(0);  // the sweep finishes it
    BOOST_TEST(kms._scheduled.contains(l._key));
    BOOST_TEST((records.lineage("111122223333", id)->_state == ec2::lineage_state::retired));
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

    ec2::lineage_record l;
    l._id = 7;
    l._account = v._account;
    l._tenant_key = "arn:aws:kms:us-east-1:111122223333:key/t";
    BOOST_TEST(st(ec2::put_lineage_command{l}, 8) == 0);
    BOOST_TEST(st(ec2::put_lineage_command{l}, 9) == 2);
    BOOST_TEST(st(ec2::lineage_state_command{v._account, 7, ec2::lineage_state::retired}, 10) ==
               4);  // retired before retiring
    BOOST_TEST(st(ec2::lineage_ready_command{v._account, 7, "arn:k", {std::byte{1}}, "g"}, 11) ==
               0);
    BOOST_TEST(st(ec2::lineage_ready_command{v._account, 7, "arn:k", {std::byte{1}}, "g"}, 12) ==
               2);
    BOOST_TEST(st(ec2::lineage_state_command{v._account, 7, ec2::lineage_state::retiring}, 13) ==
               0);
    BOOST_TEST(st(ec2::lineage_ready_command{v._account, 7, "arn:k", {std::byte{1}}, "g"}, 14) ==
               4);  // ready after retiring
    ec2::volume_record_state_machine with_lineage;
    with_lineage.restore_from_snapshot(sm.get_state(), 14);
    BOOST_TEST((with_lineage.lineages().all() == sm.lineages().all()));
    BOOST_TEST(with_lineage.lineages().find(v._account, 7)->_grant == "g");

    // Every older version still restores: v1 (volumes only), v2 (and
    // lineages, volumes without a source), v3 (and snapshots, volumes with
    // their source). `copy` has one volume and nothing else, so v4 ends
    // with that volume's source (snapshot 8 bytes, volume 8, fast 1, rate
    // 4) and the empty lineage, snapshot and fast restore tables' counts
    // (4 each).
    const auto v4 = copy.get_state();
    std::vector<std::byte> v1(v4.begin(), v4.end() - 33);
    v1.front() = std::byte{1};
    ec2::volume_record_state_machine old;
    old.restore_from_snapshot(v1, 7);
    BOOST_TEST((old.volumes() == copy.volumes()));
    auto v2 = v1;
    v2.front() = std::byte{2};
    v2.insert(v2.end(), v4.end() - 12, v4.end() - 8);
    ec2::volume_record_state_machine older;
    older.restore_from_snapshot(v2, 7);
    BOOST_TEST((older.volumes() == copy.volumes()));
    std::vector<std::byte> v3(v4.begin(), v4.end() - 4);
    v3.front() = std::byte{3};
    ec2::volume_record_state_machine v3_restored;
    v3_restored.restore_from_snapshot(v3, 7);
    BOOST_TEST((v3_restored.volumes() == copy.volumes()));

    BOOST_TEST(st(ec2::purge_volumes_command{1000 + ec2::k_deleted_shown_ms + 1}, 15) == 0);
    BOOST_TEST(sm.volumes().empty());
}

BOOST_FIXTURE_TEST_CASE(attachments_come_from_the_instance_records, fixture) {
    const auto id = make();
    const auto other = make();
    BOOST_TEST(element(ok("Action=DescribeVolumes&VolumeId.1=" + id), "attachmentSet").empty());
    svc.set_attachments([&](std::string_view account, std::uint64_t v) {
        std::vector<ec2::volume_attachment_view> out;
        if (account == "111122223333" && v == id_of(id)) {
            out.push_back({._instance = "i-0000000000000000a",
                           ._device = "/dev/sdf",
                           ._status = "attached",
                           ._attached_ms = 1000,
                           ._delete_on_termination = false});
        }
        return out;
    });
    const auto d = ok("Action=DescribeVolumes&VolumeId.1=" + id);
    const auto set = element(d, "attachmentSet");
    BOOST_TEST(element(set, "instanceId") == "i-0000000000000000a");
    BOOST_TEST(element(set, "device") == "/dev/sdf");
    BOOST_TEST(element(set, "status") == "attached");
    BOOST_TEST(element(set, "volumeId") == id);
    BOOST_TEST(element(set, "deleteOnTermination") == "false");
    const auto f =
        ok("Action=DescribeVolumes&Filter.1.Name=attachment.instance-id"
           "&Filter.1.Value.1=i-0000000000000000a");
    BOOST_TEST(f.find(id) != std::string::npos);
    BOOST_TEST(f.find(other) == std::string::npos);
    const auto g =
        ok("Action=DescribeVolumes&Filter.1.Name=attachment.status"
           "&Filter.1.Value.1=attached");
    BOOST_TEST(g.find(other) == std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(launches_create_and_delete_through_the_service, fixture) {
    ec2::call_context ctx;
    ctx._principal.account = "111122223333";
    ctx._region = "us-east-1";
    ctx._partition = "aws";
    ctx._operation = "RunInstances";
    const auto made = svc.create_for_instance(
        ctx, kythira::aws_ec2::params({{"AvailabilityZone", "us-east-1a"},
                                       {"Size", "12"},
                                       {"VolumeType", "gp3"},
                                       {"TagSpecification.1.ResourceType", "volume"},
                                       {"TagSpecification.1.Tag.1.Key", "team"},
                                       {"TagSpecification.1.Tag.1.Value", "db"}}));
    BOOST_REQUIRE(made.has_value());
    BOOST_TEST(made->_size_gib == 12U);
    BOOST_TEST(backend._specs.contains(made->_id));
    BOOST_TEST(svc.live_volume("111122223333", made->_id).has_value());
    BOOST_TEST(!svc.live_volume("444455556666", made->_id).has_value());
    const auto id = ec2::render_id(ec2::id_kind::volume, made->_id);
    const auto d = ok("Action=DescribeVolumes&VolumeId.1=" + id);
    BOOST_TEST(element(d, "value") == "db");
    // CreateVolume's rules apply.
    const auto bad = svc.create_for_instance(
        ctx, kythira::aws_ec2::params({{"AvailabilityZone", "us-east-1a"}}));
    BOOST_TEST(!bad.has_value());
    // Attached: the backend refuses, the call says to try again.
    backend._next = ec2::volume_refusal::attached;
    BOOST_TEST(!svc.delete_for_instance("111122223333", made->_id));
    BOOST_TEST(svc.delete_for_instance("111122223333", made->_id));
    BOOST_TEST(!svc.live_volume("111122223333", made->_id).has_value());
    BOOST_TEST(svc.delete_for_instance("111122223333", made->_id));  // gone: done
    BOOST_TEST(svc.delete_for_instance("111122223333", 0x424242));   // never was
}
