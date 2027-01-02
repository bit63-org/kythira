// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// CreateSnapshots and CreateImage (`.kiro/specs/ec2-compatible-api/`
// task 13, Requirements 8.2 and 9.2) over the volume, snapshot and image
// services and instance records in process:
//
// - CreateSnapshots takes every attached network volume in one cut,
//   leaving out the root or named data volumes, and copies volume tags;
// - CreateImage snapshots the volumes in one cut and registers a pending
//   image that becomes available once they complete, with NoDevice
//   leaving a data volume out;
// - the refusals: unknown or terminated instances, instance-store roots,
//   mappings that change a volume, taken and malformed names.

#define BOOST_TEST_MODULE ec2_instance_images_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_images.hpp>
#include <kythira/ec2/ec2_instance_images.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_snapshots.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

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

    // Snapshots: queued pending; a test moves them on.
    std::map<std::uint64_t, ec2::snapshot_condition> _snapshots;
    std::vector<std::vector<ec2::snapshot_spec>> _cuts;
    ec2::volume_refusal _next_snapshot = ec2::volume_refusal::none;
    ec2::volume_refusal _next_delete = ec2::volume_refusal::none;

    auto create_snapshots(std::span<const ec2::snapshot_spec> specs)
        -> ec2::volume_refusal override {
        if (const auto r = std::exchange(_next_snapshot, ec2::volume_refusal::none);
            r != ec2::volume_refusal::none) {
            return r;
        }
        _cuts.emplace_back(specs.begin(), specs.end());
        for (const auto& s : specs) {
            if (!_specs.contains(s._volume)) {
                return ec2::volume_refusal::unknown;
            }
            _snapshots[s._id] = {._state = ec2::snapshot_state::pending,
                                 ._volume = s._volume,
                                 ._lineage = _specs.at(s._volume)._lineage};
        }
        return ec2::volume_refusal::none;
    }
    auto delete_snapshot(std::uint64_t id) -> ec2::volume_refusal override {
        if (const auto r = std::exchange(_next_delete, ec2::volume_refusal::none);
            r != ec2::volume_refusal::none) {
            return r;
        }
        const auto it = _snapshots.find(id);
        if (it == _snapshots.end()) {
            return ec2::volume_refusal::unknown_snapshot;
        }
        it->second._state = ec2::snapshot_state::deleting;
        return ec2::volume_refusal::none;
    }
    [[nodiscard]] auto snapshot_condition(std::uint64_t id) const
        -> std::optional<ec2::snapshot_condition> override {
        const auto it = _snapshots.find(id);
        return it == _snapshots.end() ? std::nullopt : std::optional{it->second};
    }
    auto complete(std::uint64_t id) -> void {
        _snapshots.at(id)._state = ec2::snapshot_state::completed;
    }
    /// The sweep: deleting snapshots go.
    auto sweep() -> void {
        std::erase_if(_snapshots, [](const auto& kv) {
            return kv.second._state == ec2::snapshot_state::deleting;
        });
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

constexpr std::string_view k_account = "111122223333";

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::region_config region{"us-east-1",
                              "ec2.us-east-1.amazonaws.com",
                              {{"us-east-1a", "use1-az1"}, {"us-east-1b", "use1-az2"}}};
    ec2::local_network_store catalog;
    ec2::local_volume_record_store records;
    fake_backend backend;
    fake_kms kms;
    ec2::lineage_keys keys{records, kms};
    ec2::volume_service volumes{
        catalog, records, backend, keys, region, sealer(), [](const ec2::call_context& c) {
            return "arn:aws:kms:us-east-1:" + c._principal.account + ":alias/aws/ebs";
        }};
    ec2::snapshot_service snaps{catalog, records, backend, region, sealer()};
    ec2::local_image_store image_records;
    ec2::image_service images{catalog, image_records, records, backend, nullptr, sealer()};
    ec2::local_instance_store instances;
    ec2::instance_image_service svc{instances, snaps, images};

    fixture() {
        volumes.register_with(fe);
        snaps.register_with(fe);
        images.register_with(fe);
        svc.register_with(fe);
        snaps.set_in_use([this](std::string_view account, std::uint64_t id) {
            return images.in_use(account, id);
        });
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
        return element(call(std::move(body))._body, "Code");
    }
    auto volume(int size, std::string extra = {}) -> std::uint64_t {
        const auto text = element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=" +
                                     std::to_string(size) + extra),
                                  "volumeId");
        return ec2::parse_id(ec2::id_kind::volume, text).value();
    }

    /// A running instance with these devices (name, volume; the first is
    /// the root), network volumes unless `local_root`.
    auto instance(std::uint64_t id, const std::vector<std::pair<std::string, std::uint64_t>>& ds,
                  bool local_root = false) -> std::string {
        ec2::instance_record v;
        v._id = id;
        v._account = std::string(k_account);
        v._reservation = id;
        v._type = "k1.small";
        v._vcpus = 1;
        v._memory_mib = 1024;
        v._architecture = "arm64";
        v._zone = "us-east-1a";
        v._server = 11;
        v._root_device = ds.front().first;
        for (std::size_t i = 0; i < ds.size(); ++i) {
            v._devices.push_back(ec2::instance_device{._name = ds[i].first,
                                                      ._backing = i == 0 && local_root
                                                                      ? ec2::device_backing::local
                                                                      : ec2::device_backing::ebs,
                                                      ._volume_id = ds[i].second,
                                                      ._size_gib = 8,
                                                      ._delete_on_termination = i == 0,
                                                      ._attachment_id = id});
        }
        BOOST_REQUIRE(
            (instances.submit(ec2::put_instances_command{{v}}) == ec2::instance_status::ok));
        BOOST_REQUIRE((instances.submit(ec2::transition_instance_command{
                           ._account = std::string(k_account),
                           ._id = id,
                           ._from = ec2::phases(ec2::instance_phase::pending),
                           ._to = ec2::instance_phase::running}) == ec2::instance_status::ok));
        return ec2::render_id(ec2::id_kind::instance, id);
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(create_snapshots_cuts_every_volume_at_once, fixture) {
    const auto root = volume(8);
    const auto data = volume(20,
                             "&TagSpecification.1.ResourceType=volume"
                             "&TagSpecification.1.Tag.1.Key=team"
                             "&TagSpecification.1.Tag.1.Value=db");
    const auto extra = volume(5);
    const auto id = instance(0x10, {{"/dev/xvda", root}, {"/dev/sdf", data}, {"/dev/sdg", extra}});
    const auto r = ok("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                      "&Description=nightly&CopyTagsFromSource=volume"
                      "&TagSpecification.1.ResourceType=snapshot"
                      "&TagSpecification.1.Tag.1.Key=when&TagSpecification.1.Tag.1.Value=now");
    BOOST_TEST(count(r, "<snapshotId>") == 3U);
    BOOST_TEST(backend._cuts.size() == 1U);  // one cut for all three
    BOOST_TEST(backend._cuts.front().size() == 3U);
    BOOST_TEST(element(r, "state") == "pending");
    BOOST_TEST(element(r, "description") == "nightly");
    BOOST_TEST(count(r, "<key>team</key>") == 1U);  // copied from the data volume
    BOOST_TEST(count(r, "<key>when</key>") == 3U);

    const auto some = ok("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                         "&InstanceSpecification.ExcludeBootVolume=true"
                         "&InstanceSpecification.ExcludeDataVolumeId.1=" +
                         ec2::render_id(ec2::id_kind::volume, extra));
    BOOST_TEST(count(some, "<snapshotId>") == 1U);
    BOOST_TEST(element(some, "volumeId") == ec2::render_id(ec2::id_kind::volume, data));
    BOOST_TEST(backend._cuts.size() == 2U);
    // The snapshots are ordinary ones.
    const auto sid = element(some, "snapshotId");
    BOOST_TEST(element(ok("Action=DescribeSnapshots&SnapshotId.1=" + sid), "volumeId") ==
               ec2::render_id(ec2::id_kind::volume, data));
}

BOOST_FIXTURE_TEST_CASE(create_snapshots_refusals, fixture) {
    const auto root = volume(8);
    const auto id = instance(0x10, {{"/dev/xvda", root}});
    BOOST_TEST(code("Action=CreateSnapshots") == "MissingParameter");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=i-bad") ==
               "InvalidInstanceID.Malformed");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" +
                    ec2::render_id(ec2::id_kind::instance, 0x99)) == "InvalidInstanceID.NotFound");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                    "&InstanceSpecification.ExcludeBootVolume=true") == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                    "&InstanceSpecification.ExcludeDataVolumeId.1=" +
                    ec2::render_id(ec2::id_kind::volume, root)) == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                    "&OutpostArn=x") == "UnsupportedOperation");
    BOOST_TEST(code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id +
                    "&CopyTagsFromSource=image") == "InvalidParameterValue");
    backend._next_snapshot = ec2::volume_refusal::snapshot_busy;
    BOOST_TEST(!code("Action=CreateSnapshots&InstanceSpecification.InstanceId=" + id).empty());
    BOOST_TEST(backend._cuts.empty());
}

BOOST_FIXTURE_TEST_CASE(create_image_registers_a_pending_image, fixture) {
    const auto root = volume(8);
    const auto data = volume(20);
    const auto scratch = volume(5);
    const auto id =
        instance(0x10, {{"/dev/xvda", root}, {"/dev/sdf", data}, {"/dev/sdg", scratch}});
    const auto r = ok("Action=CreateImage&InstanceId=" + id +
                      "&Name=web-1&Description=web&NoReboot=true"
                      "&BlockDeviceMapping.1.DeviceName=/dev/sdg&BlockDeviceMapping.1.NoDevice="
                      "&TagSpecification.1.ResourceType=image"
                      "&TagSpecification.1.Tag.1.Key=role&TagSpecification.1.Tag.1.Value=web"
                      "&TagSpecification.2.ResourceType=snapshot"
                      "&TagSpecification.2.Tag.1.Key=of&TagSpecification.2.Tag.1.Value=web-1");
    const auto image = element(r, "imageId");
    BOOST_REQUIRE(!image.empty());
    BOOST_TEST(backend._cuts.size() == 1U);
    BOOST_TEST(backend._cuts.front().size() == 2U);  // /dev/sdg left out
    auto d = ok("Action=DescribeImages&ImageId.1=" + image);
    BOOST_TEST(element(d, "imageState") == "pending");
    BOOST_TEST(element(d, "name") == "web-1");
    BOOST_TEST(element(d, "architecture") == "arm64");
    BOOST_TEST(element(d, "rootDeviceName") == "/dev/xvda");
    BOOST_TEST(count(d, "<deviceName>") == 2U);
    BOOST_TEST(count(d, "<key>role</key>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&Filter.1.Name=state&Filter.1.Value.1=pending"),
                     image) == 1U);
    for (const auto& c : backend._cuts.front()) {
        backend.complete(c._id);
    }
    d = ok("Action=DescribeImages&ImageId.1=" + image);
    BOOST_TEST(element(d, "imageState") == "available");
    // Its snapshots are in use by it.
    const auto first = ec2::render_id(ec2::id_kind::snapshot, backend._cuts.front().front()._id);
    BOOST_TEST(code("Action=DeleteSnapshot&SnapshotId=" + first) == "InvalidSnapshot.InUse");
    const auto s = ok("Action=DescribeSnapshots&SnapshotId.1=" + first);
    BOOST_TEST(count(s, "<key>of</key>") == 1U);
    // A failed snapshot fails the image.
    const auto again =
        element(ok("Action=CreateImage&InstanceId=" + id + "&Name=web-2"), "imageId");
    backend._snapshots[backend._cuts.back().front()._id]._state = ec2::snapshot_state::failed;
    BOOST_TEST(element(ok("Action=DescribeImages&ImageId.1=" + again), "imageState") == "failed");
}

BOOST_FIXTURE_TEST_CASE(create_image_refusals, fixture) {
    const auto root = volume(8);
    const auto id = instance(0x10, {{"/dev/xvda", root}, {"/dev/sdf", volume(5)}});
    const auto local = instance(0x11, {{"/dev/xvda", 0x5151}}, true);
    BOOST_TEST(code("Action=CreateImage&Name=web-1") == "MissingParameter");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id) == "MissingParameter");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id + "&Name=x") ==
               "InvalidAMIName.Malformed");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + local + "&Name=web-1") ==
               "UnsupportedOperation");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id +
                    "&Name=web-1&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.NoDevice=") == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id +
                    "&Name=web-1&BlockDeviceMapping.1.DeviceName=/dev/sdf"
                    "&BlockDeviceMapping.1.Ebs.VolumeSize=50") == "UnsupportedOperation");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id + "&Name=web-1&SnapshotLocation=local") ==
               "UnsupportedOperation");
    BOOST_TEST(backend._cuts.empty());
    ok("Action=CreateImage&InstanceId=" + id + "&Name=web-1");
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id + "&Name=web-1") ==
               "InvalidAMIName.Duplicate");
    BOOST_TEST(backend._cuts.size() == 1U);  // the duplicate took no snapshots
    // Stopping: neither running nor stopped.
    BOOST_REQUIRE((instances.submit(ec2::transition_instance_command{
                       ._account = std::string(k_account),
                       ._id = 0x10,
                       ._from = ec2::phases(ec2::instance_phase::running),
                       ._to = ec2::instance_phase::stopping}) == ec2::instance_status::ok));
    BOOST_TEST(code("Action=CreateImage&InstanceId=" + id + "&Name=web-3") ==
               "IncorrectInstanceState");
}
