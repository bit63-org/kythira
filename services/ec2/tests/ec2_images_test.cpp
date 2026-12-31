// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The AMI operations (`.kiro/specs/ec2-compatible-api/` task 12,
// Requirements 8.1, 8.3 and 8.4) over the image group and a fake volume
// backend: RegisterImage from a snapshot or an ImageLocation manifest,
// DescribeImages' visibility, owners, executable users and filters, launch
// permissions, the other attributes, DeregisterImage, snapshots kept while
// an image names them, and the group's codec.

#define BOOST_TEST_MODULE ec2_images_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_images.hpp>
#include <kythira/ec2/ec2_snapshots.hpp>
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

    ec2::snapshot_service snaps{
        catalog, records, backend,
        ec2::region_config{"us-east-1",
                           "ec2.us-east-1.amazonaws.com",
                           {{"us-east-1a", "use1-az1"}, {"us-east-1b", "use1-az2"}}},
        sealer()};
    ec2::local_image_store image_records;
    struct fake_manifests final : ec2::image_manifests {
        std::map<std::string, ec2::image_manifest_ref, std::less<>> _objects;
        auto read(std::string_view bucket, std::string_view key) -> found override {
            const auto it = _objects.find(std::string(bucket) + "/" + std::string(key));
            if (it == _objects.end()) {
                return {._manifest = std::nullopt, ._error = "no such object"};
            }
            return {._manifest = it->second, ._error = {}};
        }
    } manifests;
    ec2::image_service images{catalog, image_records, records, backend, &manifests, sealer()};

    fixture() {
        svc.register_with(fe);
        snaps.register_with(fe);
        images.register_with(fe);
        snaps.set_in_use([this](std::string_view account, std::uint64_t id) {
            return images.in_use(account, id);
        });
    }

    /// A completed snapshot of a new 8 GiB volume.
    auto root_snapshot() -> std::string {
        const auto vol =
            element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=8"), "volumeId");
        const auto id = snap(vol);
        backend.complete(sid(id));
        return id;
    }
    auto register_from(const std::string& snapshot, const std::string& name, std::string extra = {})
        -> std::string {
        return element(ok("Action=RegisterImage&Name=" + name +
                          "&RootDeviceName=/dev/xvda&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                          "&BlockDeviceMapping.1.Ebs.SnapshotId=" +
                          snapshot + extra),
                       "imageId");
    }
    auto as(const std::string& account) -> void {
        auth.who.account = account;
        auth.who.arn = "arn:aws:iam::" + account + ":user/u";
    }

    auto snap(const std::string& volume, std::string extra = {}) -> std::string {
        return element(ok("Action=CreateSnapshot&VolumeId=" + volume + extra), "snapshotId");
    }
    auto sid(const std::string& text) -> std::uint64_t {
        return ec2::parse_id(ec2::id_kind::snapshot, text).value();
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
    auto make(std::string extra = {}) -> std::string {
        return element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10" + extra),
                       "volumeId");
    }
    auto id_of(const std::string& text) -> std::uint64_t {
        return ec2::parse_id(ec2::id_kind::volume, text).value();
    }
};

}  // namespace

BOOST_FIXTURE_TEST_CASE(register_from_a_snapshot, fixture) {
    const auto s = root_snapshot();
    const auto id = register_from(
        s, "web-1",
        "&Description=web&Architecture=arm64&BootMode=uefi&TpmSupport=v2.0"
        "&ImdsSupport=v2.0&BlockDeviceMapping.1.Ebs.VolumeSize=20"
        "&BlockDeviceMapping.1.Ebs.VolumeType=gp3&BlockDeviceMapping.2.DeviceName=/dev/sdb"
        "&BlockDeviceMapping.2.VirtualName=ephemeral0"
        "&TagSpecification.1.ResourceType=image&TagSpecification.1.Tag.1.Key=role"
        "&TagSpecification.1.Tag.1.Value=web");
    BOOST_TEST(id.starts_with("ami-"));
    const auto d = ok("Action=DescribeImages&ImageId.1=" + id);
    BOOST_TEST(element(d, "name") == "web-1");
    BOOST_TEST(element(d, "description") == "web");
    BOOST_TEST(element(d, "architecture") == "arm64");
    BOOST_TEST(element(d, "imageState") == "available");
    BOOST_TEST(element(d, "imageOwnerId") == "111122223333");
    BOOST_TEST(element(d, "isPublic") == "false");
    BOOST_TEST(element(d, "rootDeviceType") == "ebs");
    BOOST_TEST(element(d, "rootDeviceName") == "/dev/xvda");
    BOOST_TEST(element(d, "snapshotId") == s);
    BOOST_TEST(element(d, "volumeSize") == "20");
    BOOST_TEST(element(d, "volumeType") == "gp3");
    BOOST_TEST(element(d, "virtualName") == "ephemeral0");
    BOOST_TEST(element(d, "bootMode") == "uefi");
    BOOST_TEST(element(d, "tpmSupport") == "v2.0");
    BOOST_TEST(element(d, "imdsSupport") == "v2.0");
    BOOST_TEST(element(d, "value") == "web");
    BOOST_TEST(element(d, "imageLocation") == "111122223333/web-1");

    // The snapshot's own size when the mapping gives none.
    const auto plain = register_from(s, "web-2");
    BOOST_TEST(element(ok("Action=DescribeImages&ImageId.1=" + plain), "volumeSize") == "8");
}

BOOST_FIXTURE_TEST_CASE(register_refuses_what_it_cannot_boot, fixture) {
    const auto s = root_snapshot();
    const std::string root =
        "&RootDeviceName=/dev/xvda&BlockDeviceMapping.1.DeviceName=/dev/xvda"
        "&BlockDeviceMapping.1.Ebs.SnapshotId=" +
        s;
    BOOST_TEST(code("Action=RegisterImage" + root) == "MissingParameter");
    BOOST_TEST(code("Action=RegisterImage&Name=ab" + root) == "InvalidAMIName.Malformed");
    BOOST_TEST(code("Action=RegisterImage&Name=a*b" + root) == "InvalidAMIName.Malformed");
    BOOST_TEST(code("Action=RegisterImage&Name=img") == "MissingParameter");  // no root
    BOOST_TEST(code("Action=RegisterImage&Name=img&Architecture=i386" + root) ==
               "UnsupportedOperation");
    BOOST_TEST(code("Action=RegisterImage&Name=img&VirtualizationType=paravirtual" + root) ==
               "UnsupportedOperation");
    BOOST_TEST(code("Action=RegisterImage&Name=img&KernelId=aki-1" + root) ==
               "UnsupportedOperation");
    BOOST_TEST(code("Action=RegisterImage&Name=img&TpmSupport=v2.0" + root) ==
               "InvalidParameterCombination");
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root +
                    "&BlockDeviceMapping.1.Ebs.VolumeSize=4") == "InvalidParameterValue");
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root +
                    "&BlockDeviceMapping.1.Ebs.Encrypted=false") == "InvalidParameterCombination");
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root +
                    "&BlockDeviceMapping.1.Ebs.VolumeType=st1") == "UnsupportedOperation");
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root +
                    "&BlockDeviceMapping.1.VirtualName=ephemeral0") ==
               "InvalidParameterCombination");
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root +
                    "&BlockDeviceMapping.2.DeviceName=/dev/sdb"
                    "&BlockDeviceMapping.2.Ebs.VolumeType=gp3") == "MissingParameter");
    BOOST_TEST(code("Action=RegisterImage&Name=img&RootDeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.Ebs.SnapshotId=snap-0123456789abcdef0") ==
               "InvalidSnapshot.NotFound");

    // Only a completed snapshot is a root.
    const auto vol =
        element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=8"), "volumeId");
    const auto pending = snap(vol);
    BOOST_TEST(code("Action=RegisterImage&Name=img&RootDeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.Ebs.SnapshotId=" +
                    pending) == "IncorrectState");

    // One registered image per name and account.
    ok("Action=RegisterImage&Name=img" + root);
    BOOST_TEST(code("Action=RegisterImage&Name=img" + root) == "InvalidAMIName.Duplicate");
    BOOST_TEST(count(ok("Action=DescribeImages"), "<imageId>") == 1U);
}

BOOST_FIXTURE_TEST_CASE(register_from_an_image_location, fixture) {
    ec2::image_manifest_ref m;
    m._store = 2;
    m._name[0] = std::byte{0xab};
    m._chunk_shift = 20;
    m._bytes = 3ULL << 30U;
    manifests._objects["images/os.manifest"] = m;
    const auto id =
        element(ok("Action=RegisterImage&Name=os1&ImageLocation=images/os.manifest"), "imageId");
    BOOST_TEST(element(ok("Action=DescribeImages&ImageId.1=" + id), "imageLocation") ==
               "images/os.manifest");
    image_records.read([&](const ec2::image_state_machine& sm) {
        const auto* v = sm.find(ec2::parse_id(ec2::id_kind::image, id).value());
        BOOST_TEST(v->_manifest.has_value());
        BOOST_TEST(v->_manifest->_store == 2U);
        BOOST_TEST((v->_manifest->_name == m._name));
        BOOST_TEST(v->_manifest->_bytes == m._bytes);
    });
    BOOST_TEST(code("Action=RegisterImage&Name=os2&ImageLocation=images/missing") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=RegisterImage&Name=os2&ImageLocation=nokey") ==
               "InvalidParameterValue");
    const auto s = root_snapshot();
    BOOST_TEST(code("Action=RegisterImage&Name=os2&ImageLocation=images/os.manifest"
                    "&RootDeviceName=/dev/xvda&BlockDeviceMapping.1.DeviceName=/dev/xvda"
                    "&BlockDeviceMapping.1.Ebs.SnapshotId=" +
                    s) == "InvalidParameterCombination");

    // Without an image store, ImageLocation is refused.
    ec2::image_service bare{catalog, image_records, records, backend, nullptr, sealer()};
    ec2::front_end<allow_all> fe2{ec2::front_end_config{}, auth};
    bare.register_with(fe2);
    ec2::front_end_request r;
    r._method = "POST";
    r._path = "/";
    r._body = "Action=RegisterImage&Name=os3&ImageLocation=images/os.manifest&Version=2016-11-15";
    r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
    BOOST_TEST(element(fe2.handle(r)._body, "Code") == "UnsupportedOperation");
}

BOOST_FIXTURE_TEST_CASE(launch_permissions_share_images, fixture) {
    const auto id = register_from(root_snapshot(), "shared");
    const std::string other = "444455556666";
    const std::string third = "777788889999";

    as(other);
    BOOST_TEST(count(ok("Action=DescribeImages"), "<imageId>") == 0U);
    BOOST_TEST(code("Action=DescribeImages&ImageId.1=" + id) == "InvalidAMIID.NotFound");
    BOOST_TEST(code("Action=ModifyImageAttribute&ImageId=" + id +
                    "&LaunchPermission.Add.1.UserId=" + other) == "InvalidAMIID.NotFound");

    as("111122223333");
    ok("Action=ModifyImageAttribute&ImageId=" + id + "&LaunchPermission.Add.1.UserId=" + other);
    const auto perms =
        ok("Action=DescribeImageAttribute&ImageId=" + id + "&Attribute=launchPermission");
    BOOST_TEST(element(perms, "userId") == other);
    BOOST_TEST(code("Action=ModifyImageAttribute&ImageId=" + id +
                    "&LaunchPermission.Add.1.UserId=12") == "InvalidAMIAttributeItemValue");
    BOOST_TEST(code("Action=ModifyImageAttribute&ImageId=" + id +
                    "&LaunchPermission.Add.1.Group=friends") == "InvalidAMIAttributeItemValue");

    as(other);
    const auto seen = ok("Action=DescribeImages");
    BOOST_TEST(count(seen, "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&ExecutableBy.1=self"), "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&Owner.1=self"), "<imageId>") == 0U);
    BOOST_TEST(count(ok("Action=DescribeImages&Owner.1=111122223333"), "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&ExecutableBy.1=all"), "<imageId>") == 0U);
    // Not the owner: it may launch, not change or read attributes.
    BOOST_TEST(code("Action=DescribeImageAttribute&ImageId=" + id + "&Attribute=description") ==
               "AuthFailure");
    BOOST_TEST(code("Action=DeregisterImage&ImageId=" + id) == "AuthFailure");
    as(third);
    BOOST_TEST(count(ok("Action=DescribeImages"), "<imageId>") == 0U);

    // Public, in the flattened form: everyone sees it.
    as("111122223333");
    ok("Action=ModifyImageAttribute&ImageId=" + id +
       "&Attribute=launchPermission&OperationType=add&UserGroup.1=all");
    as(third);
    BOOST_TEST(element(ok("Action=DescribeImages&ImageId.1=" + id), "isPublic") == "true");
    BOOST_TEST(count(ok("Action=DescribeImages&ExecutableBy.1=all"), "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&Filter.1.Name=is-public&Filter.1.Value.1=true"),
                     "<imageId>") == 1U);

    // Remove one, then reset all.
    as("111122223333");
    ok("Action=ModifyImageAttribute&ImageId=" + id + "&LaunchPermission.Remove.1.Group=all");
    as(third);
    BOOST_TEST(count(ok("Action=DescribeImages"), "<imageId>") == 0U);
    as("111122223333");
    ok("Action=ResetImageAttribute&ImageId=" + id + "&Attribute=launchPermission");
    as(other);
    BOOST_TEST(count(ok("Action=DescribeImages"), "<imageId>") == 0U);
}

BOOST_FIXTURE_TEST_CASE(attributes_and_filters, fixture) {
    const auto s = root_snapshot();
    const auto a = register_from(s, "alpha", "&Architecture=arm64");
    const auto b = register_from(s, "beta");
    ok("Action=ModifyImageAttribute&ImageId=" + a + "&Description.Value=first");
    BOOST_TEST(element(ok("Action=DescribeImageAttribute&ImageId=" + a + "&Attribute=description"),
                       "value") == "first");
    ok("Action=ModifyImageAttribute&ImageId=" + b + "&Attribute=imdsSupport&Value=v2.0");
    BOOST_TEST(element(ok("Action=DescribeImageAttribute&ImageId=" + b + "&Attribute=imdsSupport"),
                       "value") == "v2.0");
    BOOST_TEST(code("Action=ModifyImageAttribute&ImageId=" + b +
                    "&Attribute=imdsSupport&Value=v1.0") == "InvalidParameterValue");
    BOOST_TEST(
        count(ok("Action=DescribeImageAttribute&ImageId=" + a + "&Attribute=blockDeviceMapping"),
              "<deviceName>") == 1U);
    BOOST_TEST(code("Action=DescribeImageAttribute&ImageId=" + a + "&Attribute=bogus") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=ResetImageAttribute&ImageId=" + a + "&Attribute=description") ==
               "InvalidParameterValue");

    BOOST_TEST(count(ok("Action=DescribeImages&Filter.1.Name=architecture&Filter.1.Value.1=arm64"),
                     "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&Filter.1.Name=name&Filter.1.Value.1=b*"),
                     "<imageId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeImages&Filter.1.Name=block-device-mapping.snapshot-id"
                        "&Filter.1.Value.1=" +
                        s),
                     "<imageId>") == 2U);
    BOOST_TEST(code("Action=DescribeImages&Filter.1.Name=bogus&Filter.1.Value.1=x") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=DescribeImages&ImageId.1=ami-1") == "InvalidAMIID.Malformed");
    BOOST_TEST(count(ok("Action=DescribeImages&Owner.1=amazon"), "<imageId>") == 0U);
}

BOOST_FIXTURE_TEST_CASE(images_hold_their_snapshots_until_deregistered, fixture) {
    const auto s = root_snapshot();
    const auto id = register_from(s, "keep");
    BOOST_TEST(code("Action=DeleteSnapshot&SnapshotId=" + s) == "InvalidSnapshot.InUse");
    BOOST_TEST(code("Action=DeregisterImage&ImageId=" + id + "&DeleteAssociatedSnapshots=true") ==
               "UnsupportedOperation");
    ok("Action=DeregisterImage&ImageId=" + id);
    BOOST_TEST(code("Action=DescribeImages&ImageId.1=" + id) == "InvalidAMIID.NotFound");
    BOOST_TEST(code("Action=DeregisterImage&ImageId=" + id) == "InvalidAMIID.NotFound");
    ok("Action=DeleteSnapshot&SnapshotId=" + s);

    // Its name is free again, and its record goes an hour later.
    register_from(root_snapshot(), "keep");
    images.purge(0);
    image_records.read(
        [&](const ec2::image_state_machine& sm) { BOOST_TEST(sm.images().size() == 2U); });
    images.purge(std::numeric_limits<std::int64_t>::max() / 2);
    image_records.read(
        [&](const ec2::image_state_machine& sm) { BOOST_TEST(sm.images().size() == 1U); });
}

BOOST_FIXTURE_TEST_CASE(describe_images_pages, fixture) {
    const auto s = root_snapshot();
    for (int i = 0; i < 7; ++i) {
        register_from(s, "img-" + std::to_string(i));
    }
    const auto first = ok("Action=DescribeImages&MaxResults=5");
    BOOST_TEST(count(first, "<imageId>") == 5U);
    BOOST_TEST(
        count(ok("Action=DescribeImages&MaxResults=5&NextToken=" + element(first, "nextToken")),
              "<imageId>") == 2U);
}

BOOST_AUTO_TEST_CASE(image_group_round_trips) {
    ec2::image_state_machine sm;
    const auto st = [&](const ec2::image_command& c, std::uint64_t i) {
        return std::to_integer<int>(sm.apply(ec2::encode_command(c), i).front());
    };
    ec2::image_record v;
    v._id = 5;
    v._account = "111122223333";
    v._name = "n";
    v._mappings.push_back({._device = "/dev/xvda", ._snapshot = 9, ._ebs = true});
    v._mappings.push_back({._device = "/dev/sdb", ._virtual_name = "ephemeral0"});
    ec2::image_manifest_ref m;
    m._location = "b/k";
    m._store = 3;
    m._name[31] = std::byte{7};
    m._chunk_shift = 21;
    m._bytes = 4096;
    v._manifest = m;
    v._tags = {{"a", "b"}};
    BOOST_TEST(st(ec2::put_image_command{v}, 1) == 0);
    BOOST_TEST(st(ec2::put_image_command{v}, 2) == 2);  // a retry
    auto same_name = v;
    same_name._id = 6;
    BOOST_TEST(st(ec2::put_image_command{same_name}, 3) == 4);
    BOOST_TEST(st(ec2::launch_permission_command{v._account, 5, false, {"444455556666"}, {}, true},
                  4) == 0);
    BOOST_TEST(st(ec2::launch_permission_command{"444455556666", 5, false, {}, {}, false}, 5) ==
               1);  // not the owner
    BOOST_TEST(st(ec2::image_text_command{v._account, 5, 0, "d"}, 6) == 0);
    BOOST_TEST(std::to_integer<int>(sm.apply({std::byte{1}, std::byte{9}}, 7).front()) == 3);

    ec2::image_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 7);
    BOOST_TEST((copy.images() == sm.images()));
    BOOST_TEST(copy.find(5)->_public);
    BOOST_TEST(copy.find(5)->_launch_users.contains("444455556666"));
    BOOST_TEST(copy.find(5)->_description == "d");
    BOOST_TEST((copy.find(5)->_manifest->_name == m._name));

    BOOST_TEST(st(ec2::deregister_image_command{v._account, 5, 100}, 8) == 0);
    BOOST_TEST(st(ec2::put_image_command{same_name}, 9) == 0);  // the name is free again
}
