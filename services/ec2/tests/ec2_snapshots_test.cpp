// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The EBS snapshot operations and restores (`.kiro/specs/ec2-compatible-api/`
// task 12, Requirements 9.1 and 9.6) over a fake backend: CreateSnapshot,
// DeleteSnapshot, DescribeSnapshots, CreateVolume from a snapshot, fast
// snapshot restores, CopyVolumes, the states derived from the backend,
// the records' codec, and the router sending every snapshot to khold.

#define BOOST_TEST_MODULE ec2_snapshots_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_snapshots.hpp>
#include <kythira/ec2/ec2_volume_router.hpp>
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

    fixture() {
        svc.register_with(fe);
        snaps.register_with(fe);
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

BOOST_FIXTURE_TEST_CASE(snapshots_follow_the_backend, fixture) {
    const auto vol = make(
        "&TagSpecification.1.ResourceType=volume&TagSpecification.1.Tag.1.Key=a"
        "&TagSpecification.1.Tag.1.Value=b");
    const auto created = ok("Action=CreateSnapshot&VolumeId=" + vol +
                            "&Description=nightly&TagSpecification.1.ResourceType=snapshot"
                            "&TagSpecification.1.Tag.1.Key=team&TagSpecification.1.Tag.1.Value=db");
    const auto id = element(created, "snapshotId");
    BOOST_TEST(id.starts_with("snap-"));
    BOOST_TEST(element(created, "volumeId") == vol);
    BOOST_TEST(element(created, "status") == "pending");
    BOOST_TEST(element(created, "progress") == "0%");
    BOOST_TEST(element(created, "volumeSize") == "10");
    BOOST_TEST(element(created, "description") == "nightly");
    BOOST_TEST(element(created, "encrypted") == "true");
    BOOST_TEST(element(created, "kmsKeyId") == "arn:aws:kms:us-east-1:111122223333:alias/aws/ebs");
    BOOST_TEST(element(created, "value") == "db");
    BOOST_TEST(element(created, "ownerId") == "111122223333");
    // One cut of one volume, under the volume's own ID.
    BOOST_TEST(backend._cuts.size() == 1U);
    BOOST_TEST(backend._cuts[0][0]._volume == id_of(vol));
    BOOST_TEST(backend._cuts[0][0]._id == sid(id));

    // Progress is chunks stored over chunks to store, never 100% early.
    backend._snapshots[sid(id)]._stored = 3;
    backend._snapshots[sid(id)]._pending = 1;
    BOOST_TEST(element(ok("Action=DescribeSnapshots&SnapshotId.1=" + id), "progress") == "75%");
    backend._snapshots[sid(id)]._pending = 0;
    BOOST_TEST(element(ok("Action=DescribeSnapshots&SnapshotId.1=" + id), "progress") == "99%");
    backend.complete(sid(id));
    const auto done = ok("Action=DescribeSnapshots&SnapshotId.1=" + id);
    BOOST_TEST(element(done, "status") == "completed");
    BOOST_TEST(element(done, "progress") == "100%");

    // A snapshot the backend failed to store, or lost unasked, is `error`.
    const auto second = snap(vol);
    backend._snapshots[sid(second)]._state = ec2::snapshot_state::failed;
    BOOST_TEST(element(ok("Action=DescribeSnapshots&SnapshotId.1=" + second), "status") == "error");
    backend._snapshots.erase(sid(second));
    BOOST_TEST(element(ok("Action=DescribeSnapshots&SnapshotId.1=" + second), "status") == "error");
}

BOOST_FIXTURE_TEST_CASE(create_snapshot_refuses_what_it_cannot_take, fixture) {
    BOOST_TEST(code("Action=CreateSnapshot") == "MissingParameter");
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=vol-1") == "InvalidVolumeID.Malformed");
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=vol-0123456789abcdef0") ==
               "InvalidVolume.NotFound");
    const auto vol = make();
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol +
                    "&Description=" + std::string(256, 'x')) == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol + "&Location=local") ==
               "UnsupportedOperation");
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol +
                    "&TagSpecification.1.ResourceType=volume&TagSpecification.1.Tag.1.Key=k"
                    "&TagSpecification.1.Tag.1.Value=v") == "InvalidParameterValue");
    BOOST_TEST(backend._cuts.empty());

    // A backend refusal (hold has no snapshots) leaves the record in error.
    backend._next_snapshot = ec2::volume_refusal::unsupported;
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol) == "UnsupportedOperation");
    const auto all = ok("Action=DescribeSnapshots");
    BOOST_TEST(count(all, "<item>") == 1U);
    BOOST_TEST(element(all, "status") == "error");
    // ...which deletes without asking the backend.
    backend._next_delete = ec2::volume_refusal::unavailable;
    ok("Action=DeleteSnapshot&SnapshotId=" + element(all, "snapshotId"));
    BOOST_TEST(count(ok("Action=DescribeSnapshots"), "<item>") == 0U);

    backend._next_snapshot = ec2::volume_refusal::busy;
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol) == "IncorrectState");
    backend._next_snapshot = ec2::volume_refusal::unavailable;
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol) == "InternalError");

    // A deleted volume takes no snapshot.
    ok("Action=DeleteVolume&VolumeId=" + vol);
    BOOST_TEST(code("Action=CreateSnapshot&VolumeId=" + vol) == "InvalidVolume.NotFound");
}

BOOST_FIXTURE_TEST_CASE(deleted_snapshots_keep_their_lineage_until_swept, fixture) {
    const auto vol = make();
    const auto lineage = backend._specs.at(id_of(vol))._lineage;
    const auto id = snap(vol);
    backend.complete(sid(id));

    // The volume goes, but its snapshot still needs the lineage's key.
    ok("Action=DeleteVolume&VolumeId=" + vol);
    BOOST_TEST(kms._scheduled.empty());
    svc.purge(0);
    BOOST_TEST(kms._scheduled.empty());

    // A cut underway, or a restore still reading it, keeps it.
    backend._next_delete = ec2::volume_refusal::snapshot_busy;
    BOOST_TEST(code("Action=DeleteSnapshot&SnapshotId=" + id) == "InvalidSnapshot.InUse");
    ok("Action=DeleteSnapshot&SnapshotId=" + id);
    BOOST_TEST((backend._snapshots.at(sid(id))._state == ec2::snapshot_state::deleting));
    BOOST_TEST(code("Action=DescribeSnapshots&SnapshotId.1=" + id) == "InvalidSnapshot.NotFound");
    BOOST_TEST(code("Action=DeleteSnapshot&SnapshotId=" + id) == "InvalidSnapshot.NotFound");

    // Until the backend swept its data, the record stays and the key lives.
    svc.purge(0);
    BOOST_TEST(kms._scheduled.empty());
    records.read([&](const ec2::volume_record_state_machine& sm) {
        BOOST_TEST(sm.snapshots().contains(sid(id)));
        BOOST_TEST(sm.lineage_in_use(lineage));
    });
    backend.sweep();
    svc.purge(0);  // forgets the snapshot, then retires the lineage
    records.read([&](const ec2::volume_record_state_machine& sm) {
        BOOST_TEST(sm.snapshots().empty());
        BOOST_TEST(!sm.lineage_in_use(lineage));
    });
    BOOST_TEST(kms._scheduled.size() == 1U);
}

BOOST_FIXTURE_TEST_CASE(images_keep_their_snapshots, fixture) {
    const auto id = snap(make());
    snaps.set_in_use([&](std::string_view, std::uint64_t s) {
        return s == sid(id) ? std::string("ami-0000000000000000a") : std::string{};
    });
    const auto r = call("Action=DeleteSnapshot&SnapshotId=" + id);
    BOOST_TEST(element(r._body, "Code") == "InvalidSnapshot.InUse");
    BOOST_TEST(element(r._body, "Message").find("ami-0000000000000000a") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(describe_snapshots_filters_and_pages, fixture) {
    const auto a = make();
    const auto b =
        element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=20"), "volumeId");
    std::vector<std::string> ids;
    for (int i = 0; i < 6; ++i) {
        ids.push_back(snap(i % 2 == 0 ? a : b, "&Description=n" + std::to_string(i)));
    }
    backend.complete(sid(ids[0]));
    BOOST_TEST(count(ok("Action=DescribeSnapshots"), "<item>") == 6U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Owner.1=self"), "<item>") == 6U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Owner.1=111122223333"), "<item>") == 6U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Owner.1=amazon"), "<item>") == 0U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&RestorableBy.1=self"), "<item>") == 6U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&RestorableBy.1=444455556666"), "<item>") == 0U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Filter.1.Name=volume-id&Filter.1.Value.1=" + a),
                     "<item>") == 3U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Filter.1.Name=volume-size&Filter.1.Value.1=20"),
                     "<item>") == 3U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Filter.1.Name=status&Filter.1.Value.1=completed"),
                     "<item>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeSnapshots&Filter.1.Name=description&Filter.1.Value.1=n*"),
                     "<item>") == 6U);
    BOOST_TEST(code("Action=DescribeSnapshots&Filter.1.Name=bogus&Filter.1.Value.1=x") ==
               "InvalidParameterValue");
    BOOST_TEST(code("Action=DescribeSnapshots&SnapshotId.1=snap-0123456789abcdef0") ==
               "InvalidSnapshot.NotFound");
    BOOST_TEST(code("Action=DescribeSnapshots&SnapshotId.1=snap-x") ==
               "InvalidSnapshotID.Malformed");

    const auto first = ok("Action=DescribeSnapshots&MaxResults=5");
    BOOST_TEST(count(first, "<item>") == 5U);
    const auto token = element(first, "nextToken");
    BOOST_TEST(!token.empty());
    BOOST_TEST(count(ok("Action=DescribeSnapshots&MaxResults=5&NextToken=" + token), "<item>") ==
               1U);
    BOOST_TEST(code("Action=DescribeSnapshots&MaxResults=4") == "InvalidParameterValue");
}

BOOST_FIXTURE_TEST_CASE(snapshots_stay_in_their_account, fixture) {
    const auto id = snap(make());
    auth.who.account = "444455556666";
    auth.who.arn = "arn:aws:iam::444455556666:user/bob";
    BOOST_TEST(count(ok("Action=DescribeSnapshots"), "<item>") == 0U);
    BOOST_TEST(code("Action=DescribeSnapshots&SnapshotId.1=" + id) == "InvalidSnapshot.NotFound");
    BOOST_TEST(code("Action=DeleteSnapshot&SnapshotId=" + id) == "InvalidSnapshot.NotFound");
    backend.complete(sid(id));
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&SnapshotId=" + id) ==
               "InvalidSnapshot.NotFound");
}

BOOST_FIXTURE_TEST_CASE(restores_join_the_snapshots_lineage, fixture) {
    kms._keys["arn:aws:kms:us-east-1:111122223333:alias/team"] = true;
    const auto vol =
        element(ok("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=50&KmsKeyId=alias/team"),
                "volumeId");
    const auto lineage = backend._specs.at(id_of(vol))._lineage;
    const auto id = snap(vol);
    const std::string base = "Action=CreateVolume&AvailabilityZone=us-east-1b&SnapshotId=" + id;

    // Only a completed snapshot restores.
    BOOST_TEST(code(base) == "IncorrectState");
    backend.complete(sid(id));
    const auto calls = kms._calls.size();

    const auto restored = ok(base);
    BOOST_TEST(element(restored, "size") == "50");  // the snapshot's size by default
    BOOST_TEST(element(restored, "snapshotId") == id);
    BOOST_TEST(element(restored, "kmsKeyId") == "arn:aws:kms:us-east-1:111122223333:alias/team");
    const auto rid = id_of(element(restored, "volumeId"));
    const auto& spec = backend._specs.at(rid);
    BOOST_TEST(spec._lineage == lineage);  // the snapshot's lineage and key
    BOOST_TEST(spec._source.has_value());
    BOOST_TEST((spec._source->_kind == ec2::volume_source::kind::snapshot));
    BOOST_TEST(spec._source->_id == sid(id));
    BOOST_TEST(spec._source->_hydrate_mib_per_s == 0U);
    BOOST_TEST(kms._calls.size() == calls);  // no new lineage key
    BOOST_TEST(count(ok("Action=DescribeVolumes&Filter.1.Name=snapshot-id&Filter.1.Value.1=" + id),
                     "<item>") == 1U);

    // Larger is fine, smaller is not; the rate goes to the backend.
    const auto big = ok(base + "&Size=100&VolumeInitializationRate=200");
    BOOST_TEST(element(big, "size") == "100");
    BOOST_TEST(backend._specs.at(id_of(element(big, "volumeId")))._source->_hydrate_mib_per_s ==
               200U);
    BOOST_TEST(element(big, "volumeInitializationRate") == "200");
    BOOST_TEST(code(base + "&Size=49") == "InvalidParameterValue");
    BOOST_TEST(code(base + "&VolumeInitializationRate=99") == "InvalidParameterValue");
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&Size=10"
                    "&VolumeInitializationRate=200") == "InvalidParameterCombination");
    // Another key would be a new lineage the backend would re-encrypt.
    BOOST_TEST(code(base + "&KmsKeyId=alias/aws/ebs") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&KmsKeyId=alias/team") == "");
    BOOST_TEST(code("Action=CreateVolume&AvailabilityZone=us-east-1a&SnapshotId=snap-1") ==
               "InvalidSnapshotID.Malformed");

    // Deleting the source and the restores still leaves the lineage in use
    // until its snapshot is swept.
    ok("Action=DeleteVolume&VolumeId=" + vol);
    svc.purge(0);
    BOOST_TEST(kms._scheduled.empty());
}

BOOST_AUTO_TEST_CASE(snapshot_records_round_trip) {
    ec2::volume_record_state_machine sm;
    const auto st = [&](const ec2::volume_record_command& c, std::uint64_t i) {
        return std::to_integer<int>(sm.apply(ec2::encode_command(c), i).front());
    };
    ec2::volume_record v;
    v._id = 7;
    v._account = "111122223333";
    v._size_gib = 10;
    v._lineage = 3;
    v._snapshot = 9;
    v._source_volume = 4;
    v._fast_restored = true;
    v._initialization_rate = 300;
    BOOST_TEST(st(ec2::put_volume_command{v}, 1) == 0);
    ec2::snapshot_record s;
    s._id = 9;
    s._account = v._account;
    s._volume = 7;
    s._lineage = 3;
    s._volume_size = 10;
    s._kms_key = "arn:k";
    s._description = "d";
    s._created_ms = 5;
    s._tags = {{"a", "b"}};
    BOOST_TEST(st(ec2::put_snapshot_command{s}, 2) == 0);
    BOOST_TEST(st(ec2::put_snapshot_command{s}, 3) == 2);  // a retry
    BOOST_TEST(st(ec2::fail_snapshot_command{"444455556666", 9}, 4) == 1);
    BOOST_TEST(st(ec2::forget_snapshot_command{9}, 5) == 3);  // not deleted yet
    BOOST_TEST(st(ec2::fail_snapshot_command{v._account, 9}, 6) == 0);
    auto two = s;
    two._id = 10;
    BOOST_TEST(st(ec2::put_snapshot_command{two}, 7) == 0);
    BOOST_TEST(st(ec2::delete_snapshot_record_command{v._account, 10, 50}, 8) == 0);

    ec2::volume_record_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 8);
    BOOST_TEST((copy.snapshots() == sm.snapshots()));
    BOOST_TEST((copy.volumes() == sm.volumes()));
    BOOST_TEST(copy.find(v._account, 7)->_snapshot == 9U);
    BOOST_TEST(copy.find(v._account, 7)->_source_volume == 4U);
    BOOST_TEST(copy.find(v._account, 7)->_fast_restored);
    BOOST_TEST(copy.find(v._account, 7)->_initialization_rate == 300U);
    BOOST_TEST(copy.find_snapshot(v._account, 9)->_failed);
    BOOST_TEST(copy.find_snapshot(v._account, 10)->_deleted_ms == 50);
    BOOST_TEST(copy.find_snapshot("444455556666", 9) == nullptr);

    BOOST_TEST(st(ec2::forget_snapshot_command{10}, 9) == 0);
    BOOST_TEST(sm.snapshots().size() == 1U);
    BOOST_TEST(sm.lineage_in_use(3));  // the volume, and snapshot 9

    // A version 1 put (task 11's records, no source) still decodes.
    auto old = ec2::encode_command(ec2::put_volume_command{v});
    old.front() = std::byte{1};
    old.resize(old.size() - 21);  // snapshot, source volume, fast, rate
    const auto decoded = ec2::decode_volume_command(old);
    BOOST_TEST(std::get<ec2::put_volume_command>(decoded)._record._snapshot == 0U);
    BOOST_TEST(std::get<ec2::put_volume_command>(decoded)._record._lineage == 3U);
}

namespace {

/// A backend with no snapshot calls: hold's defaults.
struct plain_backend final : ec2::volume_backend {
    std::map<std::uint64_t, ec2::volume_condition> _held;
    auto create(const ec2::volume_spec& s) -> ec2::volume_refusal override {
        _held[s._id] = {};
        return ec2::volume_refusal::none;
    }
    auto destroy(std::uint64_t) -> ec2::volume_refusal override {
        return ec2::volume_refusal::none;
    }
    auto modify(const ec2::volume_spec&) -> ec2::volume_refusal override {
        return ec2::volume_refusal::none;
    }
    auto enable_io(std::uint64_t) -> ec2::volume_refusal override {
        return ec2::volume_refusal::none;
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<ec2::volume_condition> override {
        const auto it = _held.find(id);
        return it == _held.end() ? std::nullopt : std::optional{it->second};
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_router_sends_snapshots_to_khold) {
    plain_backend hold;
    fake_backend khold;
    ec2::volume_backend_classes classes;
    classes._provisioned = ec2::volume_backend_kind::khold;
    ec2::volume_backend_router router(classes, hold, &khold);
    BOOST_TEST((router.create({._id = 1, ._lineage = 1}) == ec2::volume_refusal::none));
    BOOST_TEST((router.create({._id = 2, ._lineage = 2, ._provisioned = true}) ==
                ec2::volume_refusal::none));

    // hold refuses snapshots; khold takes them; one cut stays on one backend.
    const std::array on_hold{ec2::snapshot_spec{._id = 10, ._volume = 1}};
    BOOST_TEST((router.create_snapshots(on_hold) == ec2::volume_refusal::unsupported));
    const std::array on_khold{ec2::snapshot_spec{._id = 11, ._volume = 2}};
    BOOST_TEST((router.create_snapshots(on_khold) == ec2::volume_refusal::none));
    const std::array both{ec2::snapshot_spec{._id = 12, ._volume = 2},
                          ec2::snapshot_spec{._id = 13, ._volume = 1}};
    BOOST_TEST((router.create_snapshots(both) == ec2::volume_refusal::unsupported));
    const std::array unheld{ec2::snapshot_spec{._id = 14, ._volume = 99}};
    BOOST_TEST((router.create_snapshots(unheld) == ec2::volume_refusal::unavailable));
    BOOST_TEST(router.snapshot_condition(11).has_value());
    BOOST_TEST((router.delete_snapshot(11) == ec2::volume_refusal::none));
    BOOST_TEST((router.delete_snapshot(10) == ec2::volume_refusal::unknown_snapshot));

    // Without khold, every snapshot call is hold's refusal.
    ec2::volume_backend_router alone(ec2::volume_backend_classes{}, hold, nullptr);
    BOOST_TEST((alone.create_snapshots(on_hold) == ec2::volume_refusal::unsupported));
    BOOST_TEST((alone.delete_snapshot(10) == ec2::volume_refusal::unsupported));
    BOOST_TEST(!alone.snapshot_condition(10).has_value());
}

BOOST_FIXTURE_TEST_CASE(fast_restores_are_per_snapshot_and_zone, fixture) {
    const auto vol = make();
    const auto id = snap(vol);
    const auto pending = ok("Action=EnableFastSnapshotRestores&SourceSnapshotId.1=" + id +
                            "&AvailabilityZone.1=us-east-1a");
    // Only a completed snapshot, and the error is per zone.
    BOOST_TEST(count(element(pending, "successful"), "<item>") == 0U);
    BOOST_TEST(element(element(pending, "unsuccessful"), "code") == "IncorrectState");
    backend.complete(sid(id));

    const auto on = ok("Action=EnableFastSnapshotRestores&SourceSnapshotId.1=" + id +
                       "&SourceSnapshotId.2=snap-0123456789abcdef0&AvailabilityZoneId.1=use1-az2");
    const auto good = element(on, "successful");
    BOOST_TEST(count(good, "<item>") == 1U);
    BOOST_TEST(element(good, "availabilityZone") == "us-east-1b");
    BOOST_TEST(element(good, "state") == "enabled");
    BOOST_TEST(element(good, "enabledTime") == element(good, "enablingTime"));
    const auto bad = element(on, "unsuccessful");
    BOOST_TEST(element(bad, "snapshotId") == "snap-0123456789abcdef0");
    BOOST_TEST(element(bad, "code") == "InvalidSnapshot.NotFound");
    BOOST_TEST(code("Action=EnableFastSnapshotRestores&SourceSnapshotId.1=" + id) ==
               "InvalidParameterCombination");
    BOOST_TEST(code("Action=EnableFastSnapshotRestores&SourceSnapshotId.1=" + id +
                    "&AvailabilityZone.1=eu-west-1a") == "InvalidParameterValue");

    const auto listed = ok("Action=DescribeFastSnapshotRestores");
    BOOST_TEST(count(listed, "<item>") == 1U);
    BOOST_TEST(element(listed, "snapshotId") == id);
    BOOST_TEST(count(ok("Action=DescribeFastSnapshotRestores&Filter.1.Name=availability-zone"
                        "&Filter.1.Value.1=us-east-1a"),
                     "<item>") == 0U);

    // A restore in the enabled zone is fast; in another it is not.
    const std::string base = "Action=CreateVolume&SnapshotId=" + id;
    const auto fast = ok(base + "&AvailabilityZone=us-east-1b");
    BOOST_TEST(element(fast, "fastRestored") == "true");
    BOOST_TEST(backend._specs.at(id_of(element(fast, "volumeId")))._source->_fast);
    const auto slow = ok(base + "&AvailabilityZone=us-east-1a");
    BOOST_TEST(element(slow, "fastRestored") == "false");
    BOOST_TEST(!backend._specs.at(id_of(element(slow, "volumeId")))._source->_fast);
    BOOST_TEST(count(ok("Action=DescribeVolumes&Filter.1.Name=fast-restored&Filter.1.Value.1=true"),
                     "<item>") == 1U);

    const auto off = ok("Action=DisableFastSnapshotRestores&SourceSnapshotId.1=" + id +
                        "&AvailabilityZone.1=us-east-1b");
    BOOST_TEST(element(element(off, "successful"), "state") == "disabling");
    BOOST_TEST(count(ok("Action=DescribeFastSnapshotRestores"), "<item>") == 0U);
    BOOST_TEST(element(ok(base + "&AvailabilityZone=us-east-1b"), "fastRestored") == "false");

    // A deleted snapshot takes its pairs with it.
    ok("Action=EnableFastSnapshotRestores&SourceSnapshotId.1=" + id +
       "&AvailabilityZone.1=us-east-1a");
    ok("Action=DeleteSnapshot&SnapshotId=" + id);
    BOOST_TEST(count(ok("Action=DescribeFastSnapshotRestores"), "<item>") == 0U);
}

BOOST_AUTO_TEST_CASE(fast_restores_have_a_quota_and_round_trip) {
    ec2::volume_record_state_machine sm;
    const auto st = [&](const ec2::volume_record_command& c, std::uint64_t i) {
        return std::to_integer<int>(sm.apply(ec2::encode_command(c), i).front());
    };
    std::uint64_t index = 0;
    for (std::uint64_t id = 1; id <= 26; ++id) {
        ec2::snapshot_record s;
        s._id = id;
        s._account = "111122223333";
        s._volume = 1;
        BOOST_TEST(st(ec2::put_snapshot_command{s}, ++index) == 0);
        for (const auto* zone : {"us-east-1a", "us-east-1b"}) {
            const auto r = st(ec2::enable_fast_restore_command{s._account, id, zone, 7}, ++index);
            BOOST_TEST(r == (id * 2 <= ec2::k_max_fast_restores + 1 ? 0 : 4));
        }
    }
    BOOST_TEST(sm.fast_restores().size() == ec2::k_max_fast_restores);
    BOOST_TEST(st(ec2::enable_fast_restore_command{"111122223333", 1, "us-east-1a", 9}, ++index) ==
               0);  // already on
    BOOST_TEST(*sm.fast_restore(1, "us-east-1a") == 7);
    BOOST_TEST(st(ec2::enable_fast_restore_command{"444455556666", 1, "us-east-1a", 9}, ++index) ==
               1);
    BOOST_TEST(st(ec2::disable_fast_restore_command{"111122223333", 1, "us-east-1a"}, ++index) ==
               0);
    ec2::volume_record_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    BOOST_TEST((copy.fast_restores() == sm.fast_restores()));
    BOOST_TEST(!copy.fast_restore(1, "us-east-1a"));
    BOOST_TEST(copy.fast_restore(1, "us-east-1b").has_value());
}

BOOST_FIXTURE_TEST_CASE(copies_clone_their_source, fixture) {
    const auto src = element(ok("Action=CreateVolume&AvailabilityZone=us-east-1b&Size=20"
                                "&VolumeType=gp3&Iops=4000"),
                             "volumeId");
    const auto lineage = backend._specs.at(id_of(src))._lineage;
    const auto copied = ok("Action=CopyVolumes&SourceVolumeId=" + src +
                           "&TagSpecification.1.ResourceType=volume&TagSpecification.1.Tag.1.Key=k"
                           "&TagSpecification.1.Tag.1.Value=v");
    const auto item = element(copied, "volumeSet");
    const auto id = element(item, "volumeId");
    BOOST_TEST(id != src);
    BOOST_TEST(element(item, "sourceVolumeId") == src);
    BOOST_TEST(element(item, "size") == "20");
    BOOST_TEST(element(item, "availabilityZone") == "us-east-1b");
    BOOST_TEST(element(item, "iops") == "4000");  // the source's, unless given
    BOOST_TEST(element(item, "value") == "v");
    const auto& spec = backend._specs.at(id_of(id));
    BOOST_TEST(spec._lineage == lineage);
    BOOST_TEST((spec._source->_kind == ec2::volume_source::kind::copy));
    BOOST_TEST(spec._source->_id == id_of(src));

    // Within the class the type may change; size, class and key may not.
    BOOST_TEST(element(element(ok("Action=CopyVolumes&SourceVolumeId=" + src + "&VolumeType=gp2"),
                               "volumeSet"),
                       "volumeType") == "gp2");
    const std::string base = "Action=CopyVolumes&SourceVolumeId=" + src;
    BOOST_TEST(code(base + "&Size=30") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&Size=20") == "");
    BOOST_TEST(code(base + "&VolumeType=io2&Iops=1000") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&KmsKeyId=alias/other") == "UnsupportedOperation");
    BOOST_TEST(code(base + "&Encrypted=false") == "InvalidParameterCombination");
    BOOST_TEST(code("Action=CopyVolumes") == "MissingParameter");
    BOOST_TEST(code("Action=CopyVolumes&SourceVolumeId=vol-0123456789abcdef0") ==
               "InvalidVolume.NotFound");

    // A source still copying its own contents, or moving, refuses.
    backend._next = ec2::volume_refusal::busy;
    BOOST_TEST(code(base) == "IncorrectState");
    backend._next = ec2::volume_refusal::unsupported;
    BOOST_TEST(code(base) == "UnsupportedOperation");

    // A ClientToken copies once.
    const auto a = ok(base + "&ClientToken=t1");
    const auto b = ok(base + "&ClientToken=t1");
    BOOST_TEST(element(a, "volumeId") == element(b, "volumeId"));
}
