// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The data layer's groups (`.kiro/specs/ec2-compatible-api/` task 12a-1):
// group IDs and kinds, the state machine of parts (each command to its
// part, foreign parts refused alike on every replica, snapshots that carry
// the kind and restore whole or not at all), the services through the
// replicated stores, and the forward scheme's encodings and signatures;
// the volume kind (task 12a-3b): its parts, the volume record store over
// it, the backend calls carried to its leader, and the volume master that
// follows the group's leadership.

#define BOOST_TEST_MODULE ec2_data_groups_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_forward.hpp>
#include <kythira/ec2/ec2_listener.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>
#include <kythira/ec2/ec2_volume_host.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
namespace fwd = kythira::ec2::forward;

namespace {

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find(close, a);
    return b == std::string::npos ? std::string()
                                  : xml.substr(a + open.size(), b - a - open.size());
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

auto sealer() -> std::shared_ptr<const kythira::aws_query::marker_sealer> {
    static const std::array<unsigned char, 32> key{7, 7, 7};
    return std::make_shared<const kythira::aws_query::marker_sealer>(key);
}

/// A group that may refuse to commit, to check the services' answer.
class flaky_group final : public ec2::data_group {
public:
    explicit flaky_group(ec2::group_kind k) : _inner(k) {}
    auto propose(const std::vector<std::byte>& c)
        -> std::optional<std::vector<std::byte>> override {
        if (_down) {
            return std::nullopt;
        }
        return _inner.propose(c);
    }
    auto read(const std::function<void(const ec2::data_state_machine&)>& f) const -> void override {
        _inner.read(f);
    }
    bool _down = false;

private:
    ec2::local_data_group _inner;
};

/// The VPC, key pair and EBS default operations over the three groups.
struct services {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    flaky_group catalog{ec2::group_kind::catalog};
    flaky_group account{ec2::group_kind::account};
    flaky_group network{ec2::group_kind::network};
    ec2::replicated_network_store net_store{catalog, network};
    ec2::replicated_key_pair_store key_pairs{account};
    ec2::replicated_settings_store settings{account};
    ec2::vpc_service vpc{
        net_store, ec2::region_config{"us-east-1", "", {{"us-east-1a", "use1-az1"}}}, sealer()};
    ec2::key_pair_service keys{key_pairs};
    ec2::ebs_defaults_service ebs{settings};

    services() {
        vpc.register_with(fe);
        keys.register_with(fe);
        ebs.register_with(fe);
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
};

auto state_of(const ec2::data_group& g) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    g.read([&](const ec2::data_state_machine& sm) { out = sm.get_state(); });
    return out;
}

auto bytes(std::string_view s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(group_ids_carry_their_kind) {
    for (const auto k : ec2::k_data_group_kinds) {
        BOOST_TEST((ec2::kind_of_group(ec2::data_group_id(k)) == k));
        BOOST_TEST((ec2::kind_of_group(ec2::data_group_id(k, 77)) == k));
        BOOST_TEST((ec2::data_group_id(k, 77) & ec2::k_group_index_mask) == 77U);
        BOOST_TEST(ec2::group_kind_name(k) != "none");
    }
    // Distinct, and never the bare index a module's first group would be.
    BOOST_TEST(ec2::data_group_id(ec2::group_kind::catalog) !=
               ec2::data_group_id(ec2::group_kind::account));
    BOOST_TEST((ec2::kind_of_group(1) == ec2::group_kind::none));
    BOOST_TEST((ec2::kind_of_group(std::uint64_t{0xFF} << ec2::k_group_kind_shift) ==
                ec2::group_kind::none));
    // Fits below the module number group_space puts in the top byte.
    for (const auto k : ec2::k_data_group_kinds) {
        BOOST_TEST((ec2::data_group_id(k, ec2::k_group_index_mask) >> 56U) == 0U);
    }
}

BOOST_AUTO_TEST_CASE(commands_reach_only_their_kinds_parts) {
    ec2::data_state_machine account(ec2::group_kind::account);
    const auto set = ec2::encode_command(ec2::settings_command{ec2::set_setting_command{
        ._account = "111122223333", ._name = "ebs/encryption-by-default", ._value = "true"}});
    const auto r = account.apply(ec2::part_command(ec2::data_part::settings, set), 1);
    BOOST_TEST(r.size() == 1U);
    BOOST_TEST((r.front() == std::byte{0}));
    BOOST_TEST(account.settings().get("111122223333", "ebs/encryption-by-default").value_or("") ==
               "true");
    BOOST_TEST(account.last_applied_index() == 1U);

    // A part the kind does not hold, no part byte at all, or an unknown
    // part: an empty result, and nothing changes.
    const auto before = account.get_state();
    const auto catalog_cmd = ec2::encode_command(
        ec2::catalog_command{ec2::allocate_ids_command{._kind = ec2::id_kind::vpc, ._count = 1}});
    BOOST_TEST(account.apply(ec2::part_command(ec2::data_part::catalog, catalog_cmd), 2).empty());
    BOOST_TEST(account.apply({}, 3).empty());
    BOOST_TEST(account.apply({std::byte{0xEE}, std::byte{1}}, 4).empty());
    BOOST_TEST((account.get_state() == before));

    ec2::data_state_machine network(ec2::group_kind::network);
    BOOST_TEST(network.apply(ec2::part_command(ec2::data_part::settings, set), 1).empty());
    ec2::data_state_machine none;
    BOOST_TEST(none.apply(ec2::part_command(ec2::data_part::settings, set), 1).empty());
}

BOOST_AUTO_TEST_CASE(the_server_group_and_key_table_have_their_kinds) {
    // The server kind holds the server group; the catalog holds the
    // signing key table beside the catalog.
    BOOST_TEST(ec2::holds_part(ec2::group_kind::server, ec2::data_part::server_group));
    BOOST_TEST(ec2::holds_part(ec2::group_kind::catalog, ec2::data_part::key_table));
    BOOST_TEST(!ec2::holds_part(ec2::group_kind::server, ec2::data_part::key_table));
    BOOST_TEST(!ec2::holds_part(ec2::group_kind::network, ec2::data_part::server_group));
    BOOST_TEST(ec2::group_kind_name(ec2::group_kind::server) == "server");

    ec2::data_state_machine servers(ec2::group_kind::server);
    const auto reg = ec2::encode_command(ec2::register_server_command{._server_id = 7});
    const auto r = servers.apply(ec2::part_command(ec2::data_part::server_group, reg), 1);
    BOOST_TEST((ec2::decode_server_result(r)._status == ec2::server_group_status::ok));
    BOOST_TEST(servers.servers().server(7) != nullptr);

    ec2::data_state_machine catalog(ec2::group_kind::catalog);
    const auto add = ec2::encode_command(ec2::key_table_command{ec2::add_signing_key_command{
        ._key_id = 1, ._backend = ec2::key_backend::hsm, ._ref = "controller-1"}});
    BOOST_TEST(
        (ec2::key_table_state_machine::decode_result(catalog.apply(
             ec2::part_command(ec2::data_part::key_table, add), 1)) == ec2::key_table_status::ok));
    BOOST_TEST(catalog.key_table().keys().size() == 1U);
    BOOST_TEST(servers.apply(ec2::part_command(ec2::data_part::key_table, add), 2).empty());

    // Both survive a snapshot; a catalog snapshot from before the key
    // table existed (catalog part alone) restores with an empty table.
    ec2::data_state_machine s2;
    s2.restore_from_snapshot(servers.get_state(), 5);
    BOOST_TEST(s2.servers().server(7) != nullptr);
    ec2::data_state_machine c2;
    c2.restore_from_snapshot(catalog.get_state(), 5);
    BOOST_TEST(c2.key_table().keys().size() == 1U);
    ec2::data_state_machine old_catalog(ec2::group_kind::catalog);
    const auto cat_state = ec2::catalog_state_machine{}.get_state();
    std::vector<std::byte> snap{std::byte{1},
                                static_cast<std::byte>(ec2::group_kind::catalog),
                                std::byte{0},
                                std::byte{0},
                                std::byte{0},
                                std::byte{1},
                                static_cast<std::byte>(ec2::data_part::catalog)};
    ec2::codec::writer w;
    w.bytes(cat_state);
    const auto tail = w.take();
    snap.insert(snap.end(), tail.begin(), tail.end());
    old_catalog.restore_from_snapshot(snap, 3);
    BOOST_TEST(old_catalog.key_table().keys().empty());
}

BOOST_AUTO_TEST_CASE(services_run_over_the_groups) {
    services s;
    const auto vpc = element(s.ok("Action=CreateVpc&CidrBlock=10.4.0.0/16"), "vpcId");
    BOOST_TEST(vpc.starts_with("vpc-"));
    BOOST_TEST(s.ok("Action=DescribeVpcs&VpcId.1=" + vpc).find("10.4.0.0/16") != std::string::npos);
    const auto subnet =
        element(s.ok("Action=CreateSubnet&VpcId=" + vpc + "&CidrBlock=10.4.1.0/24"), "subnetId");
    BOOST_TEST(subnet.starts_with("subnet-"));

    const auto key = element(s.ok("Action=CreateKeyPair&KeyName=deploy"), "keyPairId");
    BOOST_TEST(key.starts_with("key-"));
    BOOST_TEST(element(s.ok("Action=DescribeKeyPairs"), "keyName") == "deploy");

    BOOST_TEST(element(s.ok("Action=EnableEbsEncryptionByDefault"), "ebsEncryptionByDefault") ==
               "true");
    BOOST_TEST(element(s.ok("Action=GetEbsEncryptionByDefault"), "ebsEncryptionByDefault") ==
               "true");

    // Each kind's state is in its own group.
    s.catalog.read([](const ec2::data_state_machine& sm) {
        BOOST_TEST((sm.kind() == ec2::group_kind::catalog));
        BOOST_TEST(sm.network().vpcs().empty());
    });
    // The account's default VPC, made on first use, and the one created.
    s.network.read(
        [](const ec2::data_state_machine& sm) { BOOST_TEST(sm.network().vpcs().size() == 2U); });

    // A group that cannot commit fails the call, retryably, and the
    // describes still answer from the replica.
    s.network._down = true;
    const auto r = s.call("Action=CreateVpc&CidrBlock=10.5.0.0/16");
    BOOST_TEST(r._status >= 500U);
    s.ok("Action=DescribeVpcs");
    s.network._down = false;
    s.account._down = true;
    BOOST_TEST(s.call("Action=CreateKeyPair&KeyName=other")._status >= 500U);
}

BOOST_AUTO_TEST_CASE(snapshots_carry_the_kind_and_restore_whole) {
    services s;
    s.ok("Action=CreateVpc&CidrBlock=10.6.0.0/16");
    s.ok("Action=CreateKeyPair&KeyName=a");
    s.ok("Action=EnableEbsEncryptionByDefault");

    for (const auto* g : {&s.catalog, &s.account, &s.network}) {
        const auto snap = state_of(*g);
        // Into a group that does not know its kind yet (a replica that
        // starts from the leader's snapshot) and one of the same kind.
        ec2::data_state_machine fresh;
        fresh.restore_from_snapshot(snap, 40);
        BOOST_TEST((fresh.get_state() == snap));
        BOOST_TEST(fresh.last_applied_index() == 40U);
        g->read([&](const ec2::data_state_machine& sm) {
            BOOST_TEST((fresh.kind() == sm.kind()));
            ec2::data_state_machine same(sm.kind());
            same.restore_from_snapshot(snap, 41);
            BOOST_TEST((same.get_state() == snap));
        });
    }

    // Another kind's snapshot, an unknown version or kind, a foreign part,
    // or a truncated one is refused, and the replica keeps what it had.
    ec2::data_state_machine network(ec2::group_kind::network);
    network.restore_from_snapshot(state_of(s.network), 9);
    const auto kept = network.get_state();
    BOOST_CHECK_THROW(network.restore_from_snapshot(state_of(s.account), 10), ec2::ec2_codec_error);
    auto snap = state_of(s.network);
    auto bad = snap;
    bad.at(0) = std::byte{9};
    BOOST_CHECK_THROW(network.restore_from_snapshot(bad, 10), ec2::ec2_codec_error);
    bad = snap;
    bad.at(1) = std::byte{0x7F};
    BOOST_CHECK_THROW(network.restore_from_snapshot(bad, 10), ec2::ec2_codec_error);
    bad = snap;
    bad.at(6) = static_cast<std::byte>(ec2::data_part::key_pairs);  // the first part's tag
    BOOST_CHECK_THROW(network.restore_from_snapshot(bad, 10), ec2::ec2_codec_error);
    bad = snap;
    bad.resize(bad.size() - 3);
    BOOST_CHECK_THROW(network.restore_from_snapshot(bad, 10), std::exception);
    BOOST_TEST((network.get_state() == kept));
    BOOST_TEST(network.last_applied_index() == 9U);

    // A group made before a part of its kind existed restores with that
    // part empty: here, an account snapshot that carries settings alone.
    kythira::ec2::codec::writer w;
    w.u8(ec2::data_state_machine::k_snapshot_version)
        .u8(static_cast<std::uint8_t>(ec2::group_kind::account))
        .u32(1)
        .u8(static_cast<std::uint8_t>(ec2::data_part::settings))
        .bytes(ec2::settings_state_machine{}.get_state());
    ec2::data_state_machine older;
    older.restore_from_snapshot(w.take(), 3);
    BOOST_TEST((older.kind() == ec2::group_kind::account));
    BOOST_TEST(older.key_pairs().get_state() == ec2::key_pair_state_machine{}.get_state());
}

BOOST_AUTO_TEST_CASE(forwarded_proposals_round_trip_and_sign) {
    const auto cmd = bytes("\x04hello");
    const auto body = fwd::encode_proposal(ec2::data_group_id(ec2::group_kind::network), cmd);
    const auto p = fwd::decode_proposal(body);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->_group == ec2::data_group_id(ec2::group_kind::network));
    BOOST_TEST((p->_command == cmd));
    BOOST_TEST(!fwd::decode_proposal(body.substr(0, 8)).has_value());

    const auto c = fwd::decode_committed(
        fwd::encode_committed({._applied_index = 1234, ._result = bytes("ok")}));
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->_applied_index == 1234U);
    BOOST_TEST((c->_result == bytes("ok")));
    BOOST_TEST(!fwd::decode_committed("short").has_value());

    const auto now = std::chrono::system_clock::now();
    const auto h = fwd::sign("s3cret", fwd::k_propose_path, body, now);
    BOOST_TEST(fwd::verify("s3cret", h, fwd::k_propose_path, body, now));
    BOOST_TEST(fwd::verify("s3cret", h, fwd::k_propose_path, body, now + std::chrono::seconds(59)));
    BOOST_TEST(
        !fwd::verify("s3cret", h, fwd::k_propose_path, body, now + std::chrono::seconds(61)));
    BOOST_TEST(!fwd::verify("other", h, fwd::k_propose_path, body, now));
    BOOST_TEST(!fwd::verify("", h, fwd::k_propose_path, body, now));
    BOOST_TEST(!fwd::verify("s3cret", h, "/elsewhere", body, now));
    BOOST_TEST(!fwd::verify("s3cret", h, fwd::k_propose_path, body + "x", now));
    BOOST_TEST(!fwd::verify("s3cret", "nonsense", fwd::k_propose_path, body, now));
}

BOOST_AUTO_TEST_CASE(the_volume_kind_holds_records_and_the_master) {
    BOOST_TEST(ec2::holds_part(ec2::group_kind::volume, ec2::data_part::volume_records));
    BOOST_TEST(ec2::holds_part(ec2::group_kind::volume, ec2::data_part::volume_master));
    BOOST_TEST(!ec2::holds_part(ec2::group_kind::catalog, ec2::data_part::volume_records));
    BOOST_TEST(!ec2::holds_part(ec2::group_kind::volume, ec2::data_part::server_group));
    BOOST_TEST(ec2::group_kind_name(ec2::group_kind::volume) == "volume");

    ec2::local_data_group volume(ec2::group_kind::volume);
    ec2::replicated_volume_record_store records(volume);
    ec2::volume_record v;
    v._id = 0x1234;
    v._account = "111122223333";
    v._zone = "us-east-1a";
    v._size_gib = 8;
    v._kms_key = "arn:aws:kms:us-east-1:111122223333:key/k";
    BOOST_TEST(
        (records.submit(ec2::put_volume_command{._record = v}) == ec2::volume_record_status::ok));
    bool found = false;
    records.read([&](const ec2::volume_record_state_machine& sm) {
        found = sm.find("111122223333", 0x1234) != nullptr;
    });
    BOOST_TEST(found);

    // Records and the master's spaces survive a snapshot of the group.
    ec2::data_state_machine copy;
    copy.restore_from_snapshot(state_of(volume), 9);
    BOOST_TEST((copy.kind() == ec2::group_kind::volume));
    BOOST_TEST(copy.volume_records().find("111122223333", 0x1234) != nullptr);
    BOOST_TEST((copy.get_state() == state_of(volume)));

    // A group that cannot commit: no status, which the service retries.
    flaky_group down(ec2::group_kind::volume);
    down._down = true;
    ec2::replicated_volume_record_store none(down);
    BOOST_TEST(!none.submit(ec2::put_volume_command{._record = v}).has_value());
}

BOOST_AUTO_TEST_CASE(khold_commits_into_its_own_record_space) {
    // Task 12a-3d: khold's hosted controller commits through core's
    // record_commit into the group's khold space, which hold never sees.
    ec2::local_data_group volume(ec2::group_kind::volume);
    const auto commit = ec2::space_records_commit(volume, ec2::volume_backend_space::khold);
    const auto khold = ec2::volume_records_read(volume, ec2::volume_backend_space::khold);
    const auto hold = ec2::volume_records_read(volume, ec2::volume_backend_space::hold);
    kythira::record_batch b{._base = 0, ._taken = 5, ._puts = {}, ._erases = {}};
    b._puts.emplace_back("h/0000000000000001", std::vector<std::byte>{std::byte{1}});
    BOOST_TEST((commit(b) == kythira::record_status::ok));
    const auto view = khold();
    BOOST_REQUIRE(view.has_value());
    BOOST_TEST(view->_version == 1U);
    BOOST_TEST(view->_records.contains("h/0000000000000001"));
    BOOST_REQUIRE(hold().has_value());
    BOOST_TEST(hold()->_records.empty());
    // The same base again is stale; an erase of a missing key invalid.
    BOOST_TEST((commit(b) == kythira::record_status::stale));
    kythira::record_batch e{._base = 1, ._taken = 6, ._puts = {}, ._erases = {"h/missing"}};
    BOOST_TEST((commit(e) == kythira::record_status::invalid));
    // A group that cannot commit: no status.
    flaky_group down(ec2::group_kind::volume);
    down._down = true;
    BOOST_TEST(!ec2::space_records_commit(down, ec2::volume_backend_space::khold)(b).has_value());
}

namespace {

/// A backend that answers with what it was told to, and records calls.
class scripted_backend final : public ec2::volume_backend {
public:
    auto create(const ec2::volume_spec& s) -> ec2::volume_refusal override {
        last = s;
        calls.emplace_back("create");
        return answer;
    }
    auto destroy(std::uint64_t id) -> ec2::volume_refusal override {
        last._id = id;
        calls.emplace_back("destroy");
        return answer;
    }
    auto modify(const ec2::volume_spec& s) -> ec2::volume_refusal override {
        last = s;
        calls.emplace_back("modify");
        return answer;
    }
    auto enable_io(std::uint64_t id) -> ec2::volume_refusal override {
        last._id = id;
        calls.emplace_back("enable_io");
        return answer;
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<ec2::volume_condition> override {
        if (id != 7) {
            return std::nullopt;
        }
        return cond;
    }
    auto attach(const kythira::block_attach_spec& a) -> kythira::block_attach_result override {
        attached = a;
        calls.emplace_back("attach");
        if (answer != ec2::volume_refusal::none) {
            return answer;
        }
        return 42U;
    }
    auto detach(std::uint64_t volume, std::uint64_t attachment) -> ec2::volume_refusal override {
        attached._volume = volume;
        attached._attachment = attachment;
        calls.emplace_back("detach");
        return answer;
    }
    ec2::volume_refusal answer = ec2::volume_refusal::none;
    kythira::block_attach_spec attached{};
    ec2::volume_spec last{};
    ec2::volume_condition cond{};
    std::vector<std::string> calls;
};

}  // namespace

BOOST_AUTO_TEST_CASE(backend_calls_reach_the_leader_and_back) {
    scripted_backend leader;
    std::size_t sent = 0;
    ec2::forwarded_volume_backend follower(
        [&](const std::vector<std::byte>& call) -> std::optional<std::vector<std::byte>> {
            ++sent;
            return ec2::serve_volume_call(leader, call);
        });
    ec2::volume_spec s{._id = 5,
                       ._lineage = 6,
                       ._capacity_blocks = 1U << 21U,
                       ._provisioned = true,
                       ._iops = 3000,
                       ._mib_per_s = 125,
                       ._multi_attach = true};
    leader.answer = ec2::volume_refusal::no_placement;
    BOOST_TEST((follower.create(s) == ec2::volume_refusal::no_placement));
    BOOST_TEST(leader.last._lineage == 6U);
    BOOST_TEST(leader.last._iops == 3000U);
    BOOST_TEST(leader.last._mib_per_s == 125U);
    BOOST_TEST(leader.last._multi_attach);
    BOOST_TEST(leader.last._provisioned);
    leader.answer = ec2::volume_refusal::busy;
    BOOST_TEST((follower.modify(s) == ec2::volume_refusal::busy));
    leader.answer = ec2::volume_refusal::none;
    BOOST_TEST((follower.destroy(9) == ec2::volume_refusal::none));
    BOOST_TEST(leader.last._id == 9U);
    BOOST_TEST((follower.enable_io(10) == ec2::volume_refusal::none));
    BOOST_TEST(leader.last._id == 10U);
    BOOST_TEST(
        (leader.calls == std::vector<std::string>{"create", "modify", "destroy", "enable_io"}));

    leader.cond = ec2::volume_condition{._members = 3,
                                        ._reported = 2,
                                        ._in_sync = 2,
                                        ._replicas = 3,
                                        ._attachments = 1,
                                        ._capacity_blocks = 99,
                                        ._serving = true,
                                        ._io_suspended = false,
                                        ._impaired = true,
                                        ._loss_possible = false};
    const auto c = follower.condition(7);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->_members == 3U);
    BOOST_TEST(c->_reported == 2U);
    BOOST_TEST(c->_attachments == 1U);
    BOOST_TEST(c->_capacity_blocks == 99U);
    BOOST_TEST(c->_serving);
    BOOST_TEST(c->_impaired);
    BOOST_TEST(!c->_loss_possible);
    BOOST_TEST(!follower.condition(8).has_value());

    // A call that does not decode is refused on the leader, untouched.
    BOOST_TEST((ec2::decode_volume_refusal(ec2::serve_volume_call(leader, bytes("x"))) ==
                ec2::volume_refusal::other));
    auto truncated = ec2::encode_volume_call(ec2::volume_call::create, s);
    truncated.pop_back();
    BOOST_TEST((ec2::decode_volume_refusal(ec2::serve_volume_call(leader, truncated)) ==
                ec2::volume_refusal::other));
    BOOST_TEST(leader.calls.size() == 4U);

    // No leader, or an answer that does not decode: retry, never a state.
    ec2::forwarded_volume_backend lost(
        [](const std::vector<std::byte>&) -> std::optional<std::vector<std::byte>> {
            return std::nullopt;
        });
    BOOST_TEST((lost.create(s) == ec2::volume_refusal::unavailable));
    BOOST_TEST(!lost.condition(7).has_value());
    ec2::forwarded_volume_backend garbled(
        [](const std::vector<std::byte>&) -> std::optional<std::vector<std::byte>> {
            return std::vector<std::byte>{std::byte{1}, std::byte{0xEE}};
        });
    BOOST_TEST((garbled.destroy(1) == ec2::volume_refusal::unavailable));
}

BOOST_AUTO_TEST_CASE(attachments_reach_the_leader_and_back) {
    scripted_backend leader;
    ec2::forwarded_volume_backend follower(
        [&](const std::vector<std::byte>& call) -> std::optional<std::vector<std::byte>> {
            return ec2::serve_volume_call(leader, call);
        });
    const auto g =
        follower.attach({._volume = 5, ._attachment = 6, ._server = 7, ._read_only = true});
    BOOST_REQUIRE(g.has_value());
    BOOST_TEST(*g == 42U);
    BOOST_TEST(leader.attached._volume == 5U);
    BOOST_TEST(leader.attached._attachment == 6U);
    BOOST_TEST(leader.attached._server == 7U);
    BOOST_TEST(leader.attached._read_only);
    leader.answer = ec2::volume_refusal::attached;
    const auto refused = follower.attach({._volume = 5, ._attachment = 8, ._server = 7});
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error() == ec2::volume_refusal::attached));
    leader.answer = ec2::volume_refusal::none;
    BOOST_TEST((follower.detach(5, 6) == ec2::volume_refusal::none));
    BOOST_TEST(leader.attached._attachment == 6U);
    BOOST_TEST((leader.calls == std::vector<std::string>{"attach", "attach", "detach"}));
    auto truncated = ec2::encode_volume_attach({._volume = 5, ._attachment = 6, ._server = 7});
    truncated.pop_back();
    BOOST_TEST((ec2::decode_volume_attach(ec2::serve_volume_call(leader, truncated)).error() ==
                ec2::volume_refusal::other));
    ec2::forwarded_volume_backend lost(
        [](const std::vector<std::byte>&) -> std::optional<std::vector<std::byte>> {
            return std::nullopt;
        });
    BOOST_TEST((lost.attach({._volume = 5, ._attachment = 6, ._server = 7}).error() ==
                ec2::volume_refusal::unavailable));
    BOOST_TEST((lost.detach(5, 6) == ec2::volume_refusal::unavailable));
}

BOOST_AUTO_TEST_CASE(the_volume_master_follows_the_groups_leadership) {
    ec2::local_data_group volume(ec2::group_kind::volume);
    ec2::dropping_volume_sink sink;
    bool leads = false;
    std::int64_t ms = 0;
    ec2::volume_host host(
        volume, sink, [&] { return leads; }, [&] { return leads; }, ec2::volume_backend_classes{},
        [&] { return kythira::ec2::ak_master::Time{ms}; });

    // Not leading: no master, every call is retried elsewhere.
    host.step();
    BOOST_TEST(!host.leading());
    const ec2::volume_spec s{._id = 0x55,
                             ._lineage = 0x55,
                             ._capacity_blocks = 1U << 21U,
                             ._iops = 3000,
                             ._mib_per_s = 125};
    BOOST_TEST((host.backend().create(s) == ec2::volume_refusal::unavailable));
    BOOST_TEST(!host.backend().condition(0x55).has_value());

    // Leading: the master is rebuilt from the group and answers; with no
    // storage server registered, nothing can be placed.
    leads = true;
    host.step();
    BOOST_TEST(host.leading());
    BOOST_TEST(host.takeovers() == 1U);
    BOOST_TEST((host.backend().create(s) == ec2::volume_refusal::no_placement));
    BOOST_TEST((host.backend().destroy(0x55) == ec2::volume_refusal::unknown));
    ms += 1000;
    host.step();
    BOOST_TEST(host.takeovers() == 1U);

    // Through the backend the volume operations use on any member.
    scripted_backend remote;
    remote.answer = ec2::volume_refusal::busy;
    ec2::leader_volume_backend any([&] { return leads; }, host.backend(), remote);
    BOOST_TEST((any.create(s) == ec2::volume_refusal::no_placement));
    leads = false;
    BOOST_TEST((any.create(s) == ec2::volume_refusal::busy));

    // Losing leadership drops the master; taking it back rebuilds it.
    host.step();
    BOOST_TEST(!host.leading());
    BOOST_TEST((host.backend().create(s) == ec2::volume_refusal::unavailable));
    leads = true;
    host.step();
    BOOST_TEST(host.takeovers() == 2U);

    // A group that cannot commit the barrier: no master until it can.
    flaky_group down(ec2::group_kind::volume);
    down._down = true;
    ec2::volume_host stuck(
        down, sink, [] { return true; }, [] { return true; }, ec2::volume_backend_classes{},
        [&] { return kythira::ec2::ak_master::Time{ms}; });
    stuck.step();
    BOOST_TEST(!stuck.leading());
    BOOST_TEST(stuck.failed_takeovers() == 1U);
    down._down = false;
    stuck.step();
    BOOST_TEST(stuck.leading());
    BOOST_TEST(sink.dropped() == 0U);
}
