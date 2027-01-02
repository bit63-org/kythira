// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The helm relay (`.kiro/specs/metal-host-lifecycle/` task 16b): how
// kythira metal reaches a host's helm through the EC2 module.
//
// - host_power orders go through the outbox: recorded with the server's
//   next sequence number, signed as a HostPower frame, sent as link record
//   host_power in order with the envelopes, and closed by helm's outcome;
// - the server group refuses a body or a frame that is not the order;
// - helm's identity, service VM states and sanitize results are kept
//   apart from the report list, survive inventories, snapshots and leader
//   changes, and restore empty from a version 3 snapshot;
// - the relay's JSON wire: Power, ServiceVm and Status, idempotent by
//   origin, with every error it answers;
// - power policies (az-cold-start task 2c): a signed power_policy frame,
//   a new version only when the timing changes, sent on every connection
//   and kept by helm, refused outside helm's rules or with no key;
// - service VM layouts and boot images (metal task 16c-3): signed
//   service_vm_layout and boot_image frames (version 2 when a model
//   profile is named), a new generation or assignment only on a change,
//   kept by helm, refused where helm would refuse them.

#define BOOST_TEST_MODULE ec2_helm_relay_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_helm_relay.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_sim_fleet.hpp>

#include "ec2_fleet_test_support.hpp"
#include "ec2_signing_test_support.hpp"
#include "helm/mailbox.hpp"
#include "proto/boot_image.hpp"
#include "proto/host_image.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/power_policy.hpp"
#include "proto/report.hpp"
#include "proto/service_vm_layout.hpp"

#include <boost/json.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace mb = ak::helm::mailbox;
using namespace kythira::ec2::test::fleet;

namespace {

auto test_signer() -> std::unique_ptr<ec2::local_signer> {
    auto s = std::make_unique<ec2::local_signer>();
    BOOST_REQUIRE(s->add("k1", ec2::test::fixed<32>(ec2::test::rfc_test1_secret)));
    return s;
}

auto local_key1() -> ec2::signing_key {
    return {._key_id = key1,
            ._public = ec2::test::fixed<32>(ec2::test::rfc_test1_public),
            ._backend = ec2::key_backend::local,
            ._ref = "k1",
            ._state = ec2::key_state::signing};
}

auto power(p::HostPowerAction a, bool force, std::string origin) -> ec2::record_command_command {
    return {._server_id = s7,
            ._type = ec2::k_host_power_command,
            ._body = ec2::host_power_body(a, force),
            ._origin = std::move(origin)};
}

auto create_vm(std::uint64_t vm) -> ec2::record_command_command {
    return {._server_id = s7,
            ._type = static_cast<std::uint16_t>(mb::Type::create_vm),
            ._body = mb::encode_body(mb::CreateVm{.vm_id = vm, .vcpus = 1, .memory_mib = 256}),
            ._origin = "test/" + std::to_string(vm)};
}

/// A group, its signer and a relay context over them.
struct relay_world {
    group_cluster g;
    std::unique_ptr<ec2::local_signer> signer = test_signer();
    std::optional<ec2::signing_key> key = local_key1();
    bool fail_propose = false;

    relay_world() { g.run(register_cmd(s7)); }

    auto ctx() -> ec2::helm_relay_context {
        return {
            ._propose = [this](std::uint64_t s,
                               std::vector<std::byte> c) -> std::optional<std::vector<std::byte>> {
                if (fail_propose) {
                    return std::nullopt;
                }
                return g.propose(s, std::move(c));
            },
            ._read = [this](std::uint64_t s) -> std::optional<ec2::server_record> {
                const auto* r = g.leader.server(s);
                if (r == nullptr) {
                    return std::nullopt;
                }
                return *r;
            },
            ._signing_key = [this] { return key; },
            ._signer = signer.get()};
    }

    auto call(const boost::json::object& body) -> std::pair<int, boost::json::object> {
        const auto r = ec2::accept_helm_relay(boost::json::serialize(body), ctx());
        const auto v = boost::json::parse(r._body);
        BOOST_REQUIRE(v.is_object());
        return {r._status, v.get_object()};
    }
};

auto kvm_identity() -> p::HardwareIdentity {
    p::HardwareIdentity h;
    h.ek_hash.fill(std::byte{0xAB});
    h.board_serial = p::identity_text("SN-7");
    h.memory_bytes = 1ULL << 36U;
    h.cpu_count = 32;
    h.profile = p::Profile::kvm;
    h.key_custody = p::KeyCustody::tpm;
    h.service_vms = 1;
    h.split = p::split_held;
    h.slots = {{.slot = 0, .kind = p::SlotKind::storage, .serial = p::identity_text("B0")}};
    h.drives = {{.slot = 0, .size_bytes = 1ULL << 40U, .serial = p::identity_text("D0")}};
    return h;
}

}  // namespace

// ---- the outbox -------------------------------------------------------------

BOOST_AUTO_TEST_CASE(host_power_goes_out_signed_in_sequence_with_the_envelopes) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    BOOST_TEST(g.run(create_vm(1))._seq == 1U);
    BOOST_TEST(g.run(power(p::HostPowerAction::cycle, true, "metal/cycle"))._seq == 2U);
    BOOST_TEST(g.run(create_vm(3))._seq == 3U);
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    BOOST_TEST(ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) == 3U);
    // The stored order is a HostPower frame helm verifies.
    const auto& frame = g.leader.server(s7)->_commands.at(2)._envelope;
    const auto order = p::decode_host_power(frame);
    BOOST_REQUIRE(order.has_value());
    BOOST_TEST(order->seq == 2U);
    BOOST_TEST(order->server_id == s7);
    BOOST_TEST(order->key_id == key1);
    BOOST_TEST((order->action == p::HostPowerAction::cycle));
    BOOST_TEST(order->force);
    BOOST_TEST(ec2::ed25519_verify(ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                   p::host_lifecycle_signed_bytes(frame), order->signature));
    helm.connect(*backend, 0);
    helm.pump(1);
    helm.pump(2);
    BOOST_TEST((helm.hull()._executed == std::vector<std::uint64_t>{1, 2, 3}));
    BOOST_TEST((helm.hull()._power == std::vector<p::HostPowerAction>{p::HostPowerAction::cycle}));
    std::vector<p::RecordType> kinds;
    for (const auto& r : helm.received()) {
        if (r.type == p::RecordType::envelope || r.type == p::RecordType::host_power) {
            kinds.push_back(r.type);
        }
    }
    BOOST_TEST(
        (kinds == std::vector<p::RecordType>{p::RecordType::envelope, p::RecordType::host_power,
                                             p::RecordType::envelope}));
    const auto* rec = g.leader.server(s7);
    BOOST_TEST(rec->_commands.empty());
    BOOST_REQUIRE(rec->_outcomes.size() == 3U);
    BOOST_TEST(rec->_outcomes[1]._type == ec2::k_host_power_command);
    BOOST_TEST(rec->_outcomes[1]._origin == "metal/cycle");
    BOOST_TEST(rec->_outcomes[1]._status == static_cast<std::uint16_t>(p::CommandStatus::ok));
    // An order helm accepted shows that it accepted the key.
    BOOST_TEST(rec->_accepted_keys.contains(key1));
}

BOOST_AUTO_TEST_CASE(helm_refuses_power_off_under_running_vms_unless_forced) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    auto backend = g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    g.run(create_vm(1));
    g.run(power(p::HostPowerAction::off, false, "metal/off"));
    g.run(power(p::HostPowerAction::off, true, "metal/off-forced"));
    const auto propose = [&g](std::uint64_t s, std::vector<std::byte> c) {
        return g.propose(s, std::move(c));
    };
    BOOST_TEST(ec2::sign_pending(*signer, local_key1(), *g.leader.server(s7), propose) == 3U);
    helm.connect(*backend, 0);
    helm.pump(1);
    helm.pump(2);
    const auto* rec = g.leader.server(s7);
    BOOST_REQUIRE(rec->_outcomes.size() == 3U);
    BOOST_TEST(rec->_outcomes[1]._status == static_cast<std::uint16_t>(p::CommandStatus::conflict));
    BOOST_TEST(rec->_outcomes[2]._status == static_cast<std::uint16_t>(p::CommandStatus::ok));
    BOOST_TEST((helm.hull()._power == std::vector<p::HostPowerAction>{p::HostPowerAction::off}));
}

BOOST_AUTO_TEST_CASE(a_power_order_and_its_frame_must_be_what_was_recorded) {
    group_cluster g;
    g.run(register_cmd(s7));
    auto signer = test_signer();
    using st = ec2::server_group_status;
    // Bodies that are not an order.
    for (const auto& body :
         std::vector<std::vector<std::byte>>{{},
                                             {std::byte{1}},
                                             {std::byte{1}, std::byte{0}, std::byte{0}},
                                             {std::byte{0}, std::byte{0}},
                                             {std::byte{5}, std::byte{0}},
                                             {std::byte{1}, std::byte{2}}}) {
        auto c = power(p::HostPowerAction::on, false, "metal/bad");
        c._body = body;
        BOOST_TEST((g.run(c)._status == st::invalid));
    }
    BOOST_TEST(g.run(power(p::HostPowerAction::hold, false, "metal/hold"))._seq == 1U);
    const auto& rec = g.leader.server(s7)->_commands.at(1);
    const auto sign_as = [&](p::HostPowerAction a, bool force, std::uint64_t seq) {
        auto other = rec;
        other._body = ec2::host_power_body(a, force);
        return *ec2::sign_envelope(*signer, local_key1(), s7, seq, other);
    };
    BOOST_TEST(
        (g.run(ec2::store_envelope_command{s7, 1, key1, sign_as(p::HostPowerAction::on, false, 1)})
             ._status == st::mismatch));
    BOOST_TEST(
        (g.run(ec2::store_envelope_command{s7, 1, key1, sign_as(p::HostPowerAction::hold, true, 1)})
             ._status == st::mismatch));
    BOOST_TEST((
        g.run(ec2::store_envelope_command{s7, 1, key1, sign_as(p::HostPowerAction::hold, false, 2)})
            ._status == st::mismatch));
    // An envelope is not a power frame.
    auto as_vm = rec;
    as_vm._type = static_cast<std::uint16_t>(mb::Type::create_vm);
    as_vm._body = mb::encode_body(mb::CreateVm{.vm_id = 1, .vcpus = 1, .memory_mib = 256});
    BOOST_TEST((g.run(ec2::store_envelope_command{
                          s7, 1, key1, *ec2::sign_envelope(*signer, local_key1(), s7, 1, as_vm)})
                    ._status == st::mismatch));
    const auto good = sign_as(p::HostPowerAction::hold, false, 1);
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, 2, good})._status == st::mismatch));
    BOOST_TEST((g.run(ec2::store_envelope_command{s7, 1, key1, good})._status == st::ok));
}

// ---- reports ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(identity_and_service_vm_reports_outlive_inventories_and_leaders) {
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(ec2::link_up_command{s7, 5, 0});
    std::uint64_t seq = 0;
    std::vector<std::vector<std::byte>> reports;
    reports.push_back(report_bytes(s7, ++seq, kvm_identity()));
    p::ServiceVmStateReport vm{.service = p::ServiceKind::s3_storage,
                               .state = p::ServiceVmState::restarting,
                               .restarts = 1,
                               .drives = 2,
                               .split = p::split_held,
                               .cpus = 4,
                               .memory_mib = 8192};
    std::ranges::copy(std::string_view{"0000:41:00.2"}, vm.network.begin());
    reports.push_back(report_bytes(s7, ++seq, vm));
    vm.state = p::ServiceVmState::running;
    reports.push_back(report_bytes(s7, ++seq, vm));
    for (std::size_t i = 0; i < ec2::k_max_sanitized + 3; ++i) {
        reports.push_back(report_bytes(
            s7, ++seq,
            p::DriveSanitizedReport{.service = p::ServiceKind::s3_storage,
                                    .result = p::ServiceVmSanitize::ok,
                                    .action = 4,
                                    .serial = p::identity_text("D" + std::to_string(i))}));
    }
    reports.push_back(report_bytes(s7, ++seq, inventory(5, {})));
    g.run(ec2::submit_reports_command{s7, 5, 1, reports});
    const auto check = [](const ec2::server_group_state_machine& sm) {
        const auto id = sm.hardware_identity(s7);
        BOOST_REQUIRE(id.has_value());
        BOOST_TEST((id->key_custody == p::KeyCustody::tpm));
        BOOST_TEST(id->service_vms == 1U);
        BOOST_TEST(id->split == p::split_held);
        const auto vms = ec2::service_vm_states_of(*sm.server(s7));
        BOOST_REQUIRE(vms.size() == 1U);
        BOOST_TEST((vms[0].state == p::ServiceVmState::running));
        const auto drives = ec2::sanitized_drives_of(*sm.server(s7));
        BOOST_REQUIRE(drives.size() == ec2::k_max_sanitized);
        BOOST_TEST(p::identity_text_view(drives.front().serial) == "D3");
        // The inventory cleared the report list, not these.
        BOOST_TEST(sm.server(s7)->_reports.empty());
    };
    check(g.leader);
    g.change_leader();
    check(g.leader);
    g.take_snapshot();
    g.change_leader();
    check(g.leader);
}

BOOST_AUTO_TEST_CASE(older_snapshots_restore_without_the_newer_fields) {
    group_cluster g;
    g.run(register_cmd(s7));
    g.run(create_vm(1));
    const auto v7 = g.leader.get_state();
    // Version 7 appended per reservation its volume functions: nothing
    // with no reservations, so version 6 is the same bytes.
    auto v6 = v7;
    v6[0] = std::byte{6};
    // Version 6 appended, per server after the storage modes, the block
    // slot (u8) and function count (u16), and per reservation its block
    // functions (none here): 3 bytes before the storage policy's 7.
    BOOST_REQUIRE(v6.size() > 25U);
    BOOST_REQUIRE(
        std::all_of(v6.end() - 25, v6.end(), [](std::byte b) { return b == std::byte{0}; }));
    std::vector<std::byte> v5(v6.begin(), v6.end() - 10);
    v5.insert(v5.end(), v6.end() - 7, v6.end());
    v5[0] = std::byte{5};
    // Version 5 appended, per server, admitted, refused and cordoned
    // (3 bytes), and after the servers the storage policy (3 bytes) and
    // its change count (u32): 10 bytes, all zero here with one server.
    // Version 4 appended before them, per server: identity bytes (u32
    // length), service VM count (u32) and sanitized count (u32), all
    // empty here.
    std::vector<std::byte> v4(v5.begin(), v5.end() - 10);
    v4[0] = std::byte{4};
    std::vector<std::byte> v3(v5.begin(), v5.end() - 22);
    v3[0] = std::byte{3};
    for (const auto* old : {&v6, &v5, &v4, &v3}) {
        ec2::server_group_state_machine restored;
        restored.restore_from_snapshot(*old, 9);
        BOOST_TEST((restored.get_state() == v7));
        BOOST_TEST(!restored.storage_policy_now()._set);
    }
    ec2::server_group_state_machine restored;
    v3[0] = std::byte{2};
    BOOST_CHECK_THROW(restored.restore_from_snapshot(v3, 9), ec2::ec2_codec_error);
    auto v8 = v7;
    v8[0] = std::byte{8};
    BOOST_CHECK_THROW(restored.restore_from_snapshot(v8, 9), ec2::ec2_codec_error);
}

// ---- the relay ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(the_relay_records_signs_and_answers_power_orders) {
    relay_world w;
    const auto [st, body] =
        w.call({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", "metal:host:7:on"}});
    BOOST_TEST(st == 200);
    BOOST_TEST(body.at("Seq").to_number<std::uint64_t>() == 1U);
    BOOST_TEST(body.at("Signed").as_bool());
    // A retry with the same origin records nothing new.
    const auto [st2, again] = w.call({{"Op", "Power"},
                                      {"Server", s7},
                                      {"Action", "on"},
                                      {"Force", false},
                                      {"Origin", "metal:host:7:on"}});
    BOOST_TEST(st2 == 200);
    BOOST_TEST(again.at("Seq").to_number<std::uint64_t>() == 1U);
    BOOST_TEST(w.g.leader.server(s7)->_commands.size() == 1U);
    // Without a signing key the order is recorded, not signed.
    w.key.reset();
    const auto [st3, unsigned_] = w.call(
        {{"Op", "Power"}, {"Server", s7}, {"Action", "off"}, {"Origin", "metal:host:7:off"}});
    BOOST_TEST(st3 == 200);
    BOOST_TEST(unsigned_.at("Seq").to_number<std::uint64_t>() == 2U);
    BOOST_TEST(!unsigned_.at("Signed").as_bool());
    const auto [sst, status] =
        w.call({{"Op", "Status"}, {"Server", s7}, {"OriginPrefix", "metal:"}});
    BOOST_TEST(sst == 200);
    const auto& pending = status.at("Pending").as_array();
    BOOST_REQUIRE(pending.size() == 2U);
    BOOST_TEST(pending[0].at("Signed").as_bool());
    BOOST_TEST(!pending[1].at("Signed").as_bool());
    BOOST_TEST(pending[1].at("Command").as_int64() == ec2::k_host_power_command);
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
BOOST_AUTO_TEST_CASE(the_relay_sanitizes_a_service_vm_and_reports_what_helm_said) {
    relay_world w;
    auto backend = w.g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.hull()._service_vms[2] = mb::ServiceVmRunState::running;
    helm.hull()._service_vm_drives[2] = {"S3D0", "S3D1    "};
    helm.connect(*backend, 0);
    helm.report(kvm_identity());
    helm.pump(1);
    const auto [st, body] = w.call({{"Op", "ServiceVm"},
                                    {"Server", s7},
                                    {"Service", "s3_storage"},
                                    {"Action", "sanitize"},
                                    {"Origin", "metal:host:7:sanitize"}});
    BOOST_TEST(st == 200);
    BOOST_TEST(body.at("Signed").as_bool());
    for (int i = 2; i < 6; ++i) {
        helm.pump(i);
    }
    // The khold VM is not on this host.
    (void)w.call({{"Op", "ServiceVm"},
                  {"Server", s7},
                  {"Service", "khold"},
                  {"Action", "status"},
                  {"Origin", "metal:host:7:khold"}});
    (void)w.call({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", "other:on"}});
    for (int i = 6; i < 10; ++i) {
        helm.pump(i);
    }
    const auto [sst, s] = w.call({{"Op", "Status"}, {"Server", s7}, {"OriginPrefix", "metal:"}});
    BOOST_TEST(sst == 200);
    BOOST_TEST(s.at("State").as_string() == "up");
    BOOST_TEST(s.at("Connected").as_bool());
    BOOST_TEST(s.at("Pending").as_array().empty());
    const auto& outcomes = s.at("Outcomes").as_array();
    BOOST_REQUIRE(outcomes.size() == 2U);  // "other:on" is not metal's
    BOOST_TEST(outcomes[0].at("Origin").as_string() == "metal:host:7:sanitize");
    BOOST_TEST(outcomes[0].at("Status").as_int64() == 0);
    BOOST_TEST(outcomes[0].at("Command").as_int64() ==
               static_cast<std::int64_t>(mb::Type::service_vm));
    BOOST_TEST(outcomes[1].at("Status").as_int64() ==
               static_cast<std::int64_t>(p::CommandStatus::unknown_device));
    const auto& id = s.at("Identity").as_object();
    BOOST_TEST(id.at("Profile").as_string() == "kvm");
    BOOST_TEST(id.at("KeyCustody").as_string() == "tpm");
    BOOST_TEST(id.at("ServiceVms").as_int64() == 1);
    BOOST_TEST(id.at("Split").as_int64() == 1);
    BOOST_TEST(id.at("BoardSerial").as_string() == "SN-7");
    std::string ek;
    for (int i = 0; i < 32; ++i) {
        ek += "ab";
    }
    BOOST_TEST(id.at("EkHash").as_string() == ek);
    BOOST_TEST(id.at("Drives").as_array().size() == 1U);
    const auto& vms = s.at("ServiceVms").as_array();
    BOOST_REQUIRE(vms.size() == 1U);
    BOOST_TEST(vms[0].at("Service").as_string() == "s3_storage");
    BOOST_TEST(vms[0].at("State").as_string() == "stopped");
    BOOST_TEST(vms[0].at("Network").as_string() == "port");
    const auto& drives = s.at("Sanitized").as_array();
    BOOST_REQUIRE(drives.size() == 2U);
    BOOST_TEST(drives[0].at("Serial").as_string() == "S3D0");
    BOOST_TEST(drives[1].at("Result").as_string() == "ok");
    BOOST_TEST(drives[1].at("Serial").as_string() == "S3D1");  // padding trimmed
    // A new sanitize drops the last one's results before any of its own.
    w.key.reset();
    (void)w.call({{"Op", "ServiceVm"},
                  {"Server", s7},
                  {"Service", "s3_storage"},
                  {"Action", "sanitize"},
                  {"Origin", "metal:host:7:sanitize-2"}});
    const auto [st2, s2] = w.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(st2 == 200);
    BOOST_TEST(s2.at("Sanitized").as_array().empty());
}
#else
// Without cardless host support (antikythera's cardless-host-option,
// Requirement 3.2): no service VM order, and no power cycle or off that
// helm on a kvm host would hand to hull. A card's power path stays.
BOOST_AUTO_TEST_CASE(a_build_without_cardless_hosts_refuses_their_orders) {
    relay_world w;
    auto backend = w.g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    helm.connect(*backend, 0);
    helm.report(kvm_identity());
    helm.pump(1);
    const auto refused = [&w](const boost::json::object& o) {
        const auto [st, body] = w.call(o);
        BOOST_TEST(st == 409);
        BOOST_TEST(body.at("Error").as_string() == "NotEnabled");
        BOOST_TEST(
            std::string_view(body.at("Message").as_string()).find(ec2::k_cardless_hosts_off) !=
            std::string_view::npos);
    };
    refused({{"Op", "ServiceVm"},
             {"Server", s7},
             {"Service", "s3_storage"},
             {"Action", "status"},
             {"Origin", "metal:host:7:status"}});
    refused({{"Op", "Power"}, {"Server", s7}, {"Action", "cycle"}, {"Origin", "metal:cycle"}});
    refused({{"Op", "Power"}, {"Server", s7}, {"Action", "off"}, {"Origin", "metal:off"}});
    BOOST_TEST(w.g.leader.server(s7)->_commands.empty());
    // Power on and hold go to helm itself, as on a card.
    BOOST_TEST(
        w.call({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", "metal:on"}}).first ==
        200);
    // A server whose helm is on a card (no identity reported here) cycles.
    w.g.run(register_cmd(s8));
    BOOST_TEST(
        w.call({{"Op", "Power"}, {"Server", s8}, {"Action", "cycle"}, {"Origin", "metal:8:cycle"}})
            .first == 200);
}
#endif

BOOST_AUTO_TEST_CASE(the_relay_refuses_what_it_cannot_record) {
    relay_world w;
    const auto code = [&w](const boost::json::object& o) {
        const auto [st, body] = w.call(o);
        if (st != 200) {
            BOOST_TEST(body.contains("Error"));
            BOOST_TEST(body.contains("Message"));
        }
        return st;
    };
    BOOST_TEST(ec2::accept_helm_relay("not json", w.ctx())._status == 400);
    BOOST_TEST(ec2::accept_helm_relay("[1]", w.ctx())._status == 400);
    BOOST_TEST(code({{"Op", "Reboot"}, {"Server", s7}}) == 400);
    BOOST_TEST(code({{"Server", s7}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", ""}}) == 400);
    BOOST_TEST(code({{"Op", "Power"},
                     {"Server", s7},
                     {"Action", "on"},
                     {"Origin", std::string(ec2::k_max_relay_origin + 1, 'o')}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s7}, {"Action", "reset"}, {"Origin", "o"}}) ==
               400);
    BOOST_TEST(code({{"Op", "Power"},
                     {"Server", s7},
                     {"Action", "on"},
                     {"Force", "yes"},
                     {"Origin", "o"}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", 0}, {"Action", "on"}, {"Origin", "o"}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", -7}, {"Action", "on"}, {"Origin", "o"}}) == 400);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", "7"}, {"Action", "on"}, {"Origin", "o"}}) == 400);
    // Refused as unknown with cardless hosts built, as not enabled without.
    constexpr int bad_service_vm = ec2::k_cardless_hosts_built ? 400 : 409;
    BOOST_TEST(code({{"Op", "ServiceVm"},
                     {"Server", s7},
                     {"Service", "hold"},
                     {"Action", "stop"},
                     {"Origin", "o"}}) == bad_service_vm);
    BOOST_TEST(code({{"Op", "ServiceVm"},
                     {"Server", s7},
                     {"Service", "khold"},
                     {"Action", "wipe"},
                     {"Origin", "o"}}) == bad_service_vm);
    BOOST_TEST(code({{"Op", "Status"}, {"Server", s7}, {"OriginPrefix", 3}}) == 400);
    BOOST_TEST(code({{"Op", "Status"}, {"Server", s8}}) == 404);
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s8}, {"Action", "on"}, {"Origin", "o"}}) == 404);
    w.fail_propose = true;
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", "o"}}) == 503);
    w.fail_propose = false;
    w.g.run(ec2::declare_lost_command{s7, 1});
    BOOST_TEST(code({{"Op", "Power"}, {"Server", s7}, {"Action", "on"}, {"Origin", "o"}}) == 409);
    const auto [st, s] = w.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(st == 200);
    BOOST_TEST(s.at("State").as_string() == "lost");
    BOOST_TEST(s.at("Identity").is_null());
    // Nothing above recorded anything.
    BOOST_TEST(w.g.leader.server(s7)->_commands.empty());
}

// ---- power policies (az-cold-start task 2c) ------------------------------------

namespace {

auto policy_call(std::uint64_t server, int tier, int slot, int delay_s, int interval_ms,
                 int jitter_ms) -> boost::json::object {
    return {{"Op", "PowerPolicy"},
            {"Server", server},
            {"Tier", tier},
            {"Slot", slot},
            {"TierDelaySeconds", delay_s},
            {"SlotIntervalMs", interval_ms},
            {"MaxJitterMs", jitter_ms}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_relay_stores_a_signed_power_policy_that_helm_keeps) {
    relay_world w;
    auto backend = w.g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    const auto [st, body] = w.call(policy_call(s7, 1, 3, 60, 5000, 2000));
    BOOST_TEST(st == 200);
    BOOST_TEST(body.at("Version").as_int64() == 1);
    BOOST_TEST(body.at("Changed").as_bool());
    // A signed frame helm verifies, under the frame key, outside the
    // sequenced outbox: helm claims no sequence number for it.
    const auto* rec = w.g.leader.server(s7);
    BOOST_TEST(rec->_commands.empty());
    const auto& f = rec->_frames.at(std::string(ec2::k_power_policy_frame));
    BOOST_TEST(f._type == static_cast<std::uint16_t>(p::RecordType::power_policy));
    BOOST_TEST(f._version == 1U);
    const auto policy = p::decode_power_policy(f._payload);
    BOOST_REQUIRE(policy.has_value());
    BOOST_TEST(policy->server_id == s7);
    BOOST_TEST(policy->key_id == key1);
    BOOST_TEST(policy->tier == 1U);
    BOOST_TEST(policy->slot == 3U);
    BOOST_TEST(policy->tier_delay_s == 60U);
    BOOST_TEST(policy->slot_interval_ms == 5000U);
    BOOST_TEST(policy->max_jitter_ms == 2000U);
    BOOST_TEST(policy->time_floor == 0U);
    BOOST_TEST(ec2::ed25519_verify(ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                   p::power_policy_signed_bytes(f._payload), policy->signature));
    // The same timing again stores nothing new.
    const auto [st2, same] = w.call(policy_call(s7, 1, 3, 60, 5000, 2000));
    BOOST_TEST(st2 == 200);
    BOOST_TEST(same.at("Version").as_int64() == 1);
    BOOST_TEST(!same.at("Changed").as_bool());
    // helm keeps what the fleet sends on connecting.
    helm.connect(*backend, 0);
    helm.pump(1);
    BOOST_REQUIRE(helm.power_policy().has_value());
    BOOST_TEST(helm.power_policy()->policy_version == 1U);
    BOOST_TEST(helm.power_policy()->slot == 3U);
    // A change is a new version, which helm takes over the old.
    const auto [st3, moved] = w.call(policy_call(s7, 1, 4, 60, 5000, 2000));
    BOOST_TEST(st3 == 200);
    BOOST_TEST(moved.at("Version").as_int64() == 2);
    BOOST_TEST(moved.at("Changed").as_bool());
    helm.pump(2);
    BOOST_REQUIRE(helm.power_policy().has_value());
    BOOST_TEST(helm.power_policy()->policy_version == 2U);
    BOOST_TEST(helm.power_policy()->slot == 4U);
    // Status shows what is stored for the fleet to send.
    const auto [sst, s] = w.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(sst == 200);
    const auto& pp = s.at("PowerPolicy").as_object();
    BOOST_TEST(pp.at("Version").as_int64() == 2);
    BOOST_TEST(pp.at("Tier").as_int64() == 1);
    BOOST_TEST(pp.at("Slot").as_int64() == 4);
    BOOST_TEST(pp.at("TierDelaySeconds").as_int64() == 60);
    BOOST_TEST(pp.at("SlotIntervalMs").as_int64() == 5000);
    BOOST_TEST(pp.at("MaxJitterMs").as_int64() == 2000);
    // Kept across a leader change and a snapshot.
    w.g.change_leader();
    BOOST_TEST(ec2::stored_power_policy(*w.g.leader.server(s7))->policy_version == 2U);
}

BOOST_AUTO_TEST_CASE(a_power_policy_outside_helms_rules_or_unsigned_is_refused) {
    relay_world w;
    const auto code = [&w](const boost::json::object& o) {
        const auto [st, body] = w.call(o);
        if (st != 200) {
            BOOST_TEST(body.contains("Error"));
            BOOST_TEST(body.contains("Message"));
        }
        return st;
    };
    BOOST_TEST(code(policy_call(s7, 4, 0, 0, 5000, 2000)) == 400);        // tier 4
    BOOST_TEST(code(policy_call(s7, 3, 0, 1801, 5000, 2000)) == 400);     // delay > 30 min
    BOOST_TEST(code(policy_call(s7, 3, 0, 300, 30001, 2000)) == 400);     // interval > 30 s
    BOOST_TEST(code(policy_call(s7, 3, 0, 300, 5000, 30001)) == 400);     // jitter > 30 s
    BOOST_TEST(code(policy_call(s7, 3, 700, 300, 5000, 2000)) == 400);    // wait > an hour
    BOOST_TEST(code(policy_call(s7, 3, 65536, 300, 5000, 2000)) == 400);  // slot > u16
    BOOST_TEST(code(policy_call(s7, -1, 0, 300, 5000, 2000)) == 400);
    BOOST_TEST(code({{"Op", "PowerPolicy"}, {"Server", s7}, {"Tier", 1}}) == 400);
    BOOST_TEST(code(policy_call(s8, 1, 0, 60, 5000, 2000)) == 404);
    // The wait may be exactly an hour.
    BOOST_TEST(code(policy_call(s7, 3, 660, 300, 5000, 2000)) == 200);
    // With no signing key nothing is stored, and a retry with one stores it.
    w.key.reset();
    BOOST_TEST(code(policy_call(s7, 2, 0, 180, 5000, 2000)) == 503);
    BOOST_TEST(ec2::stored_power_policy(*w.g.leader.server(s7))->tier == 3U);
    w.key = local_key1();
    w.fail_propose = true;
    BOOST_TEST(code(policy_call(s7, 2, 0, 180, 5000, 2000)) == 503);
    w.fail_propose = false;
    BOOST_TEST(code(policy_call(s7, 2, 0, 180, 5000, 2000)) == 200);
    BOOST_TEST(ec2::stored_power_policy(*w.g.leader.server(s7))->policy_version == 2U);
    w.g.run(ec2::declare_lost_command{s7, 1});
    BOOST_TEST(code(policy_call(s7, 1, 0, 60, 5000, 2000)) == 409);
    // Status without a policy shows null.
    relay_world fresh;
    const auto [st, s] = fresh.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(st == 200);
    BOOST_TEST(s.at("PowerPolicy").is_null());
}

// ---- service VM layouts and boot images (metal task 16c-3) ---------------------

namespace {

auto hex_of(std::span<const std::byte> b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto x : b) {
        const auto v = std::to_integer<unsigned>(x);
        out.push_back(digits[v >> 4U]);
        out.push_back(digits[v & 0xFU]);
    }
    return out;
}

/// A hull descriptor the release pipeline could have signed (the relay
/// does not check the image key's signature: helm does).
auto hull_descriptor(std::uint64_t release, std::byte fill) -> std::vector<std::byte> {
    p::HostImage h{
        .key_id = 9, .image_version = release, .size = 4096, .kind = p::HostImageKind::hull};
    h.digest.fill(fill);
    h.signature.fill(std::byte{0x5A});
    auto d = p::encode_host_image(h);
    BOOST_REQUIRE(d.has_value());
    return *d;
}

auto layout_call(std::uint64_t server, std::string layout) -> boost::json::object {
    return {{"Op", "ServiceVmLayout"}, {"Server", server}, {"Layout", std::move(layout)}};
}

auto boot_call(std::uint64_t server, const std::vector<std::byte>& descriptor,
               std::optional<std::string> profile) -> boost::json::object {
    boost::json::object o{
        {"Op", "BootImage"}, {"Server", server}, {"Descriptor", hex_of(descriptor)}};
    if (profile) {
        o["ProfileSha256"] = *profile;
    }
    return o;
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_relay_stores_a_signed_service_vm_layout_that_helm_keeps) {
    relay_world w;
    auto backend = w.g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    const std::string lines = "service-vm khold cpus=4 memory=8192 drives=D0\n";
    const auto [st, body] = w.call(layout_call(s7, lines));
    BOOST_TEST(st == 200);
    BOOST_TEST(body.at("Generation").as_int64() == 1);
    BOOST_TEST(body.at("Changed").as_bool());
    const auto* rec = w.g.leader.server(s7);
    BOOST_TEST(rec->_commands.empty());
    const auto& f = rec->_frames.at(std::string(ec2::k_service_vm_layout_frame));
    BOOST_TEST(f._type == static_cast<std::uint16_t>(p::RecordType::service_vm_layout));
    const auto l = p::decode_service_vm_layout(f._payload);
    BOOST_REQUIRE(l.has_value());
    BOOST_TEST(l->server_id == s7);
    BOOST_TEST(l->key_id == key1);
    BOOST_TEST(l->layout == lines);
    BOOST_TEST(ec2::ed25519_verify(ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                   p::service_vm_layout_signed_bytes(f._payload), l->signature));
    // The same lines store nothing new.
    const auto [st2, same] = w.call(layout_call(s7, lines));
    BOOST_TEST(st2 == 200);
    BOOST_TEST(same.at("Generation").as_int64() == 1);
    BOOST_TEST(!same.at("Changed").as_bool());
    helm.connect(*backend, 0);
    helm.pump(1);
    BOOST_REQUIRE(helm.service_vm_layout().has_value());
    BOOST_TEST(helm.service_vm_layout()->layout == lines);
    // Taking the service VMs away is a layout of no lines: a new generation.
    const auto [st3, empty] = w.call(layout_call(s7, ""));
    BOOST_TEST(st3 == 200);
    BOOST_TEST(empty.at("Generation").as_int64() == 2);
    helm.pump(2);
    BOOST_REQUIRE(helm.service_vm_layout().has_value());
    BOOST_TEST(helm.service_vm_layout()->generation == 2U);
    BOOST_TEST(helm.service_vm_layout()->layout.empty());
    const auto [sst, s] = w.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(sst == 200);
    BOOST_TEST(s.at("ServiceVmLayout").as_object().at("Generation").as_int64() == 2);
    BOOST_TEST(s.at("ServiceVmLayout").as_object().at("Layout").as_string() == "");
    w.g.change_leader();
    BOOST_TEST(ec2::stored_service_vm_layout(*w.g.leader.server(s7))->generation == 2U);
}

BOOST_AUTO_TEST_CASE(the_relay_stores_a_signed_boot_image_naming_the_model_profile) {
    relay_world w;
    auto backend = w.g.backend();
    ec2::sim_helm helm{s7, controller_keys()};
    const auto r1 = hull_descriptor(41, std::byte{0x11});
    // Without a profile: a version 1 record, for a hull with a baked config.
    const auto [st, body] = w.call(boot_call(s7, r1, std::nullopt));
    BOOST_TEST(st == 200);
    BOOST_TEST(body.at("Version").as_int64() == 1);
    BOOST_TEST(body.at("Changed").as_bool());
    const auto key = std::string(ec2::k_boot_image_frame_prefix) + "1";
    {
        const auto& f = w.g.leader.server(s7)->_frames.at(key);
        BOOST_TEST(f._type == static_cast<std::uint16_t>(p::RecordType::boot_image));
        BOOST_TEST(f._payload.size() == p::boot_image_size);
    }
    // Naming a profile is a new assignment, version 2 of the format, 0x100 bytes.
    const std::string profile(64, 'c');
    const auto [st2, named] = w.call(boot_call(s7, r1, profile));
    BOOST_TEST(st2 == 200);
    BOOST_TEST(named.at("Version").as_int64() == 2);
    const auto& f = w.g.leader.server(s7)->_frames.at(key);
    BOOST_TEST(f._payload.size() == p::boot_image_profile_size);
    const auto b = p::decode_boot_image(f._payload);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->server_id == s7);
    BOOST_TEST(b->key_id == key1);
    BOOST_TEST(b->image.image_version == 41U);
    BOOST_REQUIRE(b->profile_sha256.has_value());
    BOOST_TEST(std::to_integer<unsigned>((*b->profile_sha256)[0]) == 0xCCU);
    BOOST_TEST(ec2::ed25519_verify(ec2::test::fixed<32>(ec2::test::rfc_test1_public),
                                   p::boot_image_signed_bytes(f._payload), b->signature));
    // The same again stores nothing; helm keeps what it is sent.
    const auto [st3, same] = w.call(boot_call(s7, r1, profile));
    BOOST_TEST(st3 == 200);
    BOOST_TEST(!same.at("Changed").as_bool());
    helm.connect(*backend, 0);
    helm.pump(1);
    BOOST_REQUIRE(helm.boot_image().has_value());
    BOOST_TEST(helm.boot_image()->assignment_version == 2U);
    BOOST_TEST(helm.boot_image()->profile_sha256.has_value());
    // A new release replaces it.
    const auto [st4, moved] = w.call(boot_call(s7, hull_descriptor(42, std::byte{0x22}), profile));
    BOOST_TEST(st4 == 200);
    BOOST_TEST(moved.at("Version").as_int64() == 3);
    helm.pump(2);
    BOOST_TEST(helm.boot_image()->image.image_version == 42U);
    const auto [sst, s] = w.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(sst == 200);
    const auto& images = s.at("BootImages").as_array();
    BOOST_REQUIRE(images.size() == 1U);
    BOOST_TEST(images[0].as_object().at("Version").as_int64() == 3);
    BOOST_TEST(images[0].as_object().at("ImageVersion").as_int64() == 42);
    BOOST_TEST(images[0].as_object().at("ProfileSha256").as_string() == profile);
}

BOOST_AUTO_TEST_CASE(a_layout_or_boot_image_helm_would_refuse_is_not_stored) {
    relay_world w;
    const auto code = [&w](const boost::json::object& o) {
        const auto [st, body] = w.call(o);
        if (st != 200) {
            BOOST_TEST(body.contains("Error"));
        }
        return st;
    };
    BOOST_TEST(code(layout_call(s7, "no newline")) == 400);
    BOOST_TEST(code(layout_call(s7, "tab\there\n")) == 400);
    BOOST_TEST(code(layout_call(s7, std::string(3000, 'a') + "\n")) == 400);
    BOOST_TEST(code({{"Op", "ServiceVmLayout"}, {"Server", s7}}) == 400);
    BOOST_TEST(code(layout_call(s8, "")) == 404);
    const auto d = hull_descriptor(41, std::byte{0x11});
    BOOST_TEST(code(boot_call(s7, d, std::string(64, '0'))) == 400);  // all-zero profile
    BOOST_TEST(code(boot_call(s7, d, std::string(62, 'a'))) == 400);  // short profile
    BOOST_TEST(code(boot_call(s7, d, std::string(64, 'g'))) == 400);  // not hex
    auto truncated = d;
    truncated.pop_back();
    BOOST_TEST(code(boot_call(s7, truncated, std::nullopt)) == 400);
    BOOST_TEST(code(boot_call(s8, d, std::nullopt)) == 404);
    w.key.reset();
    BOOST_TEST(code(layout_call(s7, "")) == 503);
    BOOST_TEST(code(boot_call(s7, d, std::nullopt)) == 503);
    BOOST_TEST(w.g.leader.server(s7)->_frames.empty());
    w.key = local_key1();
    w.g.run(ec2::declare_lost_command{s7, 1});
    BOOST_TEST(code(layout_call(s7, "")) == 409);
    BOOST_TEST(code(boot_call(s7, d, std::nullopt)) == 409);
    relay_world fresh;
    const auto [st, s] = fresh.call({{"Op", "Status"}, {"Server", s7}});
    BOOST_TEST(st == 200);
    BOOST_TEST(s.at("ServiceVmLayout").is_null());
    BOOST_TEST(s.at("BootImages").as_array().empty());
}
