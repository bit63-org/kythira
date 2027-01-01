// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The `helm` power driver and the helm drive sanitizer
// (.kiro/specs/metal-host-lifecycle/ task 16c), against a model of the EC2
// module's helm relay (`POST /kythira-ec2/v1/helm`, EC2 task 16b's
// ec2_helm_relay.hpp, whose own test runs the real one; the module
// boundary keeps metal's tests from including it):
//
// - orders name their step and action, so a repeated call records nothing
//   new; an unsigned order and every answer of helm but `ok` fail with
//   helm's reason; a kvm host that is off cannot be powered on by helm;
// - read_state follows helm's link, and a lost server fails;
// - the relay's errors and malformed answers fail with a reason;
// - the sanitizer orders one sanitize per service VM holding a released
//   drive, waits, and finishes or refuses on hull's results;
// - a fresh step on a card host that is off powers it on, as the boot
//   agent calls the driver;
// - the records agent (task 16c-3) gives each antikythera host's helm its
//   service VM layout and the hull image (and model profile) its image
//   record describes, again only on a change, a failure or a refresh.

#define BOOST_TEST_MODULE metal_helm_driver_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/helm_driver.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/service_link.hpp>
#include <kythira/metal/workflow.hpp>

#include <boost/json.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace {

/// A model of the EC2 relay's wire for one server.
struct fake_relay {
    struct order {
        std::uint64_t seq = 0;
        std::string op;
        std::string action;
        std::string service;
        std::optional<std::uint16_t> status;  ///< helm's answer, once it came
    };
    std::uint64_t server = 5;
    std::string state = "up";
    bool connected = true;
    bool can_sign = true;
    std::optional<std::string> profile = "backplane";
    std::string custody;  ///< empty: null
    int service_vms = 0;
    int split = 0;
    std::vector<std::tuple<std::string, std::string, int>> vm_states;
    std::map<std::string, order> orders;                         ///< by origin
    std::vector<std::pair<std::string, std::string>> sanitized;  ///< (serial, result), s3_storage
    std::uint64_t next_seq = 1;
    int records = 0;
    std::optional<std::pair<unsigned, std::string>> force_answer;
    std::optional<boost::json::object> power_policy;  ///< what PowerPolicy stored
    int policy_calls = 0;
    std::optional<std::string> layout;  ///< what ServiceVmLayout stored
    std::uint64_t generation = 0;
    std::optional<boost::json::object> boot;  ///< what BootImage stored
    /// Every BootImage call's Descriptor and ProfileSha256, in order.
    std::vector<std::pair<std::string, boost::json::value>> boot_calls_made;
    std::uint64_t boot_version = 0;
    int layout_calls = 0;
    int boot_calls = 0;

    auto transport() -> m::link_transport {
        return [this](std::string body) -> std::optional<std::pair<unsigned, std::string>> {
            if (force_answer) {
                if (force_answer->first == 0) {
                    return std::nullopt;
                }
                return force_answer;
            }
            return handle(boost::json::parse(body).as_object());
        };
    }

    auto answer_all(std::uint16_t status) -> void {
        for (auto& [o, r] : orders) {
            if (!r.status) {
                r.status = status;
            }
        }
    }

    auto handle(const boost::json::object& o) -> std::pair<unsigned, std::string> {
        const std::string op(o.at("Op").as_string());
        if (o.at("Server").to_number<std::uint64_t>() != server) {
            return {404, R"({"Error":"UnknownServer","Message":"no such server"})"};
        }
        if (op == "Status") {
            const std::string prefix(o.at("OriginPrefix").as_string());
            boost::json::object out;
            out["State"] = state;
            out["Connected"] = connected;
            boost::json::array pending;
            boost::json::array outcomes;
            for (const auto& [origin, r] : orders) {
                if (!origin.starts_with(prefix)) {
                    continue;
                }
                if (r.status) {
                    outcomes.push_back({{"Seq", r.seq},
                                        {"Origin", origin},
                                        {"Command", r.op == "Power" ? 0x8015 : 0x0062},
                                        {"Status", *r.status},
                                        {"Payload", ""}});
                } else {
                    pending.push_back(
                        {{"Seq", r.seq}, {"Origin", origin}, {"Command", 1}, {"Signed", can_sign}});
                }
            }
            out["Pending"] = pending;
            out["Outcomes"] = outcomes;
            boost::json::value identity;  // null: helm reported none
            if (profile) {
                boost::json::value custody_v;
                if (!custody.empty()) {
                    custody_v = custody;
                }
                identity = boost::json::object{{"Profile", *profile},
                                               {"KeyCustody", custody_v},
                                               {"ServiceVms", service_vms},
                                               {"Split", split}};
            }
            out["Identity"] = identity;
            boost::json::array s;
            for (const auto& [serial, result] : sanitized) {
                s.push_back({{"Service", "s3_storage"},
                             {"Result", result},
                             {"Action", 4},
                             {"Serial", serial}});
            }
            out["Sanitized"] = s;
            boost::json::array states;
            for (const auto& [service, state, restarts] : vm_states) {
                states.push_back({{"Service", service}, {"State", state}, {"Restarts", restarts}});
            }
            out["ServiceVms"] = states;
            if (power_policy) {
                out["PowerPolicy"] = *power_policy;
            } else {
                out["PowerPolicy"] = nullptr;
            }
            return {200, boost::json::serialize(out)};
        }
        if (op == "PowerPolicy") {
            ++policy_calls;
            if (!can_sign) {
                return {503, R"({"Error":"Unavailable","Message":"no signing key"})"};
            }
            boost::json::object want{{"Tier", o.at("Tier")},
                                     {"Slot", o.at("Slot")},
                                     {"TierDelaySeconds", o.at("TierDelaySeconds")},
                                     {"SlotIntervalMs", o.at("SlotIntervalMs")},
                                     {"MaxJitterMs", o.at("MaxJitterMs")}};
            std::int64_t version = power_policy ? power_policy->at("Version").as_int64() : 0;
            bool changed = false;
            auto stored = power_policy;
            if (stored) {
                stored->erase("Version");
            }
            if (!stored || *stored != want) {
                ++version;
                changed = true;
                want["Version"] = version;
                power_policy = want;
            }
            return {200, boost::json::serialize(
                             boost::json::object{{"Version", version}, {"Changed", changed}})};
        }
        if (op == "ServiceVmLayout") {
            ++layout_calls;
            if (!can_sign) {
                return {503, R"({"Error":"Unavailable","Message":"no signing key"})"};
            }
            const std::string want(o.at("Layout").as_string());
            const bool changed = layout != want;
            if (changed) {
                layout = want;
                ++generation;
            }
            return {200, boost::json::serialize(boost::json::object{{"Generation", generation},
                                                                    {"Changed", changed}})};
        }
        if (op == "BootImage") {
            ++boot_calls;
            boot_calls_made.emplace_back(std::string(o.at("Descriptor").as_string()),
                                         o.at("ProfileSha256"));
            if (!can_sign) {
                return {503, R"({"Error":"Unavailable","Message":"no signing key"})"};
            }
            boost::json::object want{{"Descriptor", o.at("Descriptor")},
                                     {"ProfileSha256", o.at("ProfileSha256")}};
            const bool changed = boot != want;
            if (changed) {
                boot = want;
                ++boot_version;
            }
            return {200, boost::json::serialize(
                             boost::json::object{{"Version", boot_version}, {"Changed", changed}})};
        }
        const std::string origin(o.at("Origin").as_string());
        auto [it, fresh] = orders.try_emplace(origin);
        if (fresh) {
            ++records;
            it->second.seq = next_seq++;
            it->second.op = op;
            it->second.action = std::string(o.at("Action").as_string());
            if (const auto* sv = o.if_contains("Service")) {
                it->second.service = std::string(sv->as_string());
            }
            if (op == "ServiceVm" && it->second.action == "sanitize") {
                sanitized.clear();
            }
        }
        boost::json::object out;
        out["Seq"] = it->second.seq;
        out["Signed"] = can_sign;
        return {200, boost::json::serialize(out)};
    }
};

auto helm_host() -> m::host_record {
    m::host_record h;
    h.host_id = 5;
    h.kind = m::host_kind::antikythera;
    h.power.driver = m::power_driver::helm;
    h.step.seq = 3;
    h.layout.vms = {{.service = m::service_kind::khold, .drives = {"K0", "K1"}},
                    {.service = m::service_kind::s3_storage, .drives = {"S0", "S1"}}};
    return h;
}

}  // namespace

BOOST_AUTO_TEST_CASE(orders_name_their_step_and_are_recorded_once) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto h = helm_host();
    auto* d = drivers.lookup(h);
    BOOST_REQUIRE(d != nullptr);
    BOOST_TEST(!d->set_next_boot(m::boot_source::network_once).has_value());
    BOOST_TEST(!d->power_cycle().has_value());
    BOOST_TEST(!d->power_cycle().has_value());  // a retried call
    BOOST_TEST(relay.records == 1);
    BOOST_REQUIRE(relay.orders.contains("metal:host:5:step:3:cycle"));
    BOOST_TEST(relay.orders.at("metal:host:5:step:3:cycle").action == "cycle");
    // The next step's orders are new ones, through the same driver.
    h.step.seq = 4;
    BOOST_TEST(drivers.lookup(h) == d);
    BOOST_TEST(!d->power_off().has_value());
    BOOST_TEST(relay.orders.contains("metal:host:5:step:4:off"));
    BOOST_TEST(relay.records == 2);
    // helm said ok: the call stays a success and records nothing.
    relay.answer_all(m::helm_status_ok);
    BOOST_TEST(!d->power_off().has_value());
    BOOST_TEST(relay.records == 2);
    // Only helm hosts have one.
    h.power.driver = m::power_driver::redfish;
    BOOST_TEST(drivers.lookup(h) == nullptr);
}

BOOST_AUTO_TEST_CASE(helms_refusals_and_unsigned_orders_fail_with_a_reason) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto* d = drivers.lookup(helm_host());
    BOOST_TEST(!d->power_on().has_value());
    relay.answer_all(m::helm_status_use_redfish);
    const auto e = d->power_on();
    BOOST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("use_redfish_driver") != std::string::npos);
    BOOST_TEST(e->find("redfish driver") != std::string::npos);
    BOOST_TEST(!d->power_off().has_value());
    relay.answer_all(m::helm_status_conflict);
    const auto c = d->power_off();
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->find("conflict") != std::string::npos);
    relay.can_sign = false;
    const auto u = d->power_cycle();
    BOOST_REQUIRE(u.has_value());
    BOOST_TEST(u->find("could not sign") != std::string::npos);
    BOOST_TEST(m::helm_status_reason(m::helm_status_unreported).find("no outcome") !=
               std::string::npos);
    BOOST_TEST(m::helm_status_reason(99) == "status 99");
}

BOOST_AUTO_TEST_CASE(read_state_follows_helms_link_and_a_kvm_host_needs_its_bmc_to_start) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto* d = drivers.lookup(helm_host());
    BOOST_TEST((d->read_state().value() == m::power_state::on));
    relay.connected = false;
    BOOST_TEST((d->read_state().value() == m::power_state::off));
    relay.profile = "kvm";
    const auto e = d->power_on();
    BOOST_REQUIRE(e.has_value());
    BOOST_TEST(e->find("BMC driver") != std::string::npos);
    BOOST_TEST(relay.records == 0);
    relay.state = "lost";
    BOOST_TEST(!d->read_state().has_value());
    BOOST_TEST(d->read_state().error().find("lost") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_relays_errors_and_malformed_answers_fail) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto* d = drivers.lookup(helm_host());
    relay.force_answer = std::pair<unsigned, std::string>{0, ""};
    BOOST_TEST(d->read_state().error().find("unreachable") != std::string::npos);
    relay.force_answer = {503, R"({"Error":"Unavailable","Message":"retry"})"};
    BOOST_TEST(d->power_on().value_or("").find("HTTP 503: retry") != std::string::npos);
    relay.force_answer = {200, "[]"};
    BOOST_TEST(!d->read_state().has_value());
    relay.force_answer = {
        200,
        R"({"State":"gone","Connected":true,"Pending":[],"Outcomes":[],"Sanitized":[],"Identity":null})"};
    BOOST_TEST(!d->read_state().has_value());
    relay.force_answer = {
        200,
        R"({"State":"up","Connected":true,"Pending":[],"Outcomes":[{"Seq":1,"Origin":"x","Command":70000,"Status":0}],"Sanitized":[],"Identity":null})"};
    BOOST_TEST(!d->read_state().has_value());
    BOOST_TEST(!m::decode_helm_order(R"({"Seq":0,"Signed":true})").has_value());
    BOOST_TEST(!m::decode_helm_order(R"({"Seq":2,"Signed":"yes"})").has_value());
    BOOST_TEST(m::decode_helm_order(R"({"Seq":2,"Signed":true})").value().seq == 2U);
    BOOST_TEST(
        !m::decode_helm_status(
             R"({"State":"up","Connected":true,"Pending":[],"Outcomes":[],"Sanitized":[{"Service":"hold","Result":"ok","Serial":"S0"}],"Identity":null})")
             .has_value());
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
BOOST_AUTO_TEST_CASE(the_sanitizer_orders_each_affected_service_vm_once_and_waits_for_hull) {
    fake_relay relay;
    m::helm_relay r(relay.transport());
    m::helm_drive_sanitizer s(r);
    const auto h = helm_host();
    const std::vector<std::string> released{"S1"};
    auto a = s.sanitize(h, released);
    BOOST_TEST((a.status == m::link_status::pending));
    BOOST_TEST(relay.records == 1);
    BOOST_REQUIRE(relay.orders.contains("metal:host:5:step:3:sanitize:s3_storage"));
    BOOST_TEST(relay.orders.begin()->second.service == "s3_storage");
    // Polling again orders nothing new.
    BOOST_TEST((s.sanitize(h, released).status == m::link_status::pending));
    BOOST_TEST(relay.records == 1);
    relay.answer_all(m::helm_status_ok);
    BOOST_TEST((s.sanitize(h, released).status == m::link_status::pending));
    relay.sanitized = {{"S0", "ok"}};
    BOOST_TEST((s.sanitize(h, released).status == m::link_status::pending));
    relay.sanitized = {{"S0", "ok"}, {"S1", "ok"}};
    BOOST_TEST((s.sanitize(h, released).status == m::link_status::done));
    relay.sanitized = {{"S0", "ok"}, {"S1", "failed"}};
    a = s.sanitize(h, released);
    BOOST_TEST((a.status == m::link_status::refused));
    BOOST_TEST(a.detail.find("S1 (failed)") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_sanitizer_refuses_what_hull_or_the_layout_refuses) {
    fake_relay relay;
    m::helm_relay r(relay.transport());
    m::helm_drive_sanitizer s(r);
    auto h = helm_host();
    auto a = s.sanitize(h, {"X9"});
    BOOST_TEST((a.status == m::link_status::refused));
    BOOST_TEST(relay.records == 0);
    // Drives of both VMs: one order each.
    BOOST_TEST((s.sanitize(h, {"K0", "S0"}).status == m::link_status::pending));
    BOOST_TEST(relay.records == 2);
    relay.orders.at("metal:host:5:step:3:sanitize:khold").status = m::helm_status_conflict;
    a = s.sanitize(h, {"K0", "S0"});
    BOOST_TEST((a.status == m::link_status::refused));
    BOOST_TEST(a.detail.find("khold") != std::string::npos);
    relay.force_answer = std::pair<unsigned, std::string>{0, ""};
    BOOST_TEST((s.sanitize(h, {"S0"}).status == m::link_status::pending));
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

BOOST_AUTO_TEST_CASE(a_fresh_step_powers_an_off_card_host_on) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto h = helm_host();
    relay.connected = false;  // a card host whose host is off
    auto* d = drivers.lookup(h);
    // What the agent does for a fresh step: next boot, read, then cycle or on.
    BOOST_TEST(!d->set_next_boot(m::boot_source::network_once).has_value());
    const auto st = d->read_state();
    BOOST_REQUIRE(st.has_value());
    BOOST_TEST((st.value() == m::power_state::off));
    BOOST_TEST(!d->power_on().has_value());
    BOOST_TEST(relay.orders.at("metal:host:5:step:3:on").op == "Power");
}

// ---- helm's reports into the record (task 16c-2) -----------------------------------

namespace {

auto register_kvm(m::local_registry& r, std::int64_t& now) -> std::uint64_t {
    m::register_host_command c;
    c.role = m::host_role::vm_host;
    c.kind = m::host_kind::antikythera;
    c.identity = {.ek_hash = m::bytes(32, 7), .macs = {"02:00:00:00:00:07"}, .serial = "SN-7"};
    c.power.driver = m::power_driver::helm;
    c.custody = m::key_custody::tpm;
    const auto res = r.propose({.now_ms = ++now, .actor = "operator", .op = c});
    BOOST_TEST_REQUIRE(res.has_value());
    BOOST_TEST_REQUIRE(res->ok(), res->detail);
    return res->id;
}

auto kvm_report() -> m::helm_report {
    return {.profile = "kvm",
            .custody = m::key_custody::tpm,
            .service_vms = 1,
            .split = 0,
            .vms = {{.service = m::service_kind::s3_storage,
                     .state = m::helm_vm_state::running,
                     .restarts = 0}},
            .changed_ms = 0};
}

auto read_host(m::local_registry& r, std::uint64_t id) -> m::host_record {
    m::host_record out;
    BOOST_TEST_REQUIRE(r.read([&](const m::registry_state_machine<>& sm) {
        BOOST_TEST_REQUIRE(sm.host(id) != nullptr);
        out = *sm.host(id);
    }));
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_helm_report_is_recorded_once_per_change_and_survives_snapshots) {
    m::local_registry r;
    std::int64_t now = 1000;
    const auto id = register_kvm(r, now);
    const auto report = [&](m::helm_report rep) {
        const auto res = r.propose({.now_ms = ++now,
                                    .actor = "helm-reports",
                                    .op = m::report_helm_command{.host_id = id, .report = rep}});
        BOOST_TEST_REQUIRE(res.has_value());
        return *res;
    };
    auto first = report(kvm_report());
    BOOST_TEST(first.ok());
    const auto h = read_host(r, id);
    BOOST_REQUIRE(h.helm.has_value());
    BOOST_TEST(h.helm->same_facts(kvm_report()));
    BOOST_TEST(h.helm->changed_ms == now);
    BOOST_TEST(h.events.back().detail.find("s3_storage service VM running") != std::string::npos);
    // The same facts again change nothing.
    const auto again = report(kvm_report());
    BOOST_TEST(again.existing);
    BOOST_TEST(read_host(r, id).version == h.version);
    auto restarting = kvm_report();
    restarting.vms[0].state = m::helm_vm_state::restarting;
    restarting.vms[0].restarts = 2;
    BOOST_TEST(report(restarting).ok());
    // Refused: what helm cannot report.
    auto bad = kvm_report();
    bad.profile = "pdp11";
    BOOST_TEST((report(bad).status == m::registry_status::invalid_parameter));
    bad = kvm_report();
    bad.custody = m::key_custody::none;
    BOOST_TEST((report(bad).status == m::registry_status::invalid_parameter));
    bad = kvm_report();
    bad.split = 0x87;
    BOOST_TEST((report(bad).status == m::registry_status::invalid_parameter));
    bad = kvm_report();
    bad.vms.push_back(bad.vms[0]);
    BOOST_TEST((report(bad).status == m::registry_status::invalid_parameter));
    const auto missing =
        r.propose({.now_ms = ++now,
                   .actor = "helm-reports",
                   .op = m::report_helm_command{.host_id = 99, .report = kvm_report()}});
    BOOST_TEST((missing->status == m::registry_status::not_found));
    // The command and the record round-trip through their codecs.
    const m::registry_command cmd{
        .now_ms = 5,
        .actor = "a",
        .op = m::report_helm_command{.host_id = id, .report = restarting}};
    BOOST_TEST((m::decode_command(m::encode_command(cmd)) == cmd));
    BOOST_TEST_REQUIRE(r.read([&](const m::registry_state_machine<>& sm) {
        m::registry_state_machine<> copy;
        copy.restore_from_snapshot(sm.get_state(), 1);
        BOOST_TEST((copy.host(id)->helm == sm.host(id)->helm));
        BOOST_TEST(copy.host(id)->helm->vms[0].restarts == 2U);
    }));
}

BOOST_AUTO_TEST_CASE(only_an_antikythera_host_has_a_helm_to_report) {
    m::local_registry r;
    std::int64_t now = 1000;
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.kind = m::host_kind::linux_host;
    c.identity = {.ek_hash = m::bytes(32, 8), .macs = {"02:00:00:00:00:08"}, .serial = "SN-8"};
    const auto host = r.propose({.now_ms = ++now, .actor = "operator", .op = c});
    BOOST_TEST_REQUIRE(host->ok(), host->detail);
    const auto res =
        r.propose({.now_ms = ++now,
                   .actor = "helm-reports",
                   .op = m::report_helm_command{.host_id = host->id, .report = kvm_report()}});
    BOOST_TEST((res->status == m::registry_status::invalid_parameter));
}

BOOST_AUTO_TEST_CASE(helm_faults_name_where_helm_and_the_record_disagree) {
    m::host_record h;
    h.kind = m::host_kind::antikythera;
    h.custody = m::key_custody::tpm;
    h.state = m::host_state::booting;
    h.layout.vms = {{.service = m::service_kind::khold, .drives = {"K0"}},
                    {.service = m::service_kind::s3_storage, .drives = {"S0"}}};
    h.layout.mixed = true;
    BOOST_TEST(m::helm_faults(h).empty());  // nothing reported yet
    auto rep = kvm_report();
    rep.custody = m::key_custody::software;
    rep.split = 0x83;
    rep.vms[0].state = m::helm_vm_state::restarting;
    rep.vms[0].restarts = 4;
    h.helm = rep;
    // While it boots only the custody is judged.
    auto f = m::helm_faults(h);
    BOOST_REQUIRE(f.size() == 1U);
    BOOST_TEST(f[0].find("key custody software") != std::string::npos);
    h.state = m::host_state::in_service;
    f = m::helm_faults(h);
    BOOST_REQUIRE(f.size() == 5U);
    BOOST_TEST(f[1].find("1 service VMs, the layout has 2") != std::string::npos);
    BOOST_TEST(f[2].find("check 3") != std::string::npos);
    BOOST_TEST(f[3].find("no khold service VM") != std::string::npos);
    BOOST_TEST(f[4].find("restarting (4 restarts)") != std::string::npos);
    const auto j = m::api_detail::host_json(h, "arn:aws:metal:us-east-1:0:host/1");
    BOOST_TEST(j.at("Helm").at("KeyCustody").as_string() == "software");
    BOOST_TEST(j.at("Helm").at("Faults").as_array().size() == 5U);
}

BOOST_AUTO_TEST_CASE(the_report_agent_brings_helms_reports_in_when_they_change) {
    m::local_registry r;
    std::int64_t now = 1000;
    fake_relay relay;
    relay.server = register_kvm(r, now);
    m::helm_relay client(relay.transport());
    m::helm_report_agent agent(r, client, "helm-reports", 60'000);
    relay.profile.reset();  // no identity yet
    BOOST_TEST(agent.tick(now) == 0U);
    BOOST_TEST(!read_host(r, relay.server).helm.has_value());
    relay.profile = "kvm";
    relay.custody = "tpm";
    relay.service_vms = 1;
    relay.vm_states = {{"s3_storage", "running", 0}};
    BOOST_TEST(agent.tick(now + 1000) == 0U);  // asked a moment ago
    BOOST_TEST(agent.tick(now + 61'000) == 1U);
    const auto h = read_host(r, relay.server);
    BOOST_REQUIRE(h.helm.has_value());
    BOOST_TEST(h.helm->same_facts(kvm_report()));
    BOOST_TEST(m::helm_faults(h).empty());
    BOOST_TEST(agent.tick(now + 122'000) == 0U);  // unchanged
    relay.vm_states = {{"s3_storage", "stopped", 1}};
    BOOST_TEST(agent.tick(now + 183'000) == 1U);
    BOOST_TEST((read_host(r, relay.server).helm->vms[0].state == m::helm_vm_state::stopped));
    // A relay that is away leaves the record as it is.
    relay.force_answer = std::pair<unsigned, std::string>{0, ""};
    BOOST_TEST(agent.tick(now + 244'000) == 0U);
}

// ---- the records helm boots from (task 16c-3) -----------------------------------

namespace {

auto hull_descriptor(std::uint8_t fill) -> m::bytes {
    m::bytes d(m::host_image_descriptor_size, 0);
    d[0] = 'A';
    d[1] = 'K';
    d[2] = 'H';
    d[3] = 'I';
    d[4] = 1;
    d[6] = 9;
    d[0x18] = m::host_image_kind_hull;
    std::fill(d.begin() + 0x20, d.begin() + 0x40, fill);
    return d;
}

auto put_hull(m::local_registry& r, std::int64_t& now, const std::string& name, std::uint8_t fill,
              m::bytes profile) -> std::uint64_t {
    const auto res = r.propose({.now_ms = ++now,
                                .actor = "operator",
                                .op = m::put_image_command{.name = name,
                                                           .role = m::host_role::vm_host,
                                                           .kind = m::host_kind::antikythera,
                                                           .s3_bucket = "images",
                                                           .s3_key = name,
                                                           .digest = m::bytes(32, fill),
                                                           .pcr11 = m::bytes(32, 2),
                                                           .descriptor = hull_descriptor(fill),
                                                           .profile_sha256 = std::move(profile)}});
    BOOST_TEST_REQUIRE(res.has_value());
    BOOST_TEST_REQUIRE(res->ok(), res->detail);
    return res->id;
}

auto update(m::local_registry& r, std::int64_t& now, m::update_host_command u) -> void {
    const auto res = r.propose({.now_ms = ++now, .actor = "operator", .op = std::move(u)});
    BOOST_TEST_REQUIRE(res.has_value());
    BOOST_TEST_REQUIRE(res->ok(), res->detail);
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_records_agent_gives_helm_its_layout_and_hull_image) {
    m::local_registry r;
    std::int64_t now = 1000;
    fake_relay relay;
    relay.server = register_kvm(r, now);
    m::helm_relay client(relay.transport());
    m::helm_records_agent agent(r, client, 600'000, 5'000);
    // A vm_host with no layout and no image: helm is told it has no
    // service VMs, and is assigned nothing.
    BOOST_TEST(agent.tick(now) == 1U);
    BOOST_TEST((relay.layout == std::optional<std::string>{""}));
    BOOST_TEST(!relay.boot.has_value());
    BOOST_TEST(agent.tick(now + 1000) == 0U);  // nothing changed: no call
    BOOST_TEST(relay.layout_calls == 1);
    // An image with a descriptor and a model profile is assigned at once.
    const auto image = put_hull(r, now, "hull-41-r640", 0x41, m::bytes(32, 0xCC));
    m::update_host_command u{.host_id = relay.server};
    u.image_id = image;
    update(r, now, u);
    BOOST_TEST(agent.tick(now + 2000) == 1U);
    BOOST_REQUIRE(relay.boot.has_value());
    BOOST_TEST(relay.boot->at("Descriptor").as_string() ==
               m::helm_detail::hex(hull_descriptor(0x41)));
    BOOST_TEST(relay.boot->at("ProfileSha256").as_string() == std::string(64, 'c'));
    BOOST_TEST(relay.boot_version == 1U);
    // A layout is the lines metal renders for the boot's frame.
    m::service_layout layout{.vms = {{.service = m::service_kind::s3_storage,
                                      .drives = {"S3"},
                                      .cpus = "11,12",
                                      .memory_mib = 6144,
                                      .net = "port 0000:42:00.1"}},
                             .mixed = false};
    m::update_host_command ul{.host_id = relay.server};
    ul.layout = layout;
    update(r, now, ul);
    const auto h = read_host(r, relay.server);
    BOOST_TEST_REQUIRE(h.layout.vms.size() == 1U);  // registered: applied at once
    BOOST_TEST(agent.tick(now + 3000) == 1U);
    BOOST_TEST((relay.layout == std::optional{m::render_service_vm_lines(layout)}));
    BOOST_TEST(relay.generation == 2U);
    BOOST_TEST(relay.boot_version == 1U);  // the same image: not a new assignment
    // A baked hull (no profile) is a new assignment.
    const auto baked = put_hull(r, now, "hull-42-baked", 0x42, {});
    u.image_id = baked;
    update(r, now, u);
    BOOST_TEST(agent.tick(now + 4000) == 1U);
    BOOST_TEST(relay.boot->at("ProfileSha256").is_null());
    BOOST_TEST(relay.boot_version == 2U);
    // With no signing key the call fails, is tried again after the retry
    // time only, and then succeeds.
    const auto other = put_hull(r, now, "hull-43-r640", 0x43, m::bytes(32, 0xDD));
    u.image_id = other;
    update(r, now, u);
    relay.can_sign = false;
    BOOST_TEST(agent.tick(now + 5000) == 0U);
    BOOST_TEST(agent.last_error(relay.server).find("no signing key") != std::string::npos);
    const auto calls = relay.layout_calls;
    BOOST_TEST(agent.tick(now + 6000) == 0U);
    BOOST_TEST(relay.layout_calls == calls);  // waiting
    relay.can_sign = true;
    BOOST_TEST(agent.tick(now + 11'000) == 1U);
    BOOST_TEST(agent.last_error(relay.server).empty());
    BOOST_TEST(relay.boot_version == 3U);
    // Every refresh_ms it is sent again, in case the EC2 module lost it;
    // the relay stores nothing new.
    BOOST_TEST(agent.tick(now + 12'000) == 0U);
    BOOST_TEST(agent.tick(now + 612'000) == 1U);
    BOOST_TEST(relay.boot_version == 3U);
    BOOST_TEST(relay.generation == 2U);
}

// antikythera storage-vm-nvme task 6d: the storage VM image the release
// ships with the hull is assigned too, as its own kind, with no profile.
BOOST_AUTO_TEST_CASE(the_records_agent_assigns_the_storage_vm_image_beside_the_hull) {
    m::local_registry r;
    std::int64_t now = 1000;
    fake_relay relay;
    relay.server = register_kvm(r, now);
    m::helm_relay client(relay.transport());
    m::helm_records_agent agent(r, client, 600'000, 5'000);
    auto storage_vm = hull_descriptor(0x77);
    storage_vm[0x18] = m::host_image_kind_storage_vm;
    const auto res = r.propose({.now_ms = ++now,
                                .actor = "operator",
                                .op = m::put_image_command{.name = "hull-41-r640",
                                                           .role = m::host_role::vm_host,
                                                           .kind = m::host_kind::antikythera,
                                                           .s3_bucket = "images",
                                                           .s3_key = "hull-41-r640",
                                                           .digest = m::bytes(32, 0x41),
                                                           .pcr11 = m::bytes(32, 2),
                                                           .descriptor = hull_descriptor(0x41),
                                                           .profile_sha256 = m::bytes(32, 0xCC),
                                                           .storage_vm_descriptor = storage_vm}});
    BOOST_TEST_REQUIRE(res.has_value());
    BOOST_TEST_REQUIRE(res->ok(), res->detail);
    m::update_host_command u{.host_id = relay.server};
    u.image_id = res->id;
    update(r, now, u);
    BOOST_TEST(agent.tick(now) == 1U);
    BOOST_TEST_REQUIRE(relay.boot_calls_made.size() == 2U);
    BOOST_TEST(relay.boot_calls_made[0].first == m::helm_detail::hex(hull_descriptor(0x41)));
    BOOST_TEST(relay.boot_calls_made[0].second.as_string() == std::string(64, 'c'));
    BOOST_TEST(relay.boot_calls_made[1].first == m::helm_detail::hex(storage_vm));
    BOOST_TEST(relay.boot_calls_made[1].second.is_null());
    // Nothing changed: no call until the refresh.
    BOOST_TEST(agent.tick(now + 1000) == 0U);
    BOOST_TEST(relay.boot_calls_made.size() == 2U);
    // A failed storage VM assignment is an error for the host, tried again.
    relay.can_sign = false;
    BOOST_TEST(agent.tick(now + 700'000) == 0U);
    BOOST_TEST(!agent.last_error(relay.server).empty());
    relay.can_sign = true;
    BOOST_TEST(agent.tick(now + 706'000) == 1U);
    // The refused layout stopped the first try; the retry sent both.
    BOOST_TEST_REQUIRE(relay.boot_calls_made.size() == 4U);
    BOOST_TEST(relay.boot_calls_made[3].first == m::helm_detail::hex(storage_vm));
}

BOOST_AUTO_TEST_CASE(only_antikythera_hosts_get_records_and_only_vm_hosts_a_layout) {
    m::local_registry r;
    std::int64_t now = 1000;
    fake_relay relay;
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.kind = m::host_kind::linux_host;
    c.identity = {.ek_hash = m::bytes(32, 8), .macs = {"02:00:00:00:00:08"}, .serial = "SN-8"};
    BOOST_TEST_REQUIRE(r.propose({.now_ms = ++now, .actor = "operator", .op = c})->ok());
    m::helm_relay client(relay.transport());
    m::helm_records_agent agent(r, client);
    BOOST_TEST(agent.tick(now) == 0U);
    BOOST_TEST(relay.layout_calls == 0);
    BOOST_TEST(relay.boot_calls == 0);
    // The records a host wants, from its record and its image's.
    m::host_record h;
    h.kind = m::host_kind::antikythera;
    h.role = m::host_role::khold;
    BOOST_TEST_REQUIRE(r.read([&](const m::registry_state_machine<>& sm) {
        BOOST_TEST(!m::helm_records_for(sm, h).layout.has_value());
        h.image_id = 99;  // no such image: nothing assigned
        BOOST_TEST(m::helm_records_for(sm, h).descriptor.empty());
    }));
}

BOOST_AUTO_TEST_CASE(the_relays_record_answers_decode_strictly) {
    BOOST_TEST(m::decode_helm_versioned_answer(R"({"Generation":3,"Changed":false})", "Generation")
                   .value() == 3U);
    BOOST_TEST(
        !m::decode_helm_versioned_answer(R"({"Generation":0,"Changed":true})", "Generation").ok());
    BOOST_TEST(
        !m::decode_helm_versioned_answer(R"({"Version":3,"Changed":true})", "Generation").ok());
    BOOST_TEST(!m::decode_helm_versioned_answer(R"({"Version":3})", "Version").ok());
    BOOST_TEST(!m::decode_helm_versioned_answer("[]", "Version").ok());
}

// ---- power-on policy (az-cold-start task 2c) ----------------------------------

BOOST_AUTO_TEST_CASE(helm_timing_is_metals_whole_wait_in_helms_terms) {
    using m::power_restore;
    const auto short_wait = m::helm_timing({.restore = power_restore::always_on, .delay_s = 75}, 1);
    BOOST_TEST_REQUIRE(short_wait.ok(), short_wait.error());
    BOOST_TEST(short_wait->tier == 1U);
    BOOST_TEST(short_wait->tier_delay_s == 75U);
    BOOST_TEST(short_wait->slot == 0U);
    BOOST_TEST(short_wait->slot_interval_ms == m::helm_wait_slot_ms);
    BOOST_TEST(short_wait->max_jitter_ms == 0U);
    BOOST_TEST((m::helm_held(*short_wait) ==
                m::power_policy_state{.restore = power_restore::always_on, .delay_s = 75}));
    // Past helm's tier delay limit the rest goes into one-second slots.
    const auto long_wait =
        m::helm_timing({.restore = power_restore::always_on, .delay_s = 2500}, 3);
    BOOST_TEST_REQUIRE(long_wait.ok(), long_wait.error());
    BOOST_TEST(long_wait->tier_delay_s == 1800U);
    BOOST_TEST(long_wait->slot == 700U);
    BOOST_TEST((m::helm_held(*long_wait).delay_s == std::optional<std::uint32_t>{2500}));
    BOOST_TEST(m::helm_timing({.restore = power_restore::always_on, .delay_s = 3600}, 3).ok());
    BOOST_TEST(m::helm_timing({.restore = power_restore::always_on, .delay_s = 0}, 9)->tier ==
               m::max_power_on_tier);
    // What helm cannot do.
    BOOST_TEST(!m::helm_timing({.restore = power_restore::always_on, .delay_s = 3601}, 3).ok());
    BOOST_TEST(!m::helm_timing({.restore = power_restore::always_off}, 3).ok());
    BOOST_TEST(!m::helm_timing({.restore = power_restore::last_state}, 3).ok());
}

BOOST_AUTO_TEST_CASE(the_helm_driver_gives_helm_its_policy_through_the_relay) {
    fake_relay relay;
    m::helm_drivers drivers(relay.transport());
    auto h = helm_host();
    h.power_on.tier = 1;
    auto* d = drivers.lookup(h);
    BOOST_REQUIRE(d != nullptr);
    // Nothing held yet: the read fails, so the boot agent sets it.
    BOOST_TEST(!d->read_power_policy().ok());
    const m::power_on_policy want{.restore = m::power_restore::always_on, .delay_s = 67};
    const auto got = d->apply_power_policy(want);
    BOOST_TEST_REQUIRE(got.ok(), got.error());
    BOOST_TEST((got.value() ==
                m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = 67}));
    BOOST_TEST(!m::power_policy_fault(want, got.value()).has_value());
    BOOST_REQUIRE(relay.power_policy.has_value());
    BOOST_TEST(relay.power_policy->at("Tier").as_int64() == 1);
    BOOST_TEST(relay.power_policy->at("TierDelaySeconds").as_int64() == 67);
    BOOST_TEST(relay.power_policy->at("Version").as_int64() == 1);
    // The read shows what the relay holds; the same policy stores nothing new.
    const auto read = d->read_power_policy();
    BOOST_TEST_REQUIRE(read.ok(), read.error());
    BOOST_TEST((read.value() == got.value()));
    BOOST_TEST(d->apply_power_policy(want).ok());
    BOOST_TEST(relay.power_policy->at("Version").as_int64() == 1);
    // A new tier (the driver follows the record) is a new version.
    h.power_on.tier = 2;
    d = drivers.lookup(h);
    BOOST_TEST(d->apply_power_policy(want).ok());
    BOOST_TEST(relay.power_policy->at("Tier").as_int64() == 2);
    BOOST_TEST(relay.power_policy->at("Version").as_int64() == 2);
    // What helm cannot hold never reaches the relay; a relay without a
    // signing key fails the call with its reason.
    const auto calls = relay.policy_calls;
    const auto off = d->apply_power_policy({.restore = m::power_restore::always_off});
    BOOST_TEST(!off.ok());
    BOOST_TEST(off.error().find("keeps the host off") != std::string::npos);
    BOOST_TEST(relay.policy_calls == calls);
    relay.can_sign = false;
    const auto unsigned_ =
        d->apply_power_policy({.restore = m::power_restore::always_on, .delay_s = 90});
    BOOST_TEST(!unsigned_.ok());
    BOOST_TEST(unsigned_.error().find("no signing key") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_relays_policy_answers_decode_strictly) {
    BOOST_TEST(m::decode_helm_policy_answer(R"({"Version":3,"Changed":false})").value() == 3U);
    BOOST_TEST(!m::decode_helm_policy_answer(R"({"Version":0,"Changed":true})").ok());
    BOOST_TEST(!m::decode_helm_policy_answer(R"({"Version":3})").ok());
    BOOST_TEST(!m::decode_helm_policy_answer("[]").ok());
    const auto policy = [](std::string_view extra) {
        return std::string(R"({"State":"up","Connected":true,"Pending":[],"Outcomes":[],)") +
               R"("Sanitized":[],"Identity":null,"PowerPolicy":)" + std::string(extra) + "}";
    };
    const auto ok = m::decode_helm_status(policy(
        R"({"Version":2,"Tier":1,"Slot":4,"TierDelaySeconds":60,"SlotIntervalMs":5000,"MaxJitterMs":2000})"));
    BOOST_TEST_REQUIRE(ok.ok(), ok.error());
    BOOST_TEST((ok->power_policy == m::helm_power_policy{.version = 2,
                                                         .tier = 1,
                                                         .slot = 4,
                                                         .tier_delay_s = 60,
                                                         .slot_interval_ms = 5000,
                                                         .max_jitter_ms = 2000}));
    BOOST_TEST((m::helm_held(*ok->power_policy).delay_s == std::optional<std::uint32_t>{80}));
    BOOST_TEST(!m::decode_helm_status(policy("null"))->power_policy.has_value());
    BOOST_TEST(!m::decode_helm_status(policy("3")).ok());
    BOOST_TEST(
        !m::decode_helm_status(
             policy(
                 R"({"Version":2,"Tier":4,"Slot":4,"TierDelaySeconds":60,"SlotIntervalMs":5000,"MaxJitterMs":2000})"))
             .ok());
    BOOST_TEST(!m::decode_helm_status(policy(R"({"Version":2})")).ok());
}
