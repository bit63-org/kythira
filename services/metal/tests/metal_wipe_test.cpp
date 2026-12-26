// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 12a: wipe and retirement in the registry and the workflow
// (.kiro/specs/metal-host-lifecycle/ Requirements 11.1-11.7 and 13.1).
// The certificate is revoked on the way into `wiping` (and `lost`) before
// any wipe step; the wipe image's report carries the host's one-use token
// from its provisioning file, and a wrong, missing or replayed token is
// refused; a drive that does not sanitize is listed for destruction and
// the host still retires; a TPM that was not cleared fails the step, and
// the retry draws a new token; a lost host retires recording that its
// media were not wiped; and the report's rules and codec.

#define BOOST_TEST_MODULE metal_wipe_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace {

using enum m::host_state;

/// A registry, simulated hosts, a boot node and the engine.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    std::uint8_t next_token = 1;
    m::workflow_config cfg = [this] {
        m::workflow_config c;
        c.wipe_token = [this] { return m::bytes(32, next_token++); };
        return c;
    }();
    m::workflow_engine engine{registry, cfg};
    m::boot_agent agent{"bn-1", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;

    world() {
        const auto r = registry.propose(
            {.now_ms = now,
             .actor = "operator",
             .op = m::put_boot_node_command{.id = "bn-1",
                                            .certificate_fingerprint = m::bytes(32, 1),
                                            .address = "boot.lan:8471"}});
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
    }

    auto add_host(std::uint64_t machine) -> std::uint64_t {
        m::register_host_command c;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:00:%02x", static_cast<unsigned>(machine));
        c.identity.macs = {mac};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        const auto r = registry.propose({.now_ms = now, .actor = "operator", .op = c});
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        fleet.add(r->id);
        return r->id;
    }

    auto run(m::registry_operation op, std::string actor = "operator") -> m::registry_result {
        return *registry.propose({.now_ms = now, .actor = std::move(actor), .op = std::move(op)});
    }

    auto goal(std::uint64_t id, m::host_goal g) -> m::registry_result {
        return run(m::set_goal_command{.host_id = id, .goal = g});
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    auto round() -> void {
        now += 1000;
        engine.tick(now);
        agent.tick(now);
        env.tick(now);
    }

    template<typename F> auto until(F&& done, int limit = 200) -> bool {
        for (int i = 0; i < limit; ++i) {
            if (done()) {
                return true;
            }
            round();
        }
        return done();
    }

    auto in(std::uint64_t id, m::host_state s) {
        return [this, id, s] { return host(id).state == s; };
    }

    /// A host in service, then drained.
    auto drained_host(std::uint64_t machine) -> std::uint64_t {
        const auto id = add_host(machine);
        BOOST_TEST_REQUIRE(goal(id, m::host_goal::in_service).ok());
        BOOST_TEST_REQUIRE(until(in(id, in_service)));
        BOOST_TEST_REQUIRE(goal(id, m::host_goal::drained).ok());
        BOOST_TEST_REQUIRE(until(in(id, drained)));
        return id;
    }

    /// A host whose wipe step the boot node has powered, its report not
    /// sent.
    auto wiping_host(std::uint64_t machine) -> m::host_record {
        const auto id = drained_host(machine);
        env.play_wipe = false;
        BOOST_TEST_REQUIRE(goal(id, m::host_goal::retired).ok());
        BOOST_TEST_REQUIRE(until([&] {
            const auto h = host(id);
            return h.state == wiping && h.step.kind == m::step_kind::wipe &&
                   h.step.state_entered == h.state_entered && h.step.powered;
        }));
        return host(id);
    }
};

auto transition_details(const m::host_record& h, m::host_state to) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& e : h.events) {
        if (e.kind == m::event_kind::transition && e.to == to) {
            out.push_back(e.detail);
        }
    }
    return out;
}

auto clean_report(std::vector<std::string> serials) -> m::wipe_report {
    m::wipe_report r{.drives = {}, .tpm_cleared = true};
    for (auto& s : serials) {
        r.drives.push_back({.serial = std::move(s),
                            .key_destroyed = true,
                            .method = m::sanitize_method::crypto_erase,
                            .sanitized = true,
                            .detail = {}});
    }
    return r;
}

}  // namespace

BOOST_AUTO_TEST_CASE(retiring_revokes_first_then_wipes_with_the_token_and_retires) {
    world w;
    const auto id = w.drained_host(1);
    const auto serial = w.host(id).certificate_serial;
    BOOST_TEST_REQUIRE(!serial.empty());

    BOOST_TEST(w.goal(id, m::host_goal::retired).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, retired)));
    const auto h = w.host(id);

    // Requirement 11.1: revoked on the move into wiping, before its step.
    BOOST_TEST(h.certificate_serial.empty());
    BOOST_TEST_REQUIRE(h.revoked_serials.size() == 1U);
    BOOST_TEST(h.revoked_serials.front() == serial);
    const auto into = transition_details(h, wiping);
    BOOST_TEST_REQUIRE(into.size() == 1U);
    BOOST_TEST(into.front().find("revoked certificate " + serial) != std::string::npos);
    std::size_t revoked_at = 0;
    std::size_t first_wipe_step = 0;
    for (std::size_t i = 0; i < h.events.size(); ++i) {
        const auto& e = h.events[i];
        if (e.kind == m::event_kind::transition && e.to == wiping) {
            revoked_at = i;
        }
        if (first_wipe_step == 0 && e.kind == m::event_kind::step &&
            e.detail.find("wipe") != std::string::npos) {
            first_wipe_step = i;
        }
    }
    BOOST_TEST(revoked_at < first_wipe_step);

    // Requirement 11.2: the report is kept on the tombstone; the token is
    // used up.
    BOOST_TEST_REQUIRE(h.wipe.has_value());
    BOOST_TEST(h.wipe->tpm_cleared);
    BOOST_TEST(m::drives_to_destroy(*h.wipe).empty());
    BOOST_TEST(h.wipe_token.empty());
    BOOST_TEST(h.step.detail == "1 of 1 drives sanitized; TPM cleared");
    // Requirement 11.7: the wipe image powered off.
    BOOST_TEST((w.fleet.machine(id)->power == m::power_state::off));

    const auto described = m::api_detail::host_json(h, "arn:aws:metal:::host/1");
    BOOST_TEST(described.at("MediaWiped").as_bool());
    BOOST_TEST(described.at("RevokedCertificateSerials").as_array().size() == 1U);
    BOOST_TEST(described.at("Wipe").as_object().at("TpmCleared").as_bool());
    BOOST_TEST(!described.contains("WipeToken"));
}

BOOST_AUTO_TEST_CASE(the_provisioning_file_carries_the_token_and_only_it_finishes_the_wipe) {
    world w;
    const auto h = w.wiping_host(2);
    BOOST_TEST_REQUIRE(h.wipe_token == m::bytes(32, 1));

    // Requirement 11.4: the wipe boot's provisioning file carries it.
    std::string file;
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        file = m::provisioning_file(*sm.host(h.host_id), *sm.boot_node("bn-1"));
    }));
    std::string hex;
    for (int i = 0; i < 32; ++i) {
        hex += "01";
    }
    BOOST_TEST(file.find("\nwipe_token " + hex + "\n") != std::string::npos, file);
    // And the step its report finishes (task 12c).
    BOOST_TEST(file.find("\nwipe_step " + std::to_string(h.step.seq) + "\n") != std::string::npos,
               file);

    const auto report = clean_report({"S-1", "S-2"});
    // A boot node cannot finish it without a report.
    auto r = w.run(m::report_step_command{.host_id = h.host_id, .seq = h.step.seq, .ok = true},
                   "boot-node/bn-1");
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(r.detail == "a wipe step ends with the wipe image's report");
    // No token, a wrong one, a short one.
    for (const auto& token : {m::bytes{}, m::bytes(32, 2), m::bytes(31, 1)}) {
        r = w.run(m::report_wipe_command{
            .host_id = h.host_id, .seq = h.step.seq, .token = token, .report = report});
        BOOST_TEST((r.status == m::registry_status::forbidden));
    }
    BOOST_TEST((w.host(h.host_id).step.status != m::step_status::done));

    r = w.run(m::report_wipe_command{
        .host_id = h.host_id, .seq = h.step.seq, .token = h.wipe_token, .report = report});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST(w.host(h.host_id).wipe_token.empty());
    // The same report again finds the step done; another report with the
    // spent token changes nothing.
    r = w.run(m::report_wipe_command{
        .host_id = h.host_id, .seq = h.step.seq, .token = h.wipe_token, .report = report});
    BOOST_TEST((r.ok() && r.existing));
    BOOST_TEST((w.host(h.host_id).wipe == report));

    BOOST_TEST_REQUIRE(w.until(w.in(h.host_id, retired)));
    // A tombstone has no token in any provisioning file.
    BOOST_TEST(w.host(h.host_id).wipe_token.empty());
}

BOOST_AUTO_TEST_CASE(a_drive_that_will_not_sanitize_is_listed_and_the_host_still_retires) {
    world w;
    const auto h = w.wiping_host(3);
    auto report = clean_report({"S-1", "S-2", "S-3"});
    report.drives[1].sanitized = false;
    report.drives[1].method = m::sanitize_method::none;
    report.drives[1].detail = "sanitize not supported; secure erase refused";
    report.drives[2].method = m::sanitize_method::block_erase;
    const auto r = w.run(m::report_wipe_command{
        .host_id = h.host_id, .seq = h.step.seq, .token = h.wipe_token, .report = report});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST_REQUIRE(w.until(w.in(h.host_id, retired)));
    const auto done = w.host(h.host_id);
    BOOST_TEST(done.step.detail ==
               "2 of 3 drives sanitized; for physical destruction: S-2; TPM cleared");
    const auto described = m::api_detail::host_json(done, "arn:aws:metal:::host/1");
    const auto& destroy = described.at("Wipe").as_object().at("NeedsPhysicalDestruction");
    BOOST_TEST_REQUIRE(destroy.as_array().size() == 1U);
    BOOST_TEST(destroy.as_array()[0].as_string() == "S-2");
    BOOST_TEST(described.at("MediaWiped").as_bool());
}

BOOST_AUTO_TEST_CASE(a_tpm_left_uncleared_fails_and_the_retry_draws_a_new_token) {
    world w;
    const auto h = w.wiping_host(4);
    auto report = clean_report({"S-1"});
    report.tpm_cleared = false;
    auto r = w.run(m::report_wipe_command{
        .host_id = h.host_id, .seq = h.step.seq, .token = h.wipe_token, .report = report});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST_REQUIRE(w.until(w.in(h.host_id, failed)));
    auto f = w.host(h.host_id);
    BOOST_TEST((f.failed_from == wiping));
    BOOST_TEST(f.failure_reason.find("the TPM owner hierarchy was not cleared") !=
               std::string::npos);
    BOOST_TEST(f.wipe_token.empty());  // leaving wiping clears it

    // The operator retries: back into wiping with a fresh token, and the
    // old one is refused.
    BOOST_TEST(w.goal(h.host_id, m::host_goal::retired).ok());
    BOOST_TEST_REQUIRE(w.until([&] {
        const auto x = w.host(h.host_id);
        return x.state == wiping && x.step.kind == m::step_kind::wipe &&
               x.step.state_entered == x.state_entered && x.step.powered;
    }));
    const auto again = w.host(h.host_id);
    BOOST_TEST(again.wipe_token == m::bytes(32, 2));
    BOOST_TEST(!again.wipe.has_value());
    // Nothing was left to revoke the second time.
    BOOST_TEST(again.revoked_serials.size() == 1U);
    r = w.run(m::report_wipe_command{.host_id = again.host_id,
                                     .seq = again.step.seq,
                                     .token = h.wipe_token,
                                     .report = clean_report({"S-1"})});
    BOOST_TEST((r.status == m::registry_status::forbidden), r.detail);
    r = w.run(m::report_wipe_command{.host_id = again.host_id,
                                     .seq = again.step.seq,
                                     .token = again.wipe_token,
                                     .report = clean_report({"S-1"})});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    BOOST_TEST_REQUIRE(w.until(w.in(h.host_id, retired)));
}

BOOST_AUTO_TEST_CASE(a_lost_host_is_revoked_and_retires_unwiped) {
    world w;
    const auto id = w.add_host(5);
    BOOST_TEST_REQUIRE(w.goal(id, m::host_goal::in_service).ok());
    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)));
    const auto serial = w.host(id).certificate_serial;

    auto h = w.host(id);
    auto r = w.run(m::transition_command{.host_id = id,
                                         .from = in_service,
                                         .to = lost,
                                         .expected_version = h.version,
                                         .reason = "chassis gone"});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    h = w.host(id);
    BOOST_TEST(h.certificate_serial.empty());  // Requirement 13.1
    BOOST_TEST((h.revoked_serials == std::vector<std::string>{serial}));
    BOOST_TEST(m::api_detail::host_json(h, "arn:aws:metal:::host/1")
                   .at("RevokedCertificateSerials")
                   .as_array()
                   .size() == 1U);

    r = w.run(m::transition_command{.host_id = id, .from = lost, .to = retired});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    h = w.host(id);
    const auto into = transition_details(h, retired);
    BOOST_TEST_REQUIRE(into.size() == 1U);
    BOOST_TEST(into.front().find("its media were not wiped") != std::string::npos);
    BOOST_TEST(!m::api_detail::host_json(h, "arn:aws:metal:::host/1")
                    .at("MediaWiped")
                    .as_bool());  // Requirement 11.6
}

BOOST_AUTO_TEST_CASE(a_move_into_wiping_needs_a_token_and_nothing_else_takes_one) {
    world w;
    const auto id = w.drained_host(6);
    const auto v = w.host(id).version;
    auto r = w.run(m::transition_command{.host_id = id, .from = drained, .to = wiping});
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(r.detail == "into wiping needs a 32-byte wipe token (Requirement 11.4)");
    r = w.run(m::transition_command{
        .host_id = id, .from = drained, .to = booting, .wipe_token = m::bytes(32, 9)});
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(w.host(id).version == v);
    BOOST_TEST(!w.host(id).certificate_serial.empty());  // nothing revoked

    // The default token source: 32 bytes, fresh each time.
    const auto a = m::random_wipe_token();
    const auto b = m::random_wipe_token();
    BOOST_TEST(a.size() == 32U);
    BOOST_TEST((a != b));
    m::workflow_config cfg;
    auto h = w.host(id);
    h.goal = m::host_goal::retired;
    const auto op = m::plan(h, w.now, cfg);
    BOOST_TEST_REQUIRE(op.has_value());
    const auto* t = std::get_if<m::transition_command>(&*op);
    BOOST_TEST_REQUIRE(t != nullptr);
    BOOST_TEST((t->to == wiping));
    BOOST_TEST(t->wipe_token.size() == 32U);
}

BOOST_AUTO_TEST_CASE(wipe_reports_are_bounded_and_round_trip) {
    BOOST_TEST(!m::wipe_report_fault(clean_report({"S-1", "S-2"})).has_value());
    BOOST_TEST(m::wipe_report_fault(clean_report({"S-1", "S-1"})).value_or("") ==
               "drive S-1 is reported twice");
    BOOST_TEST(m::wipe_report_fault(clean_report({""})).has_value());
    BOOST_TEST(m::wipe_report_fault(clean_report({std::string(129, 'x')})).has_value());
    auto r = clean_report({"S-1"});
    r.drives[0].method = m::sanitize_method::none;
    BOOST_TEST(m::wipe_report_fault(r).value_or("") == "drive S-1 is sanitized by no method");
    r = clean_report({"S-1"});
    r.drives[0].detail = std::string(513, 'd');
    BOOST_TEST(m::wipe_report_fault(r).has_value());
    std::vector<std::string> many;
    for (int i = 0; i < 257; ++i) {
        many.push_back("S-" + std::to_string(i));
    }
    BOOST_TEST(m::wipe_report_fault(clean_report(many)).has_value());

    for (std::uint8_t i = 1; i <= m::last_sanitize_method; ++i) {
        const auto method = static_cast<m::sanitize_method>(i);
        BOOST_TEST((m::parse_sanitize_method(m::to_string(method)) == method));
    }
    BOOST_TEST(!m::parse_sanitize_method("shred").has_value());

    auto report = clean_report({"S-1", "S-2"});
    report.drives[1] = {.serial = "S-2",
                        .key_destroyed = false,
                        .method = m::sanitize_method::ata_secure_erase,
                        .sanitized = false,
                        .detail = "aborted"};
    report.tpm_cleared = false;
    m::registry_codec::writer wr;
    put(wr, report);
    const auto bytes = std::vector<std::byte>(wr.view().begin(), wr.view().end());
    m::registry_codec::reader rd(bytes);
    BOOST_TEST((m::get_wipe_report(rd) == report));
    for (std::size_t cut = 0; cut < bytes.size(); ++cut) {
        m::registry_codec::reader part(std::span<const std::byte>(bytes).first(cut));
        BOOST_CHECK_THROW((void)m::get_wipe_report(part), m::registry_codec_error);
    }
}
