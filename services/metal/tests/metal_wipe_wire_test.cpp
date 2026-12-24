// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 12b: the wipe image's report on the wire (.kiro/specs/
// metal-host-lifecycle/ Requirements 11.2 and 11.4). The report's strict
// JSON; the whole path, where a wiping host posts its report with the
// token from its provisioning file to the boot surface, beside the data
// layer and through a boot node apart over the uplink, and retires; and
// what is refused: another boot node relaying the host, a wrong token, a
// spent token, a report for a step the host is not on, and the data layer
// down (a 503 the wipe image retries).

#define BOOST_TEST_MODULE metal_wipe_wire_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/wipe_wire.hpp>
#include <kythira/metal/workflow.hpp>

#include <boost/json.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>

namespace m = kythira::metal;

namespace {

using enum m::host_state;

struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    m::workflow_engine engine{registry, cfg};
    m::boot_agent agent{"bn-1", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;

    world() {
        for (const auto* id : {"bn-1", "bn-2"}) {
            const auto r =
                registry.propose({.now_ms = now,
                                  .actor = "operator",
                                  .op = m::put_boot_node_command{
                                      .id = id,
                                      .certificate_fingerprint = m::bytes(32, id[3] == '1' ? 1 : 2),
                                      .address = std::string(id) + ".lan:8471"}});
            BOOST_TEST_REQUIRE(r->ok(), r->detail);
        }
        env.play_wipe = false;
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    template<typename F> auto until(F&& done, int limit = 200) -> bool {
        for (int i = 0; i < limit; ++i) {
            if (done()) {
                return true;
            }
            now += 1000;
            engine.tick(now);
            agent.tick(now);
            env.tick(now);
        }
        return done();
    }

    /// A host in `wiping` whose wipe image has booted.
    auto wiping_host(std::uint64_t machine) -> m::host_record {
        m::register_host_command c;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:0e:%02x", static_cast<unsigned>(machine));
        c.identity.macs = {mac};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        const auto r = registry.propose({.now_ms = now, .actor = "operator", .op = c});
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        const auto id = r->id;
        fleet.add(id);
        for (const auto g : {m::host_goal::in_service, m::host_goal::retired}) {
            BOOST_TEST_REQUIRE(registry
                                   .propose({.now_ms = now,
                                             .actor = "operator",
                                             .op = m::set_goal_command{.host_id = id, .goal = g}})
                                   ->ok());
            BOOST_TEST_REQUIRE(until([&] {
                const auto h = host(id);
                return g == m::host_goal::in_service
                           ? h.state == in_service
                           : h.state == wiping && h.step.kind == m::step_kind::wipe &&
                                 h.step.state_entered == h.state_entered && h.step.powered;
            }));
        }
        return host(id);
    }
};

auto report() -> m::wipe_report {
    return {.drives = {{.serial = "S1",
                        .key_destroyed = true,
                        .method = m::sanitize_method::crypto_erase,
                        .sanitized = true,
                        .detail = {}},
                       {.serial = "S2",
                        .key_destroyed = true,
                        .method = m::sanitize_method::ata_secure_erase,
                        .sanitized = false,
                        .detail = "security erase aborted"}},
            .tpm_cleared = true};
}

auto body_for(const m::host_record& h, const m::bytes& token = {}) -> std::string {
    return m::encode_wipe_json({.host_id = h.host_id,
                                .seq = h.step.seq,
                                .token = token.empty() ? h.wipe_token : token,
                                .report = report()});
}

auto outcome(const std::string& body) -> std::string {
    const auto v = boost::json::parse(body);
    return std::string(v.as_object().at("Outcome").as_string());
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_report_is_strict_json) {
    const m::wipe_submission s{
        .host_id = 3, .seq = 9, .token = m::bytes(32, 0x5a), .report = report()};
    const auto body = m::encode_wipe_json(s);
    std::string hex;
    for (int i = 0; i < 32; ++i) {
        hex += "5a";
    }
    BOOST_TEST(body.find("\"Token\":\"" + hex + "\"") != std::string::npos, body);
    BOOST_TEST((m::decode_wipe_json(body).value() == s));

    auto refused = [](const std::string& b) { return !m::decode_wipe_json(b).ok(); };
    const std::string token(64, 'a');
    const auto with = [&](const std::string& extra, const std::string& drives,
                          const std::string& tok) {
        return R"({"HostId":3,"Seq":9,"Token":")" + tok + R"(","TpmCleared":true,"Drives":[)" +
               drives + "]" + extra + "}";
    };
    const std::string drive =
        R"({"Serial":"S1","KeyDestroyed":true,"Method":"block_erase","Sanitized":true})";
    BOOST_TEST(m::decode_wipe_json(with("", drive, token)).ok());  // Detail is optional
    BOOST_TEST(refused(with(R"(,"Extra":1)", drive, token)));
    BOOST_TEST(refused(with("", drive, std::string(62, 'a'))));
    BOOST_TEST(refused(with("", drive, std::string(64, 'g'))));
    BOOST_TEST(refused(with("", drive + "," + drive, token)));  // S1 twice
    BOOST_TEST(refused(with(
        "", R"({"Serial":"S1","KeyDestroyed":true,"Method":"shred","Sanitized":true})", token)));
    BOOST_TEST(refused(with(
        "", R"({"Serial":"S1","KeyDestroyed":true,"Method":"none","Sanitized":true})", token)));
    BOOST_TEST(refused(R"({"HostId":0,"Seq":9,"Token":")" + token +
                       R"(","TpmCleared":true,"Drives":[]})"));
    BOOST_TEST(refused("[]"));
    BOOST_TEST(refused(std::string(m::max_wipe_body + 1, ' ')));
}

// Beside the data layer: the boot surface hands the report to the
// registry, and the host retires.
BOOST_AUTO_TEST_CASE(a_report_through_the_boot_surface_retires_the_host) {
    world w;
    const auto h = w.wiping_host(1);
    m::local_uplink local(w.registry, "bn-1", [&] { return w.now; });
    m::directory_image_store images(std::filesystem::temp_directory_path());
    m::boot_server server({}, local, images);
    auto post = [&](const std::string& body) {
        return server.handle({.method = "POST", .target = "/v1/wipe", .body = body});
    };
    BOOST_TEST(server.handle({.method = "GET", .target = "/v1/wipe"}).status == 405U);
    BOOST_TEST(post("{}").status == 400U);
    BOOST_TEST(post(std::string(m::max_wipe_body + 1, ' ')).status == 413U);

    auto r = post(body_for(h, m::bytes(32, 0x77)));
    BOOST_TEST(r.status == 403U, r.body);
    auto stale = h;
    stale.step.seq += 1;
    r = post(body_for(stale));
    BOOST_TEST(r.status == 409U, r.body);

    r = post(body_for(h));
    BOOST_TEST_REQUIRE(r.status == 200U, r.body);
    BOOST_TEST(r.content_type == "application/json");
    BOOST_TEST(outcome(r.body) == "done");
    const auto after = w.host(h.host_id);
    BOOST_TEST((after.wipe == report()));
    BOOST_TEST(after.events.back().actor ==
               "wipe-image/" + std::to_string(h.host_id) + " via boot-node/bn-1");
    // Sent again (a lost answer): the same answer, nothing new.
    r = post(body_for(h));
    BOOST_TEST(r.status == 200U, r.body);
    BOOST_TEST(w.host(h.host_id).events.size() == after.events.size());
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(h.host_id).state == retired; }));
}

// A boot node apart: relayed unchanged over the uplink, only for the
// caller's own hosts; the data layer down is a 503 the wipe image retries.
BOOST_AUTO_TEST_CASE(a_boot_node_apart_relays_only_its_own_hosts) {
    world w;
    const auto h = w.wiping_host(2);
    bool up = true;
    auto uplink_for = [&](std::uint8_t fingerprint) {
        return m::remote_uplink(
            [&, fingerprint](std::string_view method, std::string_view path,
                             std::string body) -> std::optional<std::pair<unsigned, std::string>> {
                if (!up) {
                    return std::nullopt;
                }
                const auto r = m::serve_boot_uplink(w.registry, method, path, body,
                                                    m::bytes(32, fingerprint), w.now);
                return std::pair{r.status, r.body};
            });
    };
    auto bn1 = uplink_for(1);
    auto bn2 = uplink_for(2);
    const auto body = body_for(h);

    auto r = bn2.wipe(body);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->first == 403U, r->second);
    BOOST_TEST(!w.host(h.host_id).wipe.has_value());

    up = false;
    m::directory_image_store images(std::filesystem::temp_directory_path());
    m::boot_server server({}, bn1, images);
    BOOST_TEST(server.handle({.method = "POST", .target = "/v1/wipe", .body = body}).status ==
               503U);
    up = true;
    const auto ok = server.handle({.method = "POST", .target = "/v1/wipe", .body = body});
    BOOST_TEST_REQUIRE(ok.status == 200U, ok.body);
    BOOST_TEST(outcome(ok.body) == "done");
    BOOST_TEST(w.host(h.host_id).step.detail ==
               "1 of 2 drives sanitized; for physical destruction: S2; TPM cleared");
    BOOST_TEST_REQUIRE(w.until([&] { return w.host(h.host_id).state == retired; }));

    // The tombstone's token is spent: the same report for a host that is
    // gone from wiping is a 409, never a second wipe record.
    r = bn1.wipe(body);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->first == 409U, r->second);
}
