// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 5b: a boot node apart from the data layer
// (.kiro/specs/metal-host-lifecycle/ Requirements 4.4, 4.5, 14.5, 15.2).
// The data layer's two uplink calls, known only by the caller's
// certificate; the boot node's remote uplink over them, a boot server on
// top that keeps serving its last copy when the data layer goes away; the
// sealed last-copy cache, refused under another key, another boot node or
// a flipped byte; the S3 image cache, which serves only bytes whose digest
// matches; the boot agent's power steps over the uplink (task 5b-2),
// refused for another boot node's host; and seeded mutations through
// every decoder here.

#define BOOST_TEST_MODULE metal_boot_uplink_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/s3_image_fetch.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <openssl/evp.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <random>
#include <string>
#include <unistd.h>
#include <vector>

namespace m = kythira::metal;

namespace {

using m::host_state;

auto sha256(std::string_view s) -> m::bytes {
    m::bytes out(32);
    unsigned int n = 0;
    EVP_Digest(s.data(), s.size(), out.data(), &n, EVP_sha256(), nullptr);
    return out;
}

const m::bytes bn1_key = m::bytes(32, 1);
const m::bytes bn2_key = m::bytes(32, 2);

/// A registry with boot nodes bn-1 and bn-2, an image, and a host each.
struct world {
    m::local_registry registry;
    std::int64_t now = 1'000'000;
    std::uint64_t h1 = 0;
    std::uint64_t h2 = 0;

    world() {
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = bn1_key, .address = "boot.lan:8471"});
        put(m::put_boot_node_command{
            .id = "bn-2", .certificate_fingerprint = bn2_key, .address = "boot2.lan"});
        put(m::put_image_command{.name = "khold-1",
                                 .s3_bucket = "images",
                                 .s3_key = "khold/khold-1.efi",
                                 .digest = sha256("khold image bytes"),
                                 .pcr11 = m::bytes(32, 0x11)});
        h1 = add_host("02:00:00:00:0a:01", "bn-1", "SIM-1");
        h2 = add_host("02:00:00:00:0b:01", "bn-2", "SIM-2");
    }

    auto put(m::registry_operation op) -> m::registry_result {
        auto r = registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto add_host(const std::string& mac, const std::string& boot_node, const std::string& serial)
        -> std::uint64_t {
        m::register_host_command c;
        c.identity.macs = {mac};
        c.identity.serial = serial;
        c.power.driver = m::power_driver::simulated;
        c.image_id = 1;
        c.boot_node = boot_node;
        return put(c).id;
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    auto last_seen(const std::string& id) -> std::int64_t {
        std::int64_t out = 0;
        BOOST_TEST_REQUIRE(registry.read(
            [&](const m::registry_state_machine<>& sm) { out = sm.boot_node(id)->last_seen_ms; }));
        return out;
    }

    /// The data layer reached over the "wire" as boot node `key`, or not
    /// at all while `up` is false.
    auto transport(const m::bytes& key, const bool& up) -> m::boot_uplink_transport {
        return
            [this, key, &up](std::string_view method, std::string_view path,
                             std::string body) -> std::optional<std::pair<unsigned, std::string>> {
                if (!up) {
                    return std::nullopt;
                }
                now += 1000;
                const auto r = m::serve_boot_uplink(registry, method, path, body, key, now);
                return std::pair{r.status, r.body};
            };
    }
};

struct temp_dir {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / ("metal-uplink-" + std::to_string(::getpid()));
    temp_dir() { std::filesystem::create_directories(path); }
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
};

auto read_file(const std::filesystem::path& p) -> std::string {
    std::ifstream f(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

auto write_file(const std::filesystem::path& p, std::string_view content) -> void {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << content;
}

}  // namespace

// Requirement 4.5, 15.4: the caller is its certificate. A key no boot node
// was registered with gets nothing; each boot node gets its own hosts only;
// fetches record it as seen at most once a minute.
BOOST_AUTO_TEST_CASE(the_data_layer_knows_a_boot_node_by_its_certificate) {
    world w;
    auto r =
        m::serve_boot_uplink(w.registry, "GET", m::boot_snapshot_path, {}, m::bytes(32, 9), w.now);
    BOOST_TEST(r.status == 403U);
    r = m::serve_boot_uplink(w.registry, "GET", m::boot_snapshot_path, {}, {}, w.now);
    BOOST_TEST(r.status == 403U);

    const bool up = true;
    m::remote_uplink bn1(w.transport(bn1_key, up));
    auto s = bn1.snapshot();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    BOOST_TEST(s->boot_node.id == "bn-1");
    BOOST_TEST_REQUIRE(s->hosts.size() == 1U);
    BOOST_TEST(s->hosts.front().host_id == w.h1);
    const auto seen = w.last_seen("bn-1");
    BOOST_TEST(seen != 0);
    (void)bn1.snapshot();
    BOOST_TEST(w.last_seen("bn-1") == seen);  // within the minute: no entry
    w.now += m::boot_seen_interval_ms;
    (void)bn1.snapshot();
    BOOST_TEST(w.last_seen("bn-1") > seen);

    m::remote_uplink bn2(w.transport(bn2_key, up));
    s = bn2.snapshot();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    BOOST_TEST(s->hosts.front().host_id == w.h2);

    BOOST_TEST(
        m::serve_boot_uplink(w.registry, "PUT", m::boot_snapshot_path, {}, bn1_key, w.now).status ==
        404U);
    BOOST_TEST(m::serve_boot_uplink(w.registry, "POST", m::boot_discovery_path, "{", bn1_key, w.now)
                   .status == 400U);
}

// Requirement 3.1-3.2 over the uplink: a discovery report relayed by the
// boot node moves its own registered host to `discovered`; another boot
// node's host is left alone.
BOOST_AUTO_TEST_CASE(discovery_reports_cross_the_uplink) {
    world w;
    const bool up = true;
    m::remote_uplink bn1(w.transport(bn1_key, up));
    m::discovery_report report{.mac = "02:00:00:00:0a:01",
                               .macs = {"02:00:00:00:0a:01"},
                               .serial = "SIM-1",
                               .ek_hash = {},
                               .cpu_model = "x",
                               .cpu_cores = 4,
                               .memory_bytes = 8ULL << 30U,
                               .drives = {},
                               .nics = {}};
    auto a = bn1.discovery(report);
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST((a->outcome == m::discovery_outcome::discovered));
    BOOST_TEST(a->host_id == w.h1);
    BOOST_TEST((w.host(w.h1).state == host_state::discovered));

    report.mac = report.macs.front() = "02:00:00:00:0b:01";
    report.serial = "SIM-2";
    a = bn1.discovery(report);
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST((a->outcome == m::discovery_outcome::not_assigned));
    BOOST_TEST((w.host(w.h2).state == host_state::registered));

    // The answer's codec is strict.
    const m::discovery_answer ans{
        .outcome = m::discovery_outcome::mismatch, .host_id = 7, .detail = "serial"};
    auto d = m::decode_discovery_answer(m::encode_discovery_answer(ans));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((d->outcome == ans.outcome && d->host_id == 7U && d->detail == "serial"));
    BOOST_TEST(!m::decode_discovery_answer(R"({"Outcome":"lost","HostId":1})").ok());
    BOOST_TEST(!m::decode_discovery_answer(R"({"Outcome":"known","HostId":1,"Extra":1})").ok());
    BOOST_TEST(!m::decode_discovery_answer(R"({"HostId":1})").ok());
}

// Requirement 14.5: a boot node whose data layer goes away keeps serving
// from its last copy, sealed on disk, and a restarted boot node reads it
// back; it relays no discovery until the data layer is back.
BOOST_AUTO_TEST_CASE(the_last_copy_keeps_serving_while_the_data_layer_is_away) {
    world w;
    temp_dir dir;
    bool up = true;
    m::remote_uplink uplink(w.transport(bn1_key, up));
    m::directory_image_store images(dir.path);
    const m::boot_snapshot_cache cache(dir.path / "last-copy", m::bytes(32, 0x5A), "bn-1");
    BOOST_TEST(!cache.fault());

    m::boot_server server({}, uplink, images);
    BOOST_TEST_REQUIRE(server.refresh());
    BOOST_TEST_REQUIRE(cache.save(*server.current()));

    const m::boot_request script{
        .method = "GET", .target = "/v1/boot?mac=02:00:00:00:0a:01", .body = {}};
    const auto before = server.handle(script);
    BOOST_TEST(before.status == 200U);

    // The data layer goes away, and the boot node restarts.
    up = false;
    m::boot_server restarted({}, uplink, images);
    BOOST_TEST(!restarted.refresh());
    BOOST_TEST(restarted.handle(script).status == 503U);  // nothing yet
    auto last = cache.load();
    BOOST_TEST_REQUIRE(last.ok(), last.error());
    restarted.restore(std::move(last).value());
    const auto after = restarted.handle(script);
    BOOST_TEST(after.status == 200U);
    BOOST_TEST(after.body == before.body);
    BOOST_TEST(!restarted.connected());
    const m::boot_request report{.method = "POST",
                                 .target = "/v1/discovery",
                                 .body = m::encode_discovery_report({.mac = "02:00:00:00:0c:01",
                                                                     .macs = {"02:00:00:00:0c:01"},
                                                                     .serial = "X",
                                                                     .ek_hash = {},
                                                                     .cpu_model = "x",
                                                                     .cpu_cores = 1,
                                                                     .memory_bytes = 1ULL << 30U,
                                                                     .drives = {},
                                                                     .nics = {}})};
    BOOST_TEST(restarted.handle(report).status == 503U);  // no change while away
}

// The sealed copy opens only with its key, for its boot node, undamaged.
BOOST_AUTO_TEST_CASE(the_last_copy_is_sealed) {
    world w;
    temp_dir dir;
    const auto file = dir.path / "last-copy";
    std::optional<m::boot_snapshot> snap;
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        snap = *m::build_boot_snapshot(sm, "bn-1");
    }));
    const m::boot_snapshot_cache cache(file, m::bytes(32, 0x5A), "bn-1");
    BOOST_TEST(!cache.load().ok());  // none yet
    BOOST_TEST_REQUIRE(cache.save(*snap));
    auto back = cache.load();
    BOOST_TEST_REQUIRE(back.ok(), back.error());
    BOOST_TEST((*back == *snap));

    // Nothing in it is readable as written.
    const auto sealed = read_file(file);
    BOOST_TEST(sealed.find("02:00:00:00:0a:01") == std::string::npos);
    BOOST_TEST(sealed.find("boot.lan") == std::string::npos);

    BOOST_TEST(!m::boot_snapshot_cache(file, m::bytes(32, 0x5B), "bn-1").load().ok());
    BOOST_TEST(!m::boot_snapshot_cache(file, m::bytes(32, 0x5A), "bn-2").load().ok());
    BOOST_TEST(m::boot_snapshot_cache(file, m::bytes(16, 0x5A), "bn-1").fault().has_value());
    for (std::size_t i = 0; i < sealed.size(); i += 7) {
        auto damaged = sealed;
        damaged[i] = static_cast<char>(damaged[i] ^ 0x40);
        write_file(file, damaged);
        BOOST_TEST(!cache.load().ok(), "byte " << i);
    }
    write_file(file, sealed.substr(0, 20));
    BOOST_TEST(!cache.load().ok());
}

// Requirement 4.4: images come from S3 by their record and are served only
// once their digest matches; a wrong object is never served and is gone.
BOOST_AUTO_TEST_CASE(the_image_cache_fetches_from_s3_and_checks_the_digest) {
    temp_dir dir;
    std::map<std::string, std::string> bucket{{"khold/khold-1.efi", "khold image bytes"},
                                              {"khold/bad.efi", "not the image"}};
    int fetches = 0;
    m::s3_image_cache cache(dir.path,
                            [&](const std::string& b, const std::string& key,
                                const std::filesystem::path& to) -> std::optional<std::string> {
                                ++fetches;
                                if (b != "images" || !bucket.contains(key)) {
                                    return "NoSuchKey";
                                }
                                write_file(to, bucket.at(key));
                                return std::nullopt;
                            });
    const m::boot_image_ref good{.image_id = 1,
                                 .name = "khold-1",
                                 .s3_bucket = "images",
                                 .s3_key = "khold/khold-1.efi",
                                 .digest = sha256("khold image bytes")};
    auto p = cache.find(good);
    BOOST_TEST_REQUIRE(p.has_value());
    BOOST_TEST(read_file(*p) == "khold image bytes");
    BOOST_TEST(cache.find(good).has_value());
    BOOST_TEST(fetches == 1);  // cached

    auto bad = good;
    bad.s3_key = "khold/bad.efi";
    bad.digest = sha256("another image");
    BOOST_TEST(!cache.find(bad).has_value());
    BOOST_TEST(cache.last_error().find("does not match") != std::string::npos);
    BOOST_TEST(!std::filesystem::exists(dir.path / (m::api_detail::hex(bad.digest) + ".efi")));

    auto missing = good;
    missing.s3_key = "khold/none.efi";
    missing.digest = sha256("none");
    BOOST_TEST(!cache.find(missing).has_value());
    BOOST_TEST(cache.last_error() == "NoSuchKey");
    BOOST_TEST(!std::filesystem::exists(dir.path / (m::api_detail::hex(missing.digest) + ".part")));
}

// The repository's fuzz convention: seeded mutations through every decoder
// a boot node or the data layer runs on bytes from the other side.
BOOST_AUTO_TEST_CASE(a_boot_agent_apart_drives_power_over_the_uplink) {
    world w;
    // The engine begins each host's discovery netboot once it is asked to
    // bring them into service.
    for (const auto id : {w.h1, w.h2}) {
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service});
    }
    m::workflow_engine engine(w.registry, {.actor = "workflow"});
    BOOST_TEST(engine.tick(++w.now) == 2U);
    BOOST_TEST((w.host(w.h1).step.kind == m::step_kind::netboot));
    BOOST_TEST(!w.host(w.h1).step.powered);

    bool up = true;
    m::remote_uplink uplink1(w.transport(bn1_key, up));
    // Only the caller's own host comes back.
    const auto steps = uplink1.power_steps("bn-1");
    BOOST_TEST_REQUIRE(steps.has_value());
    BOOST_TEST_REQUIRE(steps->size() == 1U);
    BOOST_TEST(steps->front().host_id == w.h1);
    BOOST_TEST((steps->front().power.driver == m::power_driver::simulated));

    m::simulated_fleet fleet;
    m::simulated_drivers drivers(fleet);
    m::boot_agent agent("bn-1", static_cast<m::power_step_link&>(uplink1), drivers.lookup());
    BOOST_TEST(agent.tick(++w.now) == 1U);
    BOOST_TEST(w.host(w.h1).step.powered);
    BOOST_TEST(fleet.machine(w.h1)->power_actions == 1U);
    BOOST_TEST(fleet.machine(w.h1)->network_boots == 1U);
    // bn-2's host was left alone, and a powered step is not acted on again.
    BOOST_TEST(!w.host(w.h2).step.powered);
    BOOST_TEST(agent.tick(++w.now) == 0U);
    BOOST_TEST(fleet.machine(w.h1)->power_actions == 1U);

    // bn-2 cannot report on bn-1's host, nor anyone on a host that is not.
    const auto h2_seq = w.host(w.h2).step.seq;
    auto r = m::serve_boot_uplink(w.registry, "POST", m::boot_power_path,
                                  m::encode_power_report({.host_id = w.h1,
                                                          .seq = w.host(w.h1).step.seq,
                                                          .phase = m::power_phase::failed,
                                                          .detail = "not mine"}),
                                  bn2_key, ++w.now);
    BOOST_TEST(r.status == 403U);
    r = m::serve_boot_uplink(w.registry, "POST", m::boot_power_path,
                             m::encode_power_report({.host_id = 999, .seq = 1}), bn2_key, ++w.now);
    BOOST_TEST(r.status == 404U);
    r = m::serve_boot_uplink(w.registry, "POST", m::boot_power_path, "{\"HostId\": 1}", bn2_key,
                             ++w.now);
    BOOST_TEST(r.status == 400U);
    // An unknown certificate learns nothing.
    r = m::serve_boot_uplink(w.registry, "GET", m::boot_power_steps_path, "", m::bytes(32, 9),
                             ++w.now);
    BOOST_TEST(r.status == 403U);

    // While the data layer is away the agent acts on nothing.
    up = false;
    m::remote_uplink uplink2(w.transport(bn2_key, up));
    m::boot_agent agent2("bn-2", static_cast<m::power_step_link&>(uplink2), drivers.lookup());
    BOOST_TEST(agent2.tick(++w.now) == 0U);
    BOOST_TEST(fleet.machine(w.h2) == nullptr);
    up = true;
    BOOST_TEST(agent2.tick(++w.now) == 1U);
    BOOST_TEST(w.host(w.h2).step.seq == h2_seq);
    BOOST_TEST(w.host(w.h2).step.powered);
}

BOOST_AUTO_TEST_CASE(power_steps_decode_strictly) {
    m::host_record h;
    h.host_id = 4;
    h.state = host_state::registered;
    h.state_entered = 2;
    h.step = {.seq = 3,
              .kind = m::step_kind::netboot,
              .state = host_state::registered,
              .state_entered = 2,
              .status = m::step_status::pending};
    h.power = {.driver = m::power_driver::redfish,
               .address = "https://bmc-4",
               .credentials = m::bytes(40, 7),
               .certificate_pin = m::bytes(32, 8)};
    h.boot_node = "bn-1";
    const auto body = m::encode_power_steps({h});
    const auto back = m::decode_power_steps(body);
    BOOST_TEST_REQUIRE(back.ok(), back.error());
    BOOST_TEST_REQUIRE(back.value().size() == 1U);
    const auto& g = back.value().front();
    BOOST_TEST(g.host_id == 4U);
    BOOST_TEST(g.step.seq == 3U);
    BOOST_TEST((g.power == h.power));
    BOOST_TEST(m::wants_power(g));

    // A step that no longer wants power, an unknown field, a value out of
    // range: refused, so an answer cannot make the agent act on them.
    auto done = h;
    done.step.status = m::step_status::done;
    BOOST_TEST(!m::decode_power_steps(m::encode_power_steps({done})).ok());
    auto checks = h;
    checks.step.kind = m::step_kind::checks;
    BOOST_TEST(!m::decode_power_steps(m::encode_power_steps({checks})).ok());
    auto extra = body;
    extra.insert(extra.find("\"HostId\""), "\"Extra\":1,");
    BOOST_TEST(!m::decode_power_steps(extra).ok());
    BOOST_TEST(!m::decode_power_steps("{\"Steps\": [{\"HostId\": 1}]}").ok());
    BOOST_TEST(!m::decode_power_steps("[]").ok());

    const auto report = m::decode_power_report(m::encode_power_report(
        {.host_id = 4, .seq = 3, .phase = m::power_phase::done, .detail = "ok"}));
    BOOST_TEST_REQUIRE(report.ok(), report.error());
    BOOST_TEST((report.value().phase == m::power_phase::done));
    BOOST_TEST(!m::decode_power_report("{\"HostId\": 4, \"Seq\": 3, \"Phase\": 9}").ok());
}

BOOST_AUTO_TEST_CASE(seeded_mutations_never_break_the_decoders) {
    world w;
    std::optional<m::boot_snapshot> snap;
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        snap = *m::build_boot_snapshot(sm, "bn-1");
    }));
    const auto snap_bytes = m::encode_boot_snapshot(*snap);
    const std::string snapshot_body(reinterpret_cast<const char*>(snap_bytes.data()),
                                    snap_bytes.size());
    const auto answer = m::encode_discovery_answer(
        {.outcome = m::discovery_outcome::known, .host_id = 3, .detail = "x"});
    w.put(m::set_goal_command{.host_id = w.h1, .goal = m::host_goal::in_service});
    m::workflow_engine engine(w.registry, {.actor = "workflow"});
    (void)engine.tick(++w.now);
    std::vector<m::host_record> wanting;
    BOOST_TEST_REQUIRE(w.registry.read([&](const m::registry_state_machine<>& sm) {
        for (const auto& [id, h] : sm.hosts()) {
            wanting.push_back(h);
        }
    }));
    const auto steps = m::encode_power_steps(wanting);
    const auto power = m::encode_power_report({.host_id = w.h1, .seq = 1, .detail = "x"});
    std::mt19937_64 rng(5);
    for (int i = 0; i < 4000; ++i) {
        auto s = snapshot_body;
        auto a = answer;
        auto st = steps;
        auto p = power;
        for (int f = 0; f < 1 + static_cast<int>(rng() % 4); ++f) {
            s[rng() % s.size()] = static_cast<char>(rng() & 0xFFU);
            a[rng() % a.size()] = static_cast<char>(rng() & 0xFFU);
            st[rng() % st.size()] = static_cast<char>(rng() & 0xFFU);
            p[rng() % p.size()] = static_cast<char>(rng() & 0xFFU);
        }
        BOOST_CHECK_NO_THROW((void)m::decode_power_steps(st));
        BOOST_CHECK_NO_THROW((void)m::decode_power_policies(st));
        BOOST_CHECK_NO_THROW((void)m::decode_power_policy_report(p));
        BOOST_CHECK_NO_THROW((void)m::serve_boot_uplink(
            w.registry, "POST", m::boot_power_policy_path, p, bn1_key, w.now));
        BOOST_CHECK_NO_THROW(
            (void)m::serve_boot_uplink(w.registry, "POST", m::boot_power_path, p, bn1_key, w.now));
        if (rng() % 8 == 0) {
            s.resize(rng() % s.size());
        }
        m::remote_uplink uplink(
            [&](std::string_view, std::string_view,
                std::string) -> std::optional<std::pair<unsigned, std::string>> {
                return std::pair{200U, s};
            });
        BOOST_CHECK_NO_THROW((void)uplink.snapshot());
        BOOST_CHECK_NO_THROW((void)m::decode_discovery_answer(a));
        BOOST_CHECK_NO_THROW((void)m::serve_boot_uplink(w.registry, "POST", m::boot_discovery_path,
                                                        a, bn1_key, w.now));
    }
}

BOOST_AUTO_TEST_CASE(image_fetches_are_signed_the_way_s3_checks_them) {
    namespace sigv4 = kythira::sigv4;
    const m::s3_image_source src{.endpoint = "https://s3.lan:9000",
                                 .region = "us-west-2",
                                 .access_key_id = "AKIDBOOT",
                                 .secret_access_key = "boot-secret"};
    BOOST_TEST(m::s3_endpoint_host(src.endpoint).value() == "s3.lan:9000");
    BOOST_TEST(m::s3_endpoint_host("http://[::1]:80/x").value() == "[::1]:80");
    BOOST_TEST(!m::s3_endpoint_host("s3.lan").has_value());
    BOOST_TEST(!m::s3_endpoint_host("https://").has_value());
    const auto target = m::s3_object_target("images", "khold/khold 1+.efi");
    BOOST_TEST(target == "/images/khold/khold%201%2B.efi");

    const auto now = std::chrono::system_clock::now();
    const auto headers = m::sign_s3_get(src, "s3.lan:9000", target, now);
    BOOST_TEST_REQUIRE(headers.size() == 4U);
    BOOST_TEST(headers.front().first == "Host");
    sigv4::service_rules rules;
    rules.service = "s3";
    rules.s3_path_rules = true;
    rules.protocol = sigv4::error_protocol::s3;
    const auto at = std::chrono::floor<std::chrono::seconds>(now);
    const auto parsed =
        sigv4::parse(sigv4::request{"GET", target, "", headers, std::nullopt}, rules, at);
    BOOST_TEST_REQUIRE(parsed.has_value());
    BOOST_TEST(parsed->access_key_id == "AKIDBOOT");
    BOOST_TEST(parsed->scope.region == "us-west-2");
    BOOST_TEST(parsed->scope.service == "s3");
    BOOST_TEST(sigv4::verify(*parsed, sigv4::derive_signing_key("boot-secret", parsed->scope)));
    BOOST_TEST(!sigv4::verify(*parsed, sigv4::derive_signing_key("other", parsed->scope)));
    // Another object under the same signature does not verify.
    const auto moved = sigv4::parse(
        sigv4::request{"GET", "/images/khold/other.efi", "", headers, std::nullopt}, rules, at);
    BOOST_TEST_REQUIRE(moved.has_value());
    BOOST_TEST(!sigv4::verify(*moved, sigv4::derive_signing_key("boot-secret", moved->scope)));
}

// az-cold-start task 2b: a boot node apart gets the policy calls it owes
// over the uplink, makes them and reports; only for its own hosts.
BOOST_AUTO_TEST_CASE(a_boot_node_apart_pushes_power_on_policies) {
    world w;
    bool up = true;
    m::remote_uplink uplink1(w.transport(bn1_key, up));
    const auto tasks = uplink1.power_policies("bn-1", w.now, m::power_policies_per_pass);
    BOOST_TEST_REQUIRE(tasks.has_value());
    BOOST_TEST_REQUIRE(tasks->size() == 1U);
    BOOST_TEST(tasks->front().host.host_id == w.h1);
    BOOST_TEST(tasks->front().apply);

    m::simulated_fleet fleet;
    m::simulated_drivers drivers(fleet);
    m::boot_agent agent("bn-1", static_cast<m::power_step_link&>(uplink1), drivers.lookup());
    (void)agent.tick(++w.now);
    const auto h = w.host(w.h1);
    BOOST_TEST_REQUIRE(h.power_policy.has_value());
    BOOST_TEST(!h.power_policy->fault().has_value());
    BOOST_TEST((fleet.machine(w.h1)->policy == h.power_policy->policy));
    BOOST_TEST(!w.host(w.h2).power_policy.has_value());
    BOOST_TEST(uplink1.power_policies("bn-1", w.now, 8)->empty());

    // bn-2 cannot report on bn-1's host; a report must say what the BMC
    // holds or why not, not both or neither.
    const m::report_power_policy_command forged{
        .host_id = w.h1,
        .policy = h.power_policy->policy,
        .state = m::power_policy_state{.restore = m::power_restore::always_off, .delay_s = 0U}};
    auto r = m::serve_boot_uplink(w.registry, "POST", m::boot_power_policy_path,
                                  m::encode_power_policy_report(forged), bn2_key, ++w.now);
    BOOST_TEST(r.status == 403U);
    auto both = forged;
    both.error = "and an error";
    BOOST_TEST(!m::decode_power_policy_report(m::encode_power_policy_report(both)).ok());
    auto neither = forged;
    neither.state.reset();
    BOOST_TEST(!m::decode_power_policy_report(m::encode_power_policy_report(neither)).ok());
    const auto back = m::decode_power_policy_report(m::encode_power_policy_report(forged));
    BOOST_TEST_REQUIRE(back.ok(), back.error());
    BOOST_TEST((back.value() == forged));
    auto error_only = neither;
    error_only.error = "BMC busy";
    BOOST_TEST((m::decode_power_policy_report(m::encode_power_policy_report(error_only)).value() ==
                error_only));

    // The task list decodes strictly: a manual host, a tier above 3, an
    // unknown field or restore setting, or too many tasks are refused.
    m::power_policy_task t{.host = {}, .want = h.power_policy->policy, .apply = false};
    t.host.host_id = 4;
    t.host.state = host_state::in_service;
    t.host.power = {.driver = m::power_driver::redfish, .address = "https://bmc-4"};
    t.host.boot_node = "bn-1";
    const auto body = m::encode_power_policies({t});
    const auto got = m::decode_power_policies(body);
    BOOST_TEST_REQUIRE(got.ok(), got.error());
    BOOST_TEST((got.value().front() == t));
    auto manual = t;
    manual.host.power.driver = m::power_driver::manual;
    BOOST_TEST(!m::decode_power_policies(m::encode_power_policies({manual})).ok());
    // A helm host's task carries its tier (task 2c), at most 3.
    auto helm = t;
    helm.host.power = {.driver = m::power_driver::helm};
    helm.host.power_on.tier = 1;
    const auto helm_got = m::decode_power_policies(m::encode_power_policies({helm}));
    BOOST_TEST_REQUIRE(helm_got.ok(), helm_got.error());
    BOOST_TEST((helm_got.value().front() == helm));
    auto high = helm;
    high.host.power_on.tier = 4;
    BOOST_TEST(!m::decode_power_policies(m::encode_power_policies({high})).ok());
    auto extra = body;
    extra.insert(extra.find("\"HostId\""), "\"Extra\":1,");
    BOOST_TEST(!m::decode_power_policies(extra).ok());
    auto bad = body;
    bad.replace(bad.find("always_on"), 9, "sometimes");
    BOOST_TEST(!m::decode_power_policies(bad).ok());
    BOOST_TEST(!m::decode_power_policies(
                    m::encode_power_policies(std::vector(m::power_policies_per_pass + 1, t)))
                    .ok());
}
