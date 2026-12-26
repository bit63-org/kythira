// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 5 (Requirements 3.1-3.4, 4.1-4.6, 14.5, 15.4): the boot layer's
// core over a local registry. Discovery reports decode strictly and are
// matched by the data layer; each host gets the boot script its state
// calls for and a provisioning file whose PCR 15 the data layer can
// compute; MACs another boot node drives get nothing; dnsmasq is written
// in proxy mode; and a boot node whose uplink is down keeps serving
// scripts from its last snapshot while refusing discovery reports.

#define BOOST_TEST_MODULE metal_boot_layer_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/registry.hpp>

#include <openssl/evp.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <unistd.h>
#include <vector>

namespace m = kythira::metal;
using m::host_state;

namespace {

auto sha256(std::string_view s) -> m::bytes {
    m::bytes out(32);
    unsigned int n = 0;
    EVP_Digest(s.data(), s.size(), out.data(), &n, EVP_sha256(), nullptr);
    return out;
}

auto as_bytes(std::string_view s) -> m::bytes {
    return {s.begin(), s.end()};
}

auto sample_report() -> m::discovery_report {
    return {.mac = "02:00:00:00:0a:01",
            .macs = {"02:00:00:00:0a:01", "02:00:00:00:0a:02"},
            .serial = "SIM-1",
            .ek_hash = m::bytes(32, 0xEE),
            .cpu_model = "Example CPU 16-Core",
            .cpu_cores = 16,
            .memory_bytes = 64ULL << 30U,
            .drives = {{.serial = "BOOT1", .model = "m2", .bytes = 256ULL << 30U, .boot = true},
                       {.serial = "DATA1", .model = "u2", .bytes = 4ULL << 40U}},
            .nics = {{.mac = "02:00:00:00:0a:01", .speed_mbps = 25000},
                     {.mac = "02:00:00:00:0a:02", .speed_mbps = 1000}}};
}

/// A registry with boot nodes bn-1 (this node) and bn-2, and one image.
struct world {
    m::local_registry registry;
    std::int64_t now = 1'000'000;
    m::bytes image_digest = sha256("khold image bytes");

    world() {
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "boot.lan:8471"});
        put(m::put_boot_node_command{
            .id = "bn-2", .certificate_fingerprint = m::bytes(32, 2), .address = "boot2.lan"});
        put(m::put_image_command{.name = "khold-1",
                                 .s3_bucket = "images",
                                 .s3_key = "khold/khold-1.efi",
                                 .digest = image_digest,
                                 .pcr11 = m::bytes(32, 0x11)});
    }

    auto put(m::registry_operation op) -> m::registry_result {
        auto r = registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    }

    auto add_host(const std::string& mac, const std::string& boot_node = "bn-1",
                  const std::string& serial = {}, m::bytes ek = {}) -> std::uint64_t {
        m::register_host_command c;
        c.identity.macs = {mac};
        c.identity.serial = serial;
        c.identity.ek_hash = std::move(ek);
        c.power.driver = m::power_driver::simulated;
        c.image_id = 1;
        c.boot_node = boot_node;
        return put(c).id;
    }

    auto move(std::uint64_t id, host_state from, host_state to) -> void {
        m::transition_command t{.host_id = id, .from = from, .to = to, .reason = "test"};
        if (to == host_state::wiping) {
            t.wipe_token = m::bytes(32, 0xee);  // task 12
        }
        put(t);
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    auto snapshot(const std::string& boot_node = "bn-1") -> m::boot_snapshot {
        std::optional<m::boot_snapshot> out;
        BOOST_TEST_REQUIRE(registry.read([&](const m::registry_state_machine<>& sm) {
            auto s = m::build_boot_snapshot(sm, boot_node);
            BOOST_TEST_REQUIRE(s.ok(), s.error());
            out = *s;
        }));
        return *out;
    }

    auto pcr15(std::uint64_t id) -> std::optional<m::bytes> {
        std::optional<m::bytes> out;
        BOOST_TEST_REQUIRE(registry.read(
            [&](const m::registry_state_machine<>& sm) { out = m::provisioning_pcr_for(sm, id); }));
        return out;
    }
};

/// An uplink a test can cut.
class switchable_uplink final : public m::boot_uplink {
public:
    explicit switchable_uplink(m::boot_uplink& inner) : _inner(inner) {}
    bool up = true;
    [[nodiscard]] auto snapshot() -> m::tpm2::decoded<m::boot_snapshot> override {
        if (!up) {
            return m::tpm2::decoded<m::boot_snapshot>::fail("connection refused");
        }
        return _inner.snapshot();
    }
    [[nodiscard]] auto discovery(const m::discovery_report& r)
        -> std::optional<m::discovery_answer> override {
        if (!up) {
            return std::nullopt;
        }
        return _inner.discovery(r);
    }

private:
    m::boot_uplink& _inner;
};

struct temp_dir {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / ("metal-boot-" + std::to_string(::getpid()));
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

auto write_file(const std::filesystem::path& p, std::string_view content) -> void {
    std::ofstream f(p, std::ios::binary);
    f << content;
}

}  // namespace

// ---- discovery reports ----------------------------------------------------------

BOOST_AUTO_TEST_CASE(discovery_reports_round_trip_and_derive_the_class) {
    const auto r = sample_report();
    const auto d = m::decode_discovery_report(m::encode_discovery_report(r));
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((*d == r));
    BOOST_TEST((m::derived_class(r) == m::host_class::storage));
    auto diskless = r;
    diskless.drives.pop_back();  // only the boot drive is left
    BOOST_TEST((m::derived_class(diskless) == m::host_class::diskless));
    auto no_tpm = r;
    no_tpm.ek_hash.clear();
    const auto e = m::decode_discovery_report(m::encode_discovery_report(no_tpm));
    BOOST_TEST_REQUIRE(e.ok(), e.error());
    BOOST_TEST(e->ek_hash.empty());
}

BOOST_AUTO_TEST_CASE(discovery_reports_are_refused_with_the_first_fault) {
    const std::string good = m::encode_discovery_report(sample_report());
    auto refused = [](const std::string& body, const std::string& why) {
        const auto d = m::decode_discovery_report(body);
        BOOST_TEST(!d.ok(), body);
        BOOST_TEST(d.error().find(why) != std::string::npos, d.error() << " lacks " << why);
    };
    auto with = [&](const std::string& from, const std::string& to) {
        auto s = good;
        const auto at = s.find(from);
        BOOST_TEST_REQUIRE(at != std::string::npos, from);
        return s.replace(at, from.size(), to);
    };
    refused("[]", "not a JSON object");
    refused("{", "not JSON");
    refused(with("\"serial\":\"SIM-1\"", "\"serial\":\"SIM-1\",\"extra\":1"), "unknown field");
    refused(with("\"mac\":\"02:00:00:00:0a:01\"", "\"mac\":\"02-00-00-00-0A-01\""), "canonical");
    refused(with("\"mac\":\"02:00:00:00:0a:01\"", "\"mac\":\"02:00:00:00:0a:09\""),
            "booting interface");
    refused(with("\"serial\":\"SIM-1\"", "\"serial\":\"SIM\\n1\""), "printable");
    refused(with("\"serial\":\"SIM-1\"", "\"serial\":7"), "not a string");
    refused(with("\"ek_hash\":\"ee", "\"ek_hash\":\"zz"), "SHA-256");
    refused(with("\"memory_bytes\":", "\"memory\":"), "memory_bytes is missing");
    refused(with("\"cores\":16", "\"cores\":-1"), "cpu.cores");
    refused(with("\"boot\":true", "\"boot\":1"), "drives[0].boot");
    auto many = sample_report();
    many.drives.resize(65);
    refused(m::encode_discovery_report(many), "more than 64 drives");
    auto dup = sample_report();
    dup.macs.push_back(dup.macs.front());
    refused(m::encode_discovery_report(dup), "twice");
    refused(std::string(70 * 1024, ' '), "64 KiB");
}

BOOST_AUTO_TEST_CASE(the_data_layer_matches_discovery_reports) {
    world w;
    const auto mine = w.add_host("02:00:00:00:0b:01", "bn-1", "SER-1", m::bytes(32, 0xAA));
    const auto theirs = w.add_host("02:00:00:00:0b:02", "bn-2");

    auto report = [](const std::string& mac, const std::string& serial, m::bytes ek) {
        return m::discovery_report{.mac = mac, .macs = {mac}, .serial = serial, .ek_hash = ek};
    };
    auto accept = [&](const m::discovery_report& r) {
        auto a = m::accept_discovery(w.registry, "bn-1", r, ++w.now);
        BOOST_TEST_REQUIRE(a.has_value());
        return *a;
    };

    // A MAC nobody claims: unclaimed, refreshed by a second report.
    const auto unknown = report("02:00:00:00:0b:09", "NEW-1", {});
    BOOST_TEST((accept(unknown).outcome == m::discovery_outcome::unclaimed));
    BOOST_TEST((accept(unknown).outcome == m::discovery_outcome::unclaimed));
    BOOST_TEST(w.registry.read([](const m::registry_state_machine<>& sm) {
        const auto& u = sm.unclaimed().at("02:00:00:00:0b:09");
        BOOST_TEST(u.reports == 2U);
        BOOST_TEST(u.serial == "NEW-1");
        BOOST_TEST(u.boot_node == "bn-1");
    }));

    // A borrowed MAC with the wrong serial or EK changes nothing.
    auto a = accept(report("02:00:00:00:0b:01", "SER-X", m::bytes(32, 0xAA)));
    BOOST_TEST((a.outcome == m::discovery_outcome::mismatch));
    a = accept(report("02:00:00:00:0b:01", "SER-1", m::bytes(32, 0xAB)));
    BOOST_TEST((a.outcome == m::discovery_outcome::mismatch));
    a = accept(report("02:00:00:00:0b:01", "SER-1", {}));
    BOOST_TEST((a.outcome == m::discovery_outcome::mismatch));
    BOOST_TEST((w.host(mine).state == host_state::registered));

    // The registered host itself: discovered, then known on a duplicate.
    a = accept(report("02:00:00:00:0b:01", "SER-1", m::bytes(32, 0xAA)));
    BOOST_TEST((a.outcome == m::discovery_outcome::discovered));
    BOOST_TEST(a.host_id == mine);
    BOOST_TEST((w.host(mine).state == host_state::discovered));
    BOOST_TEST(w.host(mine).events.back().actor == "boot-node/bn-1");
    a = accept(report("02:00:00:00:0b:01", "SER-1", m::bytes(32, 0xAA)));
    BOOST_TEST((a.outcome == m::discovery_outcome::known));

    // Another boot node's host: nothing (Requirement 15.4).
    a = accept(report("02:00:00:00:0b:02", "", {}));
    BOOST_TEST((a.outcome == m::discovery_outcome::not_assigned));
    BOOST_TEST((w.host(theirs).state == host_state::registered));
}

// ---- what each host boots ---------------------------------------------------------

BOOST_AUTO_TEST_CASE(every_state_has_a_boot_action) {
    using enum host_state;
    for (const auto s : m::all_host_states()) {
        const auto a = m::boot_action_for(s);
        if (s == registered || s == discovered) {
            BOOST_TEST((a == m::boot_action::discovery), m::to_string(s));
        } else if (s == wiping) {
            BOOST_TEST((a == m::boot_action::wipe));
        } else if (s == retired || s == failed || s == lost) {
            BOOST_TEST((a == m::boot_action::exit), m::to_string(s));
        } else {
            BOOST_TEST((a == m::boot_action::role_image), m::to_string(s));
        }
    }
}

BOOST_AUTO_TEST_CASE(each_host_gets_the_script_its_state_calls_for) {
    world w;
    const auto fresh = w.add_host("02:00:00:00:0c:01");
    const auto booting = w.add_host("02:00:00:00:0c:02");
    w.move(booting, host_state::registered, host_state::discovered);
    w.move(booting, host_state::discovered, host_state::booting);
    const auto failed = w.add_host("02:00:00:00:0c:03");
    w.put(m::transition_command{.host_id = failed,
                                .from = host_state::registered,
                                .to = host_state::failed,
                                .reason = "x"});
    (void)w.add_host("02:00:00:00:0c:04", "bn-2");
    w.put(m::report_unclaimed_command{
        .mac = "02:00:00:00:0c:05", .macs = {"02:00:00:00:0c:05"}, .boot_node = "bn-2"});

    const auto s = w.snapshot();
    BOOST_TEST(s.hosts.size() == 3U);
    const m::boot_config cfg{
        .discovery_image = m::boot_image_ref{.name = "discovery", .digest = sha256("discovery")},
        .wipe_image = m::boot_image_ref{.name = "wipe", .digest = sha256("wipe")}};
    const std::string base = "https://boot.lan:8471";

    auto script = [&](const std::string& mac, const m::boot_config& c) {
        return m::boot_script(s, c, mac);
    };
    // registered: discovery, with the discovery provisioning file.
    auto x = script("02:00:00:00:0c:01", cfg);
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->starts_with("#!ipxe\n"));
    BOOST_TEST(x->find("chain --name kythira.efi " + base + m::image_path(sha256("discovery"))) !=
               std::string::npos);
    // The provisioning file rides as the systemd credential beside the
    // chained image, fetched first (task 6b-2).
    BOOST_TEST(x->find("imgfetch --name kythira.efi.extra.d/provisioning.cred " + base +
                       "/v1/provisioning?mac=02:00:00:00:0c:01") <
               x->find("chain --name kythira.efi"));
    auto p = m::provisioning_for(s, cfg, "02:00:00:00:0c:01");
    BOOST_TEST_REQUIRE(p.has_value());
    BOOST_TEST(*p ==
               "kythira-metal-discovery 1\nmac 02:00:00:00:0c:01\nboot_node bn-1\n"
               "boot_url https://boot.lan:8471\n");

    // booting: its role image and its own provisioning file.
    x = script("02:00:00:00:0c:02", cfg);
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->find("chain --name kythira.efi " + base + m::image_path(w.image_digest)) !=
               std::string::npos);
    BOOST_TEST(x->find("image khold-1") != std::string::npos);
    p = m::provisioning_for(s, cfg, "02:00:00:00:0c:02");
    BOOST_TEST_REQUIRE(p.has_value());
    const auto h = w.host(booting);
    BOOST_TEST(*p == "kythira-metal-provisioning 1\nhost_id " + std::to_string(booting) +
                         "\nrole khold\nkind linux\nimage 1\nboot " +
                         std::to_string(h.state_entered) +
                         "\nboot_node bn-1\nboot_url https://boot.lan:8471\n");

    // failed: exit, and no provisioning file.
    x = script("02:00:00:00:0c:03", cfg);
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->ends_with("\nexit\n"));
    BOOST_TEST(x->find("chain") == std::string::npos);
    BOOST_TEST(!m::provisioning_for(s, cfg, "02:00:00:00:0c:03").has_value());
    (void)fresh;

    // Another boot node's host and unclaimed machine: nothing at all.
    BOOST_TEST(!script("02:00:00:00:0c:04", cfg).has_value());
    BOOST_TEST(!script("02:00:00:00:0c:05", cfg).has_value());
    BOOST_TEST(!m::provisioning_for(s, cfg, "02:00:00:00:0c:04").has_value());

    // A MAC nobody claims: discovery, unless this node serves none.
    x = script("02:00:00:00:0c:99", cfg);
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->find(m::image_path(sha256("discovery"))) != std::string::npos);
    auto quiet = cfg;
    quiet.serve_discovery = false;
    BOOST_TEST(!script("02:00:00:00:0c:99", quiet).has_value());
    BOOST_TEST(script("02:00:00:00:0c:01", quiet).has_value());  // its own hosts still
    auto none = cfg;
    none.discovery_image.reset();
    x = script("02:00:00:00:0c:99", none);
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->ends_with("\nexit\n"));
}

BOOST_AUTO_TEST_CASE(wiping_and_retired_hosts) {
    world w;
    const auto id = w.add_host("02:00:00:00:0d:01");
    using enum host_state;
    for (const auto& [from, to] :
         std::vector<std::pair<host_state, host_state>>{{registered, discovered},
                                                        {discovered, booting},
                                                        {booting, enrolling},
                                                        {enrolling, checking},
                                                        {checking, ready},
                                                        {ready, in_service},
                                                        {in_service, cordoned},
                                                        {cordoned, draining},
                                                        {draining, drained},
                                                        {drained, wiping}}) {
        if (to == checking) {
            w.put(m::transition_command{
                .host_id = id,
                .from = from,
                .to = to,
                .certificate_serial = "01",
                .pinned_pcrs = {{0, m::bytes(32, 0)}, {2, m::bytes(32, 0)}, {7, m::bytes(32, 0)}}});
        } else {
            w.move(id, from, to);
        }
    }
    const m::boot_config cfg{.wipe_image =
                                 m::boot_image_ref{.name = "wipe", .digest = sha256("wipe")}};
    auto s = w.snapshot();
    auto x = m::boot_script(s, cfg, "02:00:00:00:0d:01");
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->find(m::image_path(sha256("wipe"))) != std::string::npos);
    BOOST_TEST_REQUIRE(m::provisioning_for(s, cfg, "02:00:00:00:0d:01").has_value());
    // The wipe image's one-use token (task 12, Requirement 11.4).
    BOOST_TEST(m::provisioning_for(s, cfg, "02:00:00:00:0d:01")->find("\nwipe_token eeee") !=
               std::string::npos);
    BOOST_TEST(!m::boot_script(s, {}, "02:00:00:00:0d:01")->contains("chain"));

    w.move(id, wiping, retired);
    s = w.snapshot();
    x = m::boot_script(s, cfg, "02:00:00:00:0d:01");
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->ends_with("\nexit\n"));

    // A new registration takes the retired host's MAC over.
    const auto next = w.add_host("02:00:00:00:0d:01");
    s = w.snapshot();
    x = m::boot_script(s, cfg, "02:00:00:00:0d:01");
    BOOST_TEST_REQUIRE(x.has_value());
    BOOST_TEST(x->find("host " + std::to_string(next)) != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_data_layer_computes_the_measured_provisioning_file) {
    world w;
    const auto id = w.add_host("02:00:00:00:0e:01");
    BOOST_TEST(!w.pcr15(id).has_value());  // registered: no provisioning file
    w.move(id, host_state::registered, host_state::discovered);
    w.move(id, host_state::discovered, host_state::booting);
    const auto file = *m::provisioning_for(w.snapshot(), {}, "02:00:00:00:0e:01");
    const auto expected = m::provisioning_pcr_value(as_bytes(file));
    BOOST_TEST((w.pcr15(id) == expected));

    // Enrollment moves the host on; it still quotes the file it booted.
    w.move(id, host_state::booting, host_state::enrolling);
    BOOST_TEST((w.pcr15(id) == expected));
    BOOST_TEST(*m::provisioning_for(w.snapshot(), {}, "02:00:00:00:0e:01") == file);

    // A retry from failed is not a new boot: the same measurement.
    w.put(m::transition_command{
        .host_id = id, .from = host_state::enrolling, .to = host_state::failed, .reason = "x"});
    w.move(id, host_state::failed, host_state::enrolling);
    BOOST_TEST((w.pcr15(id) == expected));
}

// Task 18, Requirement 17.3: a storage vm_host's service layout is in its
// provisioning file as hull's `service-vm` lines, so PCR 15 covers it.
BOOST_AUTO_TEST_CASE(a_service_layout_is_rendered_into_the_measured_file) {
    world w;
    m::register_host_command c;
    c.cls = m::host_class::storage;
    c.role = m::host_role::vm_host;
    c.kind = m::host_kind::antikythera;
    c.identity = {.ek_hash = m::bytes(32, 7), .macs = {"02:00:00:00:0e:02"}, .serial = "R740"};
    c.power.driver = m::power_driver::simulated;
    c.boot_node = "bn-1";
    c.image_id = w.put(m::put_image_command{.name = "hull-1",
                                            .role = m::host_role::vm_host,
                                            .kind = m::host_kind::antikythera,
                                            .s3_bucket = "images",
                                            .s3_key = "hull/hull-1.efi",
                                            .digest = sha256("hull image bytes"),
                                            .pcr11 = m::bytes(32, 0x12)})
                     .id;
    c.layout = {.vms = {{.service = m::service_kind::khold,
                         .drives = {"NVME-A", "NVME-B"},
                         .cpus = "8-10",
                         .memory_mib = 8192,
                         .net = "vf 0000:41:00.0/3"},
                        {.service = m::service_kind::s3_storage,
                         .drives = {"NVME-C"},
                         .cpus = "11-12",
                         .memory_mib = 6144,
                         .net = "vf 0000:41:00.0/4"}},
                .mixed = true};
    const auto id = w.put(c).id;
    w.move(id, host_state::registered, host_state::discovered);
    w.move(id, host_state::discovered, host_state::booting);
    const auto file = *m::provisioning_for(w.snapshot(), {}, "02:00:00:00:0e:02");
    BOOST_TEST(file.ends_with(
        "service-vm khold cpus 8-10 mem 8192M drives NVME-A,NVME-B net vf 0000:41:00.0/3\n"
        "service-vm s3_storage cpus 11-12 mem 6144M drives NVME-C net vf 0000:41:00.0/4\n"
        "service-vm-mixed\n"));
    const auto with_layout = w.pcr15(id);
    BOOST_TEST((with_layout == m::provisioning_pcr_value(as_bytes(file))));

    // Another layout is another measurement: a host cannot quote one and
    // run the other. (Changed here while drained, as the registry allows.)
    for (auto [from, to] : {std::pair{host_state::booting, host_state::enrolling},
                            {host_state::enrolling, host_state::checking},
                            {host_state::checking, host_state::ready},
                            {host_state::ready, host_state::in_service},
                            {host_state::in_service, host_state::cordoned},
                            {host_state::cordoned, host_state::draining},
                            {host_state::draining, host_state::drained}}) {
        m::transition_command t{.host_id = id, .from = from, .to = to, .reason = "test"};
        if (to == host_state::checking) {
            t.certificate_serial = "01";
        }
        w.put(t);
    }
    m::update_host_command u{.host_id = id};
    u.layout = c.layout;
    u.layout->mixed = false;
    w.put(u);
    w.move(id, host_state::drained, host_state::booting);
    const auto again = *m::provisioning_for(w.snapshot(), {}, "02:00:00:00:0e:02");
    BOOST_TEST(again.find("service-vm-mixed") == std::string::npos);
    BOOST_TEST((w.pcr15(id) != with_layout));
}

// ---- snapshots and dnsmasq -----------------------------------------------------------

BOOST_AUTO_TEST_CASE(snapshots_round_trip_and_refuse_damage) {
    world w;
    const auto a = w.add_host("02:00:00:00:0f:01");
    w.move(a, host_state::registered, host_state::discovered);
    w.move(a, host_state::discovered, host_state::booting);
    (void)w.add_host("02:00:00:00:0f:02");
    (void)w.add_host("02:00:00:00:0f:03", "bn-2");
    const auto s = w.snapshot();
    const auto blob = m::encode_boot_snapshot(s);
    const auto d = m::decode_boot_snapshot(blob);
    BOOST_TEST_REQUIRE(d.ok(), d.error());
    BOOST_TEST((*d == s));
    BOOST_TEST(s.foreign_macs == std::vector<std::string>{"02:00:00:00:0f:03"});

    auto cut = blob;
    cut.pop_back();
    BOOST_TEST(!m::decode_boot_snapshot(cut).ok());
    auto longer = blob;
    longer.push_back(std::byte{0});
    BOOST_TEST(m::decode_boot_snapshot(longer).error().find("trailing") != std::string::npos);
    auto magic = blob;
    magic[0] = std::byte{0};
    BOOST_TEST(m::decode_boot_snapshot(magic).error() == "not a boot snapshot");

    std::optional<std::string> fault;
    BOOST_TEST(w.registry.read([&](const m::registry_state_machine<>& sm) {
        auto r = m::build_boot_snapshot(sm, "bn-9");
        fault = r.error();
    }));
    BOOST_TEST(fault->find("not registered") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(boot_node_addresses_are_checked) {
    BOOST_TEST(!m::boot_address_fault("boot.lan:8471").has_value());
    BOOST_TEST(!m::boot_address_fault("[fd00::1]:8471").has_value());
    BOOST_TEST(m::boot_address_fault("").has_value());
    BOOST_TEST(m::boot_address_fault("boot.lan\nexit").has_value());
    BOOST_TEST(m::boot_address_fault("boot.lan/${net0/mac}").has_value());
    BOOST_TEST(m::boot_address_fault("a b").has_value());

    world w;
    w.put(m::put_boot_node_command{
        .id = "bn-3", .certificate_fingerprint = m::bytes(32, 3), .address = "bad address"});
    BOOST_TEST(w.registry.read([](const m::registry_state_machine<>& sm) {
        BOOST_TEST(!m::build_boot_snapshot(sm, "bn-3").ok());
    }));
}

BOOST_AUTO_TEST_CASE(dnsmasq_runs_in_proxy_mode_for_this_nodes_hosts) {
    world w;
    (void)w.add_host("02:00:00:00:1a:01");
    (void)w.add_host("02:00:00:00:1a:02", "bn-2");
    const auto s = w.snapshot();
    const m::dnsmasq_settings d{
        .interface = "eth0", .proxy_subnet = "192.168.1.0", .tftp_root = "/var/lib/metal/tftp"};
    BOOST_TEST(!m::dnsmasq_settings_fault(d).has_value());
    const auto c = m::dnsmasq_config(s, {}, d);
    BOOST_TEST(c.contains("\nport=0\n"));  // no DNS
    BOOST_TEST(c.contains("\ndhcp-range=192.168.1.0,proxy\n"));
    BOOST_TEST(!c.contains("dhcp-range=192.168.1.0,192"));  // never an address pool
    BOOST_TEST(c.contains("\nenable-tftp\ntftp-root=/var/lib/metal/tftp\n"));
    BOOST_TEST(c.contains("\ndhcp-host=02:00:00:00:1a:01,set:mine\n"));
    BOOST_TEST(c.contains("\ndhcp-host=02:00:00:00:1a:02,ignore\n"));
    BOOST_TEST(c.contains("\ndhcp-ignore=tag:ipxe\n"));
    BOOST_TEST(c.contains("snponly.efi\n"));
    BOOST_TEST(c.contains("dhcp-boot=tag:httpboot,https://boot.lan:8471/v1/ipxe/snponly.efi"));
    BOOST_TEST(!c.contains("dhcp-ignore=tag:!mine"));
    const auto quiet = m::dnsmasq_config(s, {.serve_discovery = false}, d);
    BOOST_TEST(quiet.contains("\ndhcp-ignore=tag:!mine\n"));

    auto bad = d;
    bad.proxy_subnet = "192.168.1.0\nport=53";
    BOOST_TEST(m::dnsmasq_settings_fault(bad).has_value());
    bad = d;
    bad.proxy_subnet = "192.168.01.0";
    BOOST_TEST(m::dnsmasq_settings_fault(bad).has_value());
    bad = d;
    bad.tftp_root = "relative";
    BOOST_TEST(m::dnsmasq_settings_fault(bad).has_value());
    bad = d;
    bad.interface = "eth0,lo";
    BOOST_TEST(m::dnsmasq_settings_fault(bad).has_value());
}

// ---- the HTTP surface -------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(the_boot_surface_serves_from_its_last_snapshot) {
    world w;
    temp_dir dir;
    const auto id = w.add_host("02:00:00:00:2a:01");
    w.move(id, host_state::registered, host_state::discovered);
    w.move(id, host_state::discovered, host_state::booting);
    write_file(dir.path / (m::api_detail::hex(w.image_digest) + ".efi"), "khold image bytes");
    write_file(dir.path / "snponly.efi", "ipxe");

    m::local_uplink local(w.registry, "bn-1", [&] { return ++w.now; });
    switchable_uplink uplink(local);
    m::directory_image_store images(dir.path);
    m::boot_server server(
        {.discovery_image = m::boot_image_ref{.name = "discovery", .digest = sha256("disc")},
         .ipxe_binary = dir.path / "snponly.efi"},
        uplink, images);
    auto get = [&](const std::string& target) {
        return server.handle({.method = "GET", .target = target});
    };

    // Nothing to serve before the first snapshot.
    BOOST_TEST(get("/v1/boot?mac=02:00:00:00:2a:01").status == 503U);
    BOOST_TEST_REQUIRE(server.refresh());
    BOOST_TEST(server.connected());

    auto r = get("/v1/boot?mac=02:00:00:00:2a:01");
    BOOST_TEST(r.status == 200U);
    BOOST_TEST(r.body.contains(m::image_path(w.image_digest)));
    // iPXE may send the MAC hyphenated, upper-case or percent-encoded.
    BOOST_TEST(get("/v1/boot?mac=02-00-00-00-2A-01").body == r.body);
    BOOST_TEST(get("/v1/boot?x=1&mac=02%3A00%3A00%3A00%3A2a%3A01").body == r.body);
    BOOST_TEST(get("/v1/boot").status == 400U);
    BOOST_TEST(get("/v1/boot?mac=02:00:00:00:2a:01&mac=02:00:00:00:2a:01").status == 400U);
    BOOST_TEST(get("/v1/boot?mac=nope").status == 400U);
    BOOST_TEST(get("/v1/boot?mac=02:00:00:00:2a:0%").status == 400U);
    BOOST_TEST(
        server.handle({.method = "POST", .target = "/v1/boot?mac=02:00:00:00:2a:01"}).status ==
        405U);
    BOOST_TEST(get("/v1/provisioning?mac=02:00:00:00:2a:01")
                   .body.starts_with("kythira-metal-provisioning 1\nhost_id "));
    BOOST_TEST(get("/" + std::string(600, 'a')).status == 414U);
    BOOST_TEST(get("/v1/other").status == 404U);

    // Images: only digests this node has a reason to serve, and only when
    // the bytes match.
    r = get(m::image_path(w.image_digest));
    BOOST_TEST(r.status == 200U);
    BOOST_TEST_REQUIRE(r.file.has_value());
    BOOST_TEST(r.file->filename().string() == m::api_detail::hex(w.image_digest) + ".efi");
    BOOST_TEST(get(m::image_path(sha256("disc"))).status == 503U);  // not cached
    BOOST_TEST(get(m::image_path(sha256("other"))).status == 404U);
    BOOST_TEST(get("/v1/images/../../etc/passwd").status == 404U);
    // Same size on purpose, so only the bytes give the tamper away. The
    // boot layer re-hashes when size or mtime changes; a rewrite within
    // one filesystem timestamp tick keeps the old mtime, so move it on.
    const auto image_file = dir.path / (m::api_detail::hex(w.image_digest) + ".efi");
    const auto before = std::filesystem::last_write_time(image_file);
    write_file(image_file, "tampered bytes!!!");
    std::filesystem::last_write_time(image_file, before + std::chrono::seconds{1});
    BOOST_TEST(get(m::image_path(w.image_digest)).status == 503U);
    BOOST_TEST(get("/v1/ipxe/snponly.efi").file.has_value());
    BOOST_TEST(get("/v1/ipxe/other.efi").status == 404U);

    // A discovery report through the uplink.
    auto report = sample_report();
    report.mac = "02:00:00:00:2a:09";
    report.macs = {report.mac};
    report.nics = {};
    r = server.handle(
        {.method = "POST", .target = "/v1/discovery", .body = m::encode_discovery_report(report)});
    BOOST_TEST(r.status == 200U);
    BOOST_TEST(r.body == R"({"outcome":"unclaimed"})");
    BOOST_TEST(server.handle({.method = "POST", .target = "/v1/discovery", .body = "{}"}).status ==
               400U);
    BOOST_TEST(get("/v1/discovery").status == 405U);

    // The uplink goes down: scripts keep coming from the last snapshot, and
    // nothing that would change state is taken (Requirement 14.5).
    uplink.up = false;
    BOOST_TEST(!server.refresh());
    BOOST_TEST(!server.connected());
    BOOST_TEST(server.last_error() == "connection refused");
    BOOST_TEST(get("/v1/boot?mac=02:00:00:00:2a:01").status == 200U);
    report.mac = "02:00:00:00:2a:0a";
    report.macs = {report.mac};
    r = server.handle(
        {.method = "POST", .target = "/v1/discovery", .body = m::encode_discovery_report(report)});
    BOOST_TEST(r.status == 503U);
    BOOST_TEST(w.registry.read([](const m::registry_state_machine<>& sm) {
        BOOST_TEST(!sm.unclaimed().contains("02:00:00:00:2a:0a"));
    }));

    // A node started from its last copy serves before it reconnects.
    m::boot_server restarted({}, uplink, images);
    restarted.restore(*m::decode_boot_snapshot(m::encode_boot_snapshot(*server.current())));
    BOOST_TEST(
        restarted.handle({.method = "GET", .target = "/v1/boot?mac=02:00:00:00:2a:01"}).status ==
        200U);
    uplink.up = true;
    BOOST_TEST(restarted.refresh());
}

// A boot node's discovery and wipe images as its settings name them.
BOOST_AUTO_TEST_CASE(a_boot_nodes_own_images_are_named_by_digest) {
    const std::string hex(64, 'a');
    auto r = m::parse_boot_image_setting("discovery", hex);
    BOOST_TEST_REQUIRE(r.ok());
    BOOST_TEST(r->name == "discovery");
    BOOST_TEST((r->digest == m::bytes(32, 0xAA)));
    BOOST_TEST(r->s3_bucket.empty());
    r = m::parse_boot_image_setting("wipe", hex + " images/boot/discovery.efi");
    BOOST_TEST_REQUIRE(r.ok());
    BOOST_TEST(r->s3_bucket == "images");
    BOOST_TEST(r->s3_key == "boot/discovery.efi");
    for (const auto& bad : {std::string(), std::string("abc"), std::string(64, 'z'), hex + " /key",
                            hex + " images/", hex + " images", hex + " images/a b"}) {
        BOOST_TEST(!m::parse_boot_image_setting("discovery", bad).ok(), bad);
    }
}
