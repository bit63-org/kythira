// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 9: checks before service (.kiro/specs/metal-host-lifecycle/
// Requirements 7.1-7.3). The role minimums and each service VM's; the
// failing checks listed one per line; reports that are not any host's; the
// report's codec, through every truncation and seeded mutations; and the
// whole path through the engine and the simulated environment: a host that
// misses a minimum fails from `checking` with every miss listed, the report
// is kept, and a checks step takes no bare outcome.

#define BOOST_TEST_MODULE metal_host_checks_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/host_checks.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/workflow.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <ostream>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;

namespace kythira::metal {
auto operator<<(std::ostream& os, host_state s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace kythira::metal

namespace {

using enum m::host_state;
using m::service_kind;

auto layout() -> m::service_layout {
    return {.vms = {{.service = service_kind::khold,
                     .drives = {"D1", "D2"},
                     .cpus = "8-15",
                     .memory_mib = 16384,
                     .net = "vf 0000:41:00.0/1"},
                    {.service = service_kind::s3_storage,
                     .drives = {"D3"},
                     .cpus = "16-19",
                     .memory_mib = 8192,
                     .net = "vf 0000:41:00.0/2"}},
            .mixed = false};
}

/// A report that meets `layout()` on a `vm_host`.
auto good() -> m::self_check_report {
    return {.memory_bytes = std::uint64_t{64} << 30U,
            .cpus = 32,
            .drives = {{.serial = "D1", .healthy = true, .iommu_group = 11, .alone = true},
                       {.serial = "D2", .healthy = true, .iommu_group = 12, .alone = true},
                       {.serial = "D3", .healthy = true, .iommu_group = 13, .alone = true},
                       {.serial = "BOOT", .healthy = true, .iommu_group = 14, .alone = false}},
            .links = {{.name = "eth0", .mbps = 1000, .storage = false},
                      {.name = "vf 0000:41:00.0/1", .mbps = 25'000, .storage = true},
                      {.name = "vf 0000:41:00.0/2", .mbps = 25'000, .storage = true}},
            .iommu = true,
            .secure_boot = true,
            .topology = std::nullopt};
}

auto fails(const m::self_check_report& r, m::host_role role, const m::service_layout& l)
    -> std::vector<std::string> {
    return m::check_failures(r, m::role_minimums(role), l);
}

auto has(const std::vector<std::string>& lines, const std::string& text) -> bool {
    return std::ranges::any_of(
        lines, [&](const std::string& l) { return l.find(text) != std::string::npos; });
}

}  // namespace

// Requirement 7.2: what each role asks of a host.
BOOST_AUTO_TEST_CASE(each_role_has_its_minimums) {
    BOOST_TEST(fails(good(), m::host_role::vm_host, layout()).empty());
    BOOST_TEST(fails(good(), m::host_role::vm_host, {}).empty());

    // vm_host: the IOMMU and Secure Boot on.
    auto r = good();
    r.iommu = false;
    r.secure_boot = false;
    auto f = fails(r, m::host_role::vm_host, {});
    BOOST_TEST(f.size() == 2U);
    BOOST_TEST(has(f, "the IOMMU is off"));
    BOOST_TEST(has(f, "Secure Boot is off"));
    // ... which a bare-metal khold host does not need.
    BOOST_TEST(fails(r, m::host_role::khold, {}).empty());

    // khold: a 25 GbE storage link; a fast port that carries no storage
    // traffic does not count.
    r = good();
    r.links = {{.name = "eth0", .mbps = 100'000, .storage = false},
               {.name = "eth1", .mbps = 10'000, .storage = true}};
    f = fails(r, m::host_role::khold, {});
    BOOST_TEST((f == std::vector<std::string>{"no storage link at 25 Gb/s"}));
    // S3 on bare metal needs only the 1 GbE floor.
    BOOST_TEST(fails(r, m::host_role::s3_storage, {}).empty());
    r.links[1].mbps = 25'000;
    BOOST_TEST(fails(r, m::host_role::khold, {}).empty());

    // Any role: an unhealthy drive.
    r.drives[3].healthy = false;
    BOOST_TEST((fails(r, m::host_role::s3_storage, {}) ==
                std::vector<std::string>{"drive BOOT is unhealthy"}));

    // Explicit memory and CPU minimums, as a role may set them.
    m::check_minimums min{.memory_bytes = std::uint64_t{128} << 30U, .cpus = 64};
    f = m::check_failures(good(), min, {});
    BOOST_TEST(has(f, "memory 65536 MiB is below 131072 MiB"));
    BOOST_TEST(has(f, "32 CPUs are below 64"));
}

// Requirement 7.2: the operator's override lowers a khold host's storage
// link minimum, and a storage vm_host's service VMs', down to the floor.
BOOST_AUTO_TEST_CASE(the_operator_lowers_the_link_minimum_to_the_floor) {
    m::host_record h;
    h.role = m::host_role::khold;
    auto r = good();
    r.links = {{.name = "eth1", .mbps = 1000, .storage = true}};
    BOOST_TEST(m::check_failures(r, m::host_minimums(h), {}).size() == 1U);
    h.storage_link_mbps = 1000;
    BOOST_TEST(m::check_failures(r, m::host_minimums(h), {}).empty());

    h.role = m::host_role::vm_host;
    h.storage_link_mbps = 0;
    r = good();
    r.links[1].mbps = 10'000;  // khold's VF
    BOOST_TEST(m::check_failures(r, m::host_minimums(h), layout()).size() == 1U);
    h.storage_link_mbps = 10'000;
    BOOST_TEST(m::check_failures(r, m::host_minimums(h), layout()).empty());
    // A vm_host's own minimums do not gain a storage link from it.
    BOOST_TEST(m::host_minimums(h).storage_link_mbps == 0U);
}

// Requirement 7.2: each service VM's drives present, healthy and alone in
// their IOMMU groups, its network function at the service's link minimum,
// and its cores and memory free after helm and the boards.
BOOST_AUTO_TEST_CASE(a_storage_vm_host_meets_each_service_vms_minimums) {
    const auto l = layout();
    auto r = good();
    r.drives.erase(r.drives.begin() + 1);  // D2 gone
    r.drives[0].alone = false;             // D1 shares its group
    r.drives[1].healthy = false;           // D3 unhealthy
    r.links[1].mbps = 10'000;              // khold's VF at 10 GbE
    r.links.pop_back();                    // S3's VF missing
    const auto f = fails(r, m::host_role::vm_host, l);
    BOOST_TEST(f.size() == 5U);
    BOOST_TEST(has(f, "drive D3 is unhealthy"));
    BOOST_TEST(has(f, "khold service VM: drive D1 shares IOMMU group 11"));
    BOOST_TEST(has(f, "khold service VM: drive D2 is missing"));
    BOOST_TEST(has(f,
                   "khold service VM: network function vf 0000:41:00.0/1 is at 10 Gb/s, "
                   "below 25 Gb/s"));
    BOOST_TEST(has(f, "s3_storage service VM: network function vf 0000:41:00.0/2 is missing"));

    // S3's network function needs only the floor.
    r = good();
    r.links[2].mbps = 1000;
    BOOST_TEST(fails(r, m::host_role::vm_host, l).empty());
    r.links[2].mbps = 100;
    BOOST_TEST(has(fails(r, m::host_role::vm_host, l), "is at 100 Mb/s, below 1 Gb/s"));

    // 12 CPUs and 24 GiB for the VMs, two CPUs and 4 GiB for helm.
    r = good();
    r.cpus = 14;
    r.memory_bytes = std::uint64_t{28} << 30U;
    BOOST_TEST(fails(r, m::host_role::vm_host, l).empty());
    r.cpus = 13;
    r.memory_bytes = (std::uint64_t{28} << 30U) - 1;
    const auto g = fails(r, m::host_role::vm_host, l);
    BOOST_TEST(g.size() == 2U);
    BOOST_TEST(has(g, "the service VMs take 12 CPUs, and 11 are free after helm"));
    BOOST_TEST(has(g, "the service VMs take 24576 MiB, and 24575 MiB are free after helm"));

    // A mixed host needs a topology that meets the socket split.
    auto mixed = l;
    mixed.mixed = true;
    BOOST_TEST(has(fails(good(), m::host_role::vm_host, mixed), "reported no topology"));
}

// Reports that cannot be any host's are refused outright.
BOOST_AUTO_TEST_CASE(reports_that_are_not_any_hosts_are_refused) {
    BOOST_TEST(!m::check_report_fault(good()).has_value());
    auto bad = [](auto mutate) {
        auto r = good();
        mutate(r);
        return m::check_report_fault(r).has_value();
    };
    BOOST_TEST(bad([](auto& r) { r.drives[1].serial = "D1"; }));
    BOOST_TEST(bad([](auto& r) { r.drives[0].serial.clear(); }));
    BOOST_TEST(bad([](auto& r) { r.drives[0].serial = std::string(129, 'x'); }));
    BOOST_TEST(bad([](auto& r) { r.links[1].name = "eth0"; }));
    BOOST_TEST(bad([](auto& r) { r.links[0].name.clear(); }));
    BOOST_TEST(bad([](auto& r) { r.links[0].mbps = 1'600'001; }));
    BOOST_TEST(bad([](auto& r) { r.drives.resize(257, r.drives[0]); }));
    BOOST_TEST(bad([](auto& r) {
        r.topology = m::host_topology{};  // no NUMA nodes
    }));
}

// The registry codec's form of a report: a round trip, and every
// truncation and seeded mutations decode or throw the codec's error.
BOOST_AUTO_TEST_CASE(the_report_codec_round_trips_and_refuses_garbage) {
    auto r = good();
    r.topology = m::host_topology{.nodes = {{.id = 0, .cpus = "0-31", .memory_mib = 65536}},
                                  .cores = {"0"},
                                  .drive_nodes = {{"D1", 0}},
                                  .iommu_strict = true};
    m::registry_codec::writer w;
    m::put(w, r);
    const auto bytes = w.take();
    m::registry_codec::reader rd(bytes);
    BOOST_TEST((m::get_check_report(rd) == r));
    BOOST_TEST(rd.rest().empty());

    auto decodes = [](std::span<const std::byte> in) {
        try {
            m::registry_codec::reader x(in);
            (void)m::get_check_report(x);
            return true;
        } catch (const m::registry_codec_error&) {
            return false;
        }
    };
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        BOOST_TEST(!decodes(std::span(bytes).first(n)));
    }
    std::mt19937_64 rng(9);
    for (int i = 0; i < 2000; ++i) {
        auto b = bytes;
        b[rng() % b.size()] = static_cast<std::byte>(rng());
        (void)decodes(b);
    }
}

namespace {

/// A registry, simulated hosts, and the leader's passes.
struct world {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    std::unique_ptr<m::workflow_engine> engine =
        std::make_unique<m::workflow_engine>(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;

    world() {
        put(m::put_boot_node_command{.id = "bn-1", .certificate_fingerprint = m::bytes(32, 1)});
    }

    auto put(m::registry_operation op) -> m::registry_result {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        return *r;
    }

    auto add_host(std::uint64_t machine, m::host_role role, m::service_layout l) -> std::uint64_t {
        m::register_host_command c;
        c.role = role;
        c.kind =
            role == m::host_role::vm_host ? m::host_kind::antikythera : m::host_kind::linux_host;
        char mac[18];
        std::snprintf(mac, sizeof(mac), "02:00:00:00:09:%02x", static_cast<unsigned>(machine));
        c.identity = {.ek_hash = m::bytes(32, static_cast<std::uint8_t>(machine)),
                      .macs = {mac},
                      .serial = "SN-" + std::to_string(machine)};
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        c.layout = std::move(l);
        const auto r = put(c);
        BOOST_TEST_REQUIRE(r.ok(), r.detail);
        return r.id;
    }

    auto pass() -> void {
        now += 1000;
        (void)engine->tick(now);
        (void)boot.tick(now);
        (void)env.tick(now);
    }

    auto host(std::uint64_t id) -> m::host_record {
        m::host_record out;
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { out = *sm.host(id); }));
        return out;
    }

    template<typename Pred> auto until(Pred p, int passes = 300) -> bool {
        for (int i = 0; i < passes; ++i) {
            if (p()) {
                return true;
            }
            pass();
        }
        return p();
    }

    auto in(std::uint64_t id, m::host_state s) {
        return [this, id, s] { return host(id).state == s; };
    }
};

}  // namespace

// Requirements 7.1-7.3: a host below its minimums fails from `checking`
// with every miss listed; one that meets them goes on into service; the
// report is kept either way.
BOOST_AUTO_TEST_CASE(a_host_below_its_minimums_fails_with_the_list) {
    world w;
    const auto bad = w.add_host(1, m::host_role::vm_host, layout());
    const auto ok = w.add_host(2, m::host_role::khold, {});
    w.env.report_for = [](const m::host_record& h) {
        auto r = good();
        if (h.role == m::host_role::vm_host) {
            r.secure_boot = false;
            r.drives[0].alone = false;
        }
        return r;
    };
    for (const auto id : {bad, ok}) {
        BOOST_TEST_REQUIRE(
            w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
    }
    BOOST_TEST_REQUIRE(w.until(w.in(bad, failed)));
    const auto h = w.host(bad);
    BOOST_TEST((h.failed_from == checking));
    BOOST_TEST(h.failure_reason ==
               "checks failed: Secure Boot is off; khold service VM: drive D1 shares IOMMU "
               "group 11");
    BOOST_TEST_REQUIRE(h.checks.has_value());
    BOOST_TEST(!h.checks->secure_boot);

    BOOST_TEST_REQUIRE(w.until(w.in(ok, in_service)));
    auto kept = w.host(ok).checks;
    BOOST_TEST_REQUIRE(kept.has_value());
    BOOST_TEST(kept->topology.has_value());  // the simulated host's, with the report
    kept->topology.reset();
    BOOST_TEST((*kept == good()));
}

// A checks step ends only with a report: a bare outcome is refused, a
// report for another step too, and a malformed one changes nothing.
BOOST_AUTO_TEST_CASE(a_checks_step_takes_only_a_report) {
    world w;
    const auto id = w.add_host(3, m::host_role::khold, {});
    // Hold the host in `checking`: the simulated environment reports
    // nothing while the report is refused for being malformed.
    w.env.report_for = [](const m::host_record&) {
        auto r = good();
        r.links.push_back(r.links.front());  // a link twice
        return r;
    };
    BOOST_TEST_REQUIRE(
        w.put(m::set_goal_command{.host_id = id, .goal = m::host_goal::in_service}).ok());
    BOOST_TEST_REQUIRE(w.until([&] {
        const auto h = w.host(id);
        return h.state == checking && h.step.kind == m::step_kind::checks;
    }));
    for (int i = 0; i < 5; ++i) {
        w.pass();
    }
    auto h = w.host(id);
    BOOST_TEST((h.state == checking));
    BOOST_TEST(!h.checks.has_value());

    auto r = w.put(m::report_step_command{.host_id = id, .seq = h.step.seq, .ok = true});
    BOOST_TEST((r.status == m::registry_status::invalid_parameter));
    BOOST_TEST(r.detail == "a checks step ends with the host's self-check report");

    r = w.put(m::report_checks_command{.host_id = id, .seq = h.step.seq + 1, .report = good()});
    BOOST_TEST(!r.ok());

    // The host's own report, and it goes on.
    auto fixed = good();
    r = w.put(m::report_checks_command{.host_id = id, .seq = h.step.seq, .report = fixed});
    BOOST_TEST_REQUIRE(r.ok(), r.detail);
    // A retry with the same report changes nothing.
    r = w.put(m::report_checks_command{.host_id = id, .seq = h.step.seq, .report = fixed});
    BOOST_TEST(r.existing);
    w.env.report_for = [fixed](const m::host_record&) { return fixed; };
    BOOST_TEST_REQUIRE(w.until(w.in(id, in_service)));
}
