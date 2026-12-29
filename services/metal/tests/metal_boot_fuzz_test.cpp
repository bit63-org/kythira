// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 5 (Requirement 16.2): seeded mutations through every boot-layer
// parser of host-supplied or stored bytes: discovery reports, the boot
// surface's request targets and bodies, boot snapshots read back from
// the last-copy cache, the boot uplink's power steps and power reports
// (task 5b-2), wipe reports (task 12b), and what the boot images read
// (task 6b): provisioning files, HTTP answers and TPM responses, and the
// last-known-good copy's record, the boot node's answer about it and drive 0's
// first sectors (az-cold-start task 4). Every input is answered or
// refused without reading out of bounds (the sanitizer legs run this
// test), a report that decodes re-encodes to one that decodes the same,
// and a boot script is only ever served for a canonical MAC.
// KYTHIRA_METAL_FUZZ_ITERATIONS overrides the count.

#define BOOST_TEST_MODULE metal_boot_fuzz_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/boot_uplink_wire.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/image_boot_cache.hpp>
#include <kythira/metal/image_https.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/image_heartbeat.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/image_wipe.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;

namespace {

auto iterations() -> int {
    if (const char* v = std::getenv("KYTHIRA_METAL_FUZZ_ITERATIONS")) {
        return std::atoi(v);
    }
    return 20000;
}

// One random mutation: flip a bit, set a byte, cut, insert, or splice a
// random run (biased towards JSON and URL punctuation) in place of a range.
auto mutate(std::string in, std::mt19937_64& rng) -> std::string {
    auto pick = [&](std::size_t n) {
        return n == 0 ? std::size_t{0} : std::uniform_int_distribution<std::size_t>(0, n - 1)(rng);
    };
    static constexpr std::string_view punct = "{}[]\":,0123456789-.%&?=/ \\\nabcdefE+";
    auto byte = [&] { return pick(2) == 0 ? static_cast<char>(rng()) : punct[pick(punct.size())]; };
    switch (pick(5)) {
        case 0:
            if (!in.empty()) {
                auto& c = in[pick(in.size())];
                c = static_cast<char>(static_cast<unsigned char>(c) ^ (1U << pick(8)));
            }
            break;
        case 1:
            if (!in.empty()) {
                in[pick(in.size())] = byte();
            }
            break;
        case 2:
            in.resize(pick(in.size() + 1));
            break;
        case 3: {
            const auto at = pick(in.size() + 1);
            const auto n = 1 + pick(16);
            for (std::size_t i = 0; i < n; ++i) {
                in.insert(in.begin() + static_cast<std::ptrdiff_t>(at), byte());
            }
            break;
        }
        default: {
            const auto at = pick(in.size() + 1);
            const auto len = pick(in.size() - at + 1);
            std::string run(pick(16), '\0');
            for (auto& c : run) {
                c = byte();
            }
            in.replace(at, len, run);
            break;
        }
    }
    return in;
}

auto seed_report() -> m::discovery_report {
    return {.mac = "02:00:00:00:0a:01",
            .macs = {"02:00:00:00:0a:01", "02:00:00:00:0a:02"},
            .serial = "SIM-1",
            .ek_hash = m::bytes(32, 0xEE),
            .cpu_model = "cpu",
            .cpu_cores = 16,
            .memory_bytes = 1ULL << 36U,
            .drives = {{.serial = "D1", .model = "m", .bytes = 1ULL << 40U, .boot = false}},
            .nics = {{.mac = "02:00:00:00:0a:01", .speed_mbps = 1000}}};
}

/// A registry with one boot node, one image and a few hosts.
struct world {
    m::local_registry registry;
    world() {
        auto put = [&](m::registry_operation op) {
            auto r = registry.propose({.now_ms = 1, .actor = "operator", .op = std::move(op)});
            BOOST_TEST_REQUIRE(r->ok(), r->detail);
            return r->id;
        };
        put(m::put_boot_node_command{
            .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "boot.lan:8471"});
        put(m::put_image_command{.name = "khold-1",
                                 .s3_bucket = "b",
                                 .s3_key = "k",
                                 .digest = m::bytes(32, 7),
                                 .pcr11 = m::bytes(32, 8)});
        for (int i = 1; i <= 3; ++i) {
            m::register_host_command c;
            c.identity.macs = {"02:00:00:00:0b:0" + std::to_string(i)};
            c.power.driver = m::power_driver::simulated;
            c.image_id = 1;
            c.boot_node = "bn-1";
            const auto id = put(c);
            if (i > 1) {
                put(m::transition_command{.host_id = id,
                                          .from = m::host_state::registered,
                                          .to = m::host_state::discovered});
                put(m::transition_command{.host_id = id,
                                          .from = m::host_state::discovered,
                                          .to = m::host_state::booting});
            }
        }
    }
};

class null_store final : public m::image_store {
public:
    [[nodiscard]] auto find(const m::boot_image_ref&)
        -> std::optional<std::filesystem::path> override {
        return std::nullopt;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(discovery_reports) {
    std::mt19937_64 rng(11);
    const std::string seed = m::encode_discovery_report(seed_report());
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        auto in = mutate(seed, rng);
        if (i % 3 == 0) {
            in = mutate(in, rng);
        }
        const auto d = m::decode_discovery_report(in);
        if (!d) {
            BOOST_TEST(!d.error().empty());
            continue;
        }
        ++accepted;
        BOOST_TEST((m::canonical_mac(d->mac) == d->mac));
        const auto again = m::decode_discovery_report(m::encode_discovery_report(*d));
        BOOST_TEST_REQUIRE(again.ok(), again.error());
        BOOST_TEST((*again == *d));
    }
    BOOST_TEST_MESSAGE(accepted << " mutated reports decoded");
}

BOOST_AUTO_TEST_CASE(boot_surface_requests) {
    std::mt19937_64 rng(12);
    world w;
    m::local_uplink uplink(w.registry, "bn-1", [] { return 2; });
    null_store images;
    m::boot_server server(
        {.discovery_image = m::boot_image_ref{.name = "d", .digest = m::bytes(32, 9)}}, uplink,
        images);
    BOOST_TEST_REQUIRE(server.refresh());
    const std::vector<std::string> targets{
        "/v1/boot?mac=02:00:00:00:0b:02", "/v1/provisioning?mac=02:00:00:00:0b:01",
        "/v1/images/" + std::string(64, '7') + ".efi", "/v1/ipxe/snponly.efi",
        "/v1/boot?mac=02%3a00%3a00%3a00%3a0b%3a03&x=y"};
    const std::string body = m::encode_discovery_report(seed_report());
    for (int i = 0; i < iterations(); ++i) {
        m::boot_request req;
        req.method = (i % 4 == 0) ? "POST" : "GET";
        req.target = mutate(targets[static_cast<std::size_t>(i) % targets.size()], rng);
        if (i % 4 == 0) {
            req.target = "/v1/discovery";
            req.body = mutate(body, rng);
        }
        const auto r = server.handle(req);
        BOOST_TEST((r.status >= 200U && r.status < 600U));
        if (r.status == 200U && req.target.starts_with("/v1/boot?")) {
            BOOST_TEST(r.body.starts_with("#!ipxe\n"));
        }
    }
}

BOOST_AUTO_TEST_CASE(boot_snapshots) {
    std::mt19937_64 rng(13);
    world w;
    m::local_uplink uplink(w.registry, "bn-1", [] { return 2; });
    const auto s = uplink.snapshot();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    const auto blob = m::encode_boot_snapshot(*s);
    const std::string seed(reinterpret_cast<const char*>(blob.data()), blob.size());
    for (int i = 0; i < iterations(); ++i) {
        const auto in = mutate(seed, rng);
        const auto d = m::decode_boot_snapshot(
            std::span(reinterpret_cast<const std::byte*>(in.data()), in.size()));
        if (!d) {
            continue;
        }
        // Whatever decodes is safe to serve from.
        BOOST_TEST(!m::boot_address_fault(d->boot_node.address).has_value());
        for (const auto& h : d->hosts) {
            for (const auto& mac : h.macs) {
                BOOST_TEST((m::canonical_mac(mac) == mac));
                (void)m::boot_script(*d, {}, mac);
            }
        }
        const auto again = m::decode_boot_snapshot(m::encode_boot_snapshot(*d));
        BOOST_TEST_REQUIRE(again.ok(), again.error());
        BOOST_TEST((*again == *d));
    }
}

BOOST_AUTO_TEST_CASE(power_steps_and_reports) {
    std::mt19937_64 rng(14);
    m::host_record h;
    h.host_id = 7;
    h.state = m::host_state::wiping;
    h.state_entered = 9;
    h.step = {.seq = 4,
              .kind = m::step_kind::wipe,
              .state = m::host_state::wiping,
              .state_entered = 9,
              .status = m::step_status::running};
    h.power = {.driver = m::power_driver::ipmi,
               .address = "10.0.0.7",
               .credentials = m::bytes(48, 3),
               .certificate_pin = {}};
    h.boot_node = "bn-1";
    const auto steps = m::encode_power_steps({h, h});
    const auto report = m::encode_power_report(
        {.host_id = 7, .seq = 4, .phase = m::power_phase::done, .detail = "on"});
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        const auto d = m::decode_power_steps(mutate(steps, rng));
        if (d) {
            ++accepted;
            // Whatever decodes is a step the agent may act on.
            for (const auto& g : *d) {
                BOOST_TEST(m::wants_power(g));
            }
            const auto again = m::decode_power_steps(m::encode_power_steps(*d));
            BOOST_TEST_REQUIRE(again.ok(), again.error());
            BOOST_TEST(again->size() == d->size());
        }
        const auto r = m::decode_power_report(mutate(report, rng));
        if (r) {
            const auto again = m::decode_power_report(m::encode_power_report(*r));
            BOOST_TEST_REQUIRE(again.ok(), again.error());
            BOOST_TEST((*again == *r));
        }
    }
    BOOST_TEST_MESSAGE(accepted << " mutated power step lists decoded");
}

// az-cold-start task 2b: the power-on policy calls a boot node apart is
// handed, and its reports of what each BMC holds.
BOOST_AUTO_TEST_CASE(power_policies_and_reports) {
    std::mt19937_64 rng(21);
    m::power_policy_task t{
        .host = {}, .want = {.restore = m::power_restore::always_on, .delay_s = 67}, .apply = true};
    t.host.host_id = 7;
    t.host.state = m::host_state::in_service;
    t.host.power = {.driver = m::power_driver::redfish,
                    .address = "https://bmc-7",
                    .credentials = m::bytes(48, 3),
                    .certificate_pin = m::bytes(32, 4)};
    t.host.boot_node = "bn-1";
    const auto tasks = m::encode_power_policies({t, t});
    const auto held = m::encode_power_policy_report(
        {.host_id = 7,
         .policy = t.want,
         .state = m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = 67U},
         .error = {}});
    const auto failed = m::encode_power_policy_report(
        {.host_id = 7, .policy = t.want, .state = std::nullopt, .error = "BMC busy"});
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        const auto d = m::decode_power_policies(mutate(tasks, rng));
        if (d) {
            ++accepted;
            // Whatever decodes is a call to a BMC or to a helm (task 2c),
            // never for a manual host, and its tier is one there is.
            for (const auto& g : *d) {
                BOOST_TEST((g.host.power.driver != m::power_driver::manual));
                BOOST_TEST(g.host.power_on.tier <= m::max_power_on_tier);
            }
            const auto again = m::decode_power_policies(m::encode_power_policies(*d));
            BOOST_TEST_REQUIRE(again.ok(), again.error());
            BOOST_TEST((*again == *d));
        }
        for (const auto* body : {&held, &failed}) {
            const auto r = m::decode_power_policy_report(mutate(*body, rng));
            if (r) {
                BOOST_TEST(r->error.empty() == r->state.has_value());
                const auto again = m::decode_power_policy_report(m::encode_power_policy_report(*r));
                BOOST_TEST_REQUIRE(again.ok(), again.error());
                BOOST_TEST((*again == *r));
            }
        }
    }
    BOOST_TEST_MESSAGE(accepted << " mutated power policy lists decoded");
}

// Task 12b: the wipe image's report, posted to the boot surface by a host
// whose certificate is revoked.
BOOST_AUTO_TEST_CASE(wipe_reports) {
    std::mt19937_64 rng(15);
    m::wipe_submission s{.host_id = 7,
                         .seq = 4,
                         .token = m::bytes(32, 0xab),
                         .report = {.drives = {{.serial = "S1",
                                                .key_destroyed = true,
                                                .method = m::sanitize_method::crypto_erase,
                                                .sanitized = true,
                                                .detail = "sanitize log: done"},
                                               {.serial = "S2",
                                                .key_destroyed = false,
                                                .method = m::sanitize_method::none,
                                                .sanitized = false,
                                                .detail = {}}},
                                    .tpm_cleared = true}};
    const auto body = m::encode_wipe_json(s);
    BOOST_TEST_REQUIRE((m::decode_wipe_json(body).value() == s));
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        const auto d = m::decode_wipe_json(mutate(body, rng));
        if (d) {
            ++accepted;
            BOOST_TEST(!m::wipe_report_fault(d->report).has_value());
            BOOST_TEST(d->token.size() == 32U);
            const auto again = m::decode_wipe_json(m::encode_wipe_json(*d));
            BOOST_TEST_REQUIRE(again.ok(), again.error());
            BOOST_TEST((*again == *d));
        }
    }
    BOOST_TEST_MESSAGE(accepted << " mutated wipe reports decoded");
}

// Task 6b: what a boot image reads from its boot node and its TPM.
BOOST_AUTO_TEST_CASE(boot_image_inputs) {
    std::mt19937_64 rng(16);
    m::boot_node_record bn;
    bn.id = "bn-1";
    bn.address = "10.0.0.5:8480";
    const auto file = m::discovery_provisioning_file("02:00:00:00:0a:01", bn);
    BOOST_TEST_REQUIRE(m::image_init::parse_discovery_provisioning(file).has_value());
    const std::string answer =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{}{}\r\n0\r\n\r\n";
    BOOST_TEST_REQUIRE(m::image_https::parse_response(answer).has_value());
    // A TPM2_PCR_Read answer for one SHA-256 PCR.
    std::string pcr_read(
        "\x80\x01\x00\x00\x00\x3e\x00\x00\x00\x00"
        "\x00\x00\x00\x07\x00\x00\x00\x01\x00\x0b\x03\x00\x08\x00"
        "\x00\x00\x00\x01\x00\x20",
        30);
    pcr_read += std::string(32, '\x11');
    const auto view = [](const std::string& b) {
        return m::tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(b.data()), b.size());
    };
    BOOST_TEST_REQUIRE(m::host_tpm::parse_pcr_read_response(view(pcr_read)).ok());
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        if (auto p = m::image_init::parse_discovery_provisioning(mutate(file, rng))) {
            ++accepted;
            BOOST_TEST((m::canonical_mac(p->mac) == p->mac));
            BOOST_TEST(m::image_https::parse_url(p->boot_url).has_value());
        }
        if (auto r = m::image_https::parse_response(mutate(answer, rng))) {
            BOOST_TEST(r->body.size() <= answer.size());
        }
        const auto t = mutate(pcr_read, rng);
        if (auto v = m::host_tpm::parse_pcr_read_response(view(t)); v.ok()) {
            BOOST_TEST(v->size() == 32U);
        }
        (void)m::host_tpm::parse_create_primary_response(view(t));
        (void)m::host_tpm::response_code(view(t));
    }
    BOOST_TEST_MESSAGE(accepted << " mutated provisioning files parsed");
}

// Task 7a: a role image's provisioning file, and the TPM answers its
// enrollment reads (ActivateCredential, Quote and Certify, Sign).
BOOST_AUTO_TEST_CASE(role_image_inputs) {
    std::mt19937_64 rng(17);
    const std::string file =
        "kythira-metal-provisioning 1\nhost_id 7\nrole khold\nkind linux_host\nimage 3\n"
        "boot 41\nboot_node bn-1\nboot_url https://10.0.0.5:8480\n"
        "service-vm s3_storage cpus 0-7 mem 16384M drives nvme0 net vf0\n";
    BOOST_TEST_REQUIRE(m::image_init::parse_host_provisioning(file).has_value());
    // A successful response with sessions, its parameters a TPM2B of 4.
    const std::string answer(
        "\x80\x02\x00\x00\x00\x19\x00\x00\x00\x00"
        "\x00\x00\x00\x06\x00\x04\x01\x02\x03\x04"
        "\x00\x00\x01\x00\x00",
        25);
    const auto view = [](const std::string& b) {
        return m::tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(b.data()), b.size());
    };
    BOOST_TEST_REQUIRE(m::host_tpm::parse_activate_credential_response(view(answer)).ok());
    int accepted = 0;
    for (int i = 0; i < iterations(); ++i) {
        if (auto p = m::image_init::parse_host_provisioning(mutate(file, rng))) {
            ++accepted;
            BOOST_TEST(p->host_id != 0U);
            BOOST_TEST(m::image_https::parse_url(p->boot_url).has_value());
        }
        const auto t = mutate(answer, rng);
        (void)m::host_tpm::parse_activate_credential_response(view(t));
        (void)m::host_tpm::parse_attest_response(view(t), "TPM2_Quote");
        (void)m::host_tpm::parse_sign_response(view(t));
        (void)m::host_tpm::parse_start_auth_session_response(view(t));
    }
    BOOST_TEST_MESSAGE(accepted << " mutated role provisioning files parsed");
}

// Task 12c: what a drive answers the wipe image (an NVMe Identify page
// and sanitize log, an ATA IDENTIFY page) and the wipe lines of a
// provisioning file, mutated: read or refused, never out of bounds.
BOOST_AUTO_TEST_CASE(wipe_image_inputs) {
    namespace w = m::image_wipe;
    std::mt19937_64 rng(23);
    const std::string file =
        "kythira-metal-provisioning 1\nhost_id 7\nrole khold\nkind linux_host\nimage 3\n"
        "boot 41\nboot_node bn-1\nboot_url https://10.0.0.5:8480\n"
        "wipe_token " +
        std::string(64, 'a') + "\nwipe_step 12\n";
    auto p = m::image_init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.has_value());
    BOOST_TEST_REQUIRE(w::wipe_order_of(*p).has_value());
    const auto as_bytes = [](const std::string& s) { return m::tpm2::bytes(s.begin(), s.end()); };
    std::string page(4096, '\0');
    page[328] = 0x06;
    std::string log(512, '\0');
    log[2] = 0x01;
    std::string ata(512, '\0');
    ata[256] = 0x01;
    int orders = 0;
    for (int i = 0; i < iterations(); ++i) {
        if (auto q = m::image_init::parse_host_provisioning(mutate(file, rng))) {
            if (auto o = w::wipe_order_of(*q)) {
                ++orders;
                BOOST_TEST(o->token.size() == 32U);
            }
        }
        (void)w::sanitize_capabilities(as_bytes(mutate(page, rng)));
        (void)w::parse_sanitize_log(as_bytes(mutate(log, rng)));
        const auto a = as_bytes(mutate(ata, rng));
        (void)w::identify_word(a, 128);
        (void)w::erase_timeout_s(a, true);
        // Task 7b-1: a health log, sense data, a 409's step.
        (void)m::image_checks::parse_health_log(as_bytes(mutate(log, rng)));
        const auto sense = as_bytes(mutate(ata.substr(0, 32), rng));
        (void)w::ata_returned_lba(sense);
        (void)m::image_checks::current_seq(mutate(R"({"message":"no","CurrentSeq":12})", rng));
    }
    BOOST_TEST_MESSAGE(orders << " mutated wipe orders read");
}

// Task 7c-3: hull's AKPV frame and the command line, mutated: decoded or
// refused, and a decoded one's host made or refused, never out of bounds.
BOOST_AUTO_TEST_CASE(service_vm_inputs) {
    std::mt19937_64 rng(19);
    const std::string layout =
        "service-vm s3_storage cpus 11-12 mem 6144M drives S3 net port "
        "0000:42:00.1\n";
    std::string frame = "AKPV";
    auto le = [&](std::uint64_t v, int n) {
        for (int i = 0; i < n; ++i) {
            frame.push_back(static_cast<char>((v >> (8 * i)) & 0xFFU));
        }
    };
    le(3, 2);
    le(1, 1);
    le(0, 1);
    le(7, 8);
    le(9, 8);
    le(1, 8);
    le(4, 4);
    le(layout.size(), 2);
    le(1, 1);
    le(0, 1);
    frame += layout;
    BOOST_TEST_REQUIRE(m::image_init::decode_akpv_frame(frame).ok());
    int hosts = 0;
    for (int i = 0; i < iterations(); ++i) {
        if (auto f = m::image_init::decode_akpv_frame(mutate(frame, rng)); f.ok()) {
            BOOST_TEST(f->layout.size() <= m::image_init::akpv_max_layout);
            const auto url = m::image_init::boot_url_from_cmdline(
                mutate("console=ttyS0 kythira.boot_url=https://boot.lan:8471", rng));
            if (m::image_init::service_vm_host_from_frame(*f, url).ok()) {
                ++hosts;
            }
        }
        (void)m::heartbeat::parse_endpoint(mutate("vsock:2:2051", rng));
    }
    BOOST_TEST_MESSAGE(hosts << " mutated frames made a service VM's host");
}

// az-cold-start task 4: what a boot from the last-known-good copy reads
// before it trusts anything: the copy's record off a FAT partition anyone
// with the drive can write, the boot node's `/v1/lkg` answer, the first
// sectors of drive 0 and the boot surface's `host` parameter.
BOOST_AUTO_TEST_CASE(boot_cache_inputs) {
    namespace bc = m::boot_cache;
    std::mt19937_64 rng(23);
    const auto record = bc::render_record({.host_id = 7,
                                           .image = m::bytes(32, 0xAB),
                                           .provisioning = m::bytes(32, 0x01),
                                           .not_after = "2027-01-04T00:00:00Z"});
    const std::string file = "kythira-metal-provisioning 1\nhost_id 7\n";
    const auto answer = std::string(R"({"host_id":7,"action":"role_image","image":")") +
                        std::string(64, 'a') + R"(","provisioning_sha256":")" +
                        m::discovery_detail::hex(bc::sha256(file)) +
                        R"(","provisioning":"kythira-metal-provisioning 1\nhost_id 7\n"})";
    BOOST_TEST_REQUIRE(bc::parse_record(record).ok());
    BOOST_TEST_REQUIRE(bc::parse_answer(answer).ok());
    bc::guid g{};
    auto gpt = bc::gpt_layout(std::uint64_t{1} << 27U, 512, g, g, g);
    BOOST_TEST_REQUIRE(gpt.ok());
    const std::string head(gpt->head.begin(), gpt->head.begin() + 1300);
    int records = 0;
    for (int i = 0; i < iterations(); ++i) {
        if (auto r = bc::parse_record(mutate(record, rng)); r.ok()) {
            // What parses renders back to the same record.
            BOOST_TEST((bc::parse_record(bc::render_record(*r)).value() == *r));
            ++records;
        }
        if (auto a = bc::parse_answer(mutate(answer, rng)); a.ok() && a->action == "role_image") {
            BOOST_TEST((bc::sha256(a->provisioning) == a->provisioning_sha256));
        }
        const auto h = mutate(head, rng);
        (void)bc::classify(
            m::tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(h.data()), h.size()), 512);
        (void)m::boot_detail::host_param(mutate("host=7&x=1", rng));
    }
    BOOST_TEST_MESSAGE(records << " mutated records parsed");
}
