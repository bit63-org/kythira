// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 12c, Requirements 11.1-11.5: the wipe image's steps
// (image_wipe.hpp) against scripted drives: NVMe Sanitize chosen by the
// controller's capabilities and followed through its status log, ATA
// Secure Erase in hdparm's order and every way it can stop, the drives
// listed and deduplicated, the provisioning file's wipe order, the report
// posted and retried, and that report accepted by the data layer's own
// handler with the token the registry drew. The `swtpm` suite clears
// swtpm: the owner keys are gone, the EK stays (`metal_wipe_image_swtpm`).

#define BOOST_TEST_MODULE metal_wipe_image_test
#include <boost/test/unit_test.hpp>

#include "metal_swtpm.hpp"

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/image_wipe.hpp>
#include <kythira/metal/simulated_hosts.hpp>
#include <kythira/metal/wipe_wire.hpp>
#include <kythira/metal/workflow.hpp>

#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace ht = kythira::metal::host_tpm;
namespace wipe = kythira::metal::image_wipe;
namespace init = kythira::metal::image_init;
namespace https = kythira::metal::image_https;
namespace fs = std::filesystem;

namespace {

/// An NVMe controller with `sanicap`, whose sanitize log reads in progress
/// `busy` times and then `final_status`.
struct scripted_nvme {
    std::uint32_t sanicap = 0;
    int busy = 0;
    unsigned final_status = wipe::nvme::status_completed;
    int sanitize_status = 0;
    std::vector<std::uint8_t> opcodes;
    std::uint32_t action = 0;
    bool started = false;

    auto admin() -> wipe::nvme_admin {
        return [this](wipe::nvme_command& c) {
            opcodes.push_back(c.opcode);
            c.status = 0;
            if (c.opcode == wipe::nvme::identify) {
                BOOST_TEST(c.cdw10 == 1U);
                BOOST_TEST(c.data.size() == 4096U);
                for (int i = 0; i < 4; ++i) {
                    c.data[328 + i] = static_cast<std::uint8_t>(sanicap >> (8U * i));
                }
            } else if (c.opcode == wipe::nvme::sanitize) {
                action = c.cdw10;
                c.status = sanitize_status;
                started = c.status == 0;
            } else if (c.opcode == wipe::nvme::get_log_page) {
                BOOST_TEST((c.cdw10 & 0xFFU) == wipe::nvme::sanitize_log);
                BOOST_TEST(((c.cdw10 >> 16U) & 0xFFFU) + 1 == c.data.size() / 4);
                const unsigned s = !started   ? wipe::nvme::status_never
                                   : busy > 0 ? wipe::nvme::status_in_progress
                                              : final_status;
                busy = std::max(0, busy - 1);
                c.data[2] = static_cast<std::uint8_t>(s);
            }
        };
    }
};

/// An ATA drive with security word `word128`, which clears its security
/// state on a successful erase unless `keeps_security`.
struct scripted_ata {
    std::uint16_t word128 = m::image_wipe::ata::sec_supported;
    std::uint16_t erase_minutes = 4;  // word 89, in 2-minute units
    bool erase_fails = false;
    bool keeps_security = false;
    std::vector<std::uint8_t> commands;
    t2::bytes password;
    std::uint16_t erase_control = 0xFFFF;
    std::uint32_t erase_timeout = 0;

    auto command() -> wipe::ata_command {
        return [this](wipe::ata_request& r) {
            commands.push_back(r.command);
            r.ok = true;
            switch (r.command) {
                case wipe::ata::identify:
                    r.data.assign(512, 0);
                    r.data[256] = static_cast<std::uint8_t>(word128 & 0xFFU);
                    r.data[257] = static_cast<std::uint8_t>(word128 >> 8U);
                    r.data[178] = static_cast<std::uint8_t>(erase_minutes);
                    r.data[180] = static_cast<std::uint8_t>(erase_minutes);
                    break;
                case wipe::ata::security_set_password:
                    BOOST_TEST(r.data.size() == 512U);
                    password.assign(r.data.begin() + 2, r.data.begin() + 34);
                    word128 |= wipe::ata::sec_enabled;
                    break;
                case wipe::ata::security_erase_unit:
                    erase_control = static_cast<std::uint16_t>(r.data[0] | (r.data[1] << 8U));
                    erase_timeout = r.timeout_s;
                    BOOST_TEST((t2::bytes(r.data.begin() + 2, r.data.begin() + 34) == password));
                    if (erase_fails) {
                        r.ok = false;
                        r.detail = "aborted";
                    } else if (!keeps_security) {
                        word128 &= static_cast<std::uint16_t>(~wipe::ata::sec_enabled);
                    }
                    break;
                default:
                    break;
            }
        };
    }
};

auto no_sleep() -> wipe::sleeper {
    return [](std::chrono::seconds) {};
}

auto block(std::string name, std::string serial, std::string ctrl = {})
    -> m::inventory::block_drive {
    m::inventory::block_drive b;
    b.name = std::move(name);
    b.nvme_controller = std::move(ctrl);
    b.drive.serial = std::move(serial);
    b.drive.bytes = 1U << 30U;
    return b;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(drives)

// Crypto erase where offered (and the media key goes with it), else
// block erase, followed through the status log to the end.
BOOST_AUTO_TEST_CASE(nvme_sanitize_picks_crypto_erase_then_block_erase) {
    scripted_nvme crypto{.sanicap = wipe::nvme::cap_crypto_erase | wipe::nvme::cap_block_erase,
                         .busy = 3};
    int slept = 0;
    auto w = wipe::wipe_nvme(crypto.admin(), "NV-1", [&](std::chrono::seconds s) {
        BOOST_TEST(s.count() == 10);
        ++slept;
    });
    BOOST_TEST(w.sanitized);
    BOOST_TEST(w.key_destroyed);
    BOOST_TEST((w.method == m::sanitize_method::crypto_erase));
    BOOST_TEST(crypto.action == wipe::nvme::action_crypto_erase);
    BOOST_TEST(slept == 3);

    scripted_nvme block_only{.sanicap = wipe::nvme::cap_block_erase,
                             .final_status = wipe::nvme::status_completed_no_deallocate};
    w = wipe::wipe_nvme(block_only.admin(), "NV-2", no_sleep());
    BOOST_TEST(w.sanitized);
    BOOST_TEST(!w.key_destroyed);
    BOOST_TEST((w.method == m::sanitize_method::block_erase));
    BOOST_TEST(block_only.action == wipe::nvme::action_block_erase);
}

// Every way an NVMe sanitize can stop short: listed, never sanitized.
BOOST_AUTO_TEST_CASE(nvme_sanitize_that_cannot_finish_is_reported) {
    scripted_nvme none{.sanicap = 0};
    auto w = wipe::wipe_nvme(none.admin(), "NV-3", no_sleep());
    BOOST_TEST(!w.sanitized);
    BOOST_TEST((w.method == m::sanitize_method::none));
    BOOST_TEST(w.detail.find("neither crypto nor block") != std::string::npos);
    BOOST_TEST((none.opcodes == std::vector<std::uint8_t>{wipe::nvme::identify}));

    scripted_nvme refused{.sanicap = wipe::nvme::cap_crypto_erase, .sanitize_status = 0x2};
    w = wipe::wipe_nvme(refused.admin(), "NV-4", no_sleep());
    BOOST_TEST(!w.sanitized);
    BOOST_TEST((w.method == m::sanitize_method::none));
    BOOST_TEST(w.detail == "Sanitize refused (status 2)");

    scripted_nvme failed{.sanicap = wipe::nvme::cap_crypto_erase,
                         .busy = 1,
                         .final_status = wipe::nvme::status_failed};
    w = wipe::wipe_nvme(failed.admin(), "NV-5", no_sleep());
    BOOST_TEST(!w.sanitized);
    BOOST_TEST(!w.key_destroyed);
    BOOST_TEST(w.detail == "the sanitize failed");

    scripted_nvme slow{.sanicap = wipe::nvme::cap_crypto_erase, .busy = 1000};
    w = wipe::wipe_nvme(slow.admin(), "NV-6", no_sleep(), 5);
    BOOST_TEST(!w.sanitized);
    BOOST_TEST(w.detail == "the sanitize did not finish in a day");

    wipe::nvme_admin broken = [](wipe::nvme_command& c) { c.status = -5; };
    w = wipe::wipe_nvme(broken, "NV-7", no_sleep());
    BOOST_TEST(w.detail == "Identify Controller failed (status -5)");
}

// hdparm's order: IDENTIFY, SET PASSWORD, ERASE PREPARE, ERASE UNIT
// (enhanced where offered, with a timeout from the drive's estimate),
// IDENTIFY to see security off.
BOOST_AUTO_TEST_CASE(ata_secure_erase_runs_in_order) {
    const t2::bytes password(32, 0x5A);
    scripted_ata plain;
    auto w = wipe::wipe_ata(plain.command(), "SATA-1", password);
    BOOST_TEST(w.sanitized, w.detail);
    BOOST_TEST((w.method == m::sanitize_method::ata_secure_erase));
    BOOST_TEST(!w.key_destroyed);
    BOOST_TEST((plain.commands ==
                std::vector<std::uint8_t>{wipe::ata::identify, wipe::ata::security_set_password,
                                          wipe::ata::security_erase_prepare,
                                          wipe::ata::security_erase_unit, wipe::ata::identify}));
    BOOST_TEST(plain.password == password);
    BOOST_TEST(plain.erase_control == 0U);
    BOOST_TEST(plain.erase_timeout == 3600U);  // 8 minutes estimated: at least an hour

    scripted_ata enhanced{.word128 = wipe::ata::sec_supported | wipe::ata::sec_enhanced,
                          .erase_minutes = 60};
    w = wipe::wipe_ata(enhanced.command(), "SATA-2", password);
    BOOST_TEST(w.sanitized);
    BOOST_TEST(enhanced.erase_control == 2U);
    BOOST_TEST(enhanced.erase_timeout == 60U * 2U * 60U * 2U);
    BOOST_TEST(w.detail == "enhanced secure erase completed");
}

BOOST_AUTO_TEST_CASE(ata_secure_erase_that_cannot_run_is_reported) {
    const t2::bytes password(32, 1);
    const auto refused = [&](scripted_ata d, std::string_view why, std::size_t commands) {
        auto w = wipe::wipe_ata(d.command(), "SATA", password);
        BOOST_TEST(!w.sanitized);
        BOOST_TEST(w.detail.find(why) != std::string::npos, w.detail);
        BOOST_TEST(d.commands.size() == commands);
    };
    refused({.word128 = 0}, "no ATA security", 1);
    refused({.word128 = wipe::ata::sec_supported | wipe::ata::sec_frozen}, "frozen", 1);
    refused({.word128 = wipe::ata::sec_supported | wipe::ata::sec_enabled}, "already has", 1);
    refused({.erase_fails = true}, "SECURITY ERASE UNIT failed: aborted", 4);
    refused({.keeps_security = true}, "still reports security on", 5);
}

// The ATA PASS-THROUGH(16) CDBs: PIO in for IDENTIFY, PIO out for the
// password block, non-data for ERASE PREPARE.
BOOST_AUTO_TEST_CASE(ata_pass_through_cdbs) {
    wipe::ata_request id{.command = wipe::ata::identify, .dir = wipe::ata_request::direction::in};
    auto cdb = wipe::ata_pass_through_cdb(id);
    BOOST_TEST(cdb[0] == 0x85U);
    BOOST_TEST(cdb[1] == 0x08U);
    BOOST_TEST(cdb[2] == 0x0EU);
    BOOST_TEST(cdb[6] == 1U);
    BOOST_TEST(cdb[14] == wipe::ata::identify);
    wipe::ata_request set{.command = wipe::ata::security_set_password,
                          .dir = wipe::ata_request::direction::out};
    cdb = wipe::ata_pass_through_cdb(set);
    BOOST_TEST(cdb[1] == 0x0AU);
    BOOST_TEST(cdb[2] == 0x06U);
    wipe::ata_request prepare{.command = wipe::ata::security_erase_prepare};
    cdb = wipe::ata_pass_through_cdb(prepare);
    BOOST_TEST(cdb[1] == 0x06U);
    BOOST_TEST(cdb[2] == 0x00U);
    BOOST_TEST(cdb[6] == 0U);
}

// Each drive by what reaches it; a second namespace of one controller is
// not sanitized twice; a drive without a serial is named by its device.
BOOST_AUTO_TEST_CASE(every_drive_is_wiped_as_it_allows) {
    scripted_nvme nvme{.sanicap = wipe::nvme::cap_crypto_erase};
    scripted_ata sata;
    const wipe::drive_access access{
        .nvme = [&](const m::inventory::block_drive&) -> std::optional<wipe::nvme_admin> {
            return nvme.admin();
        },
        .ata = [&](const m::inventory::block_drive& b) -> std::optional<wipe::ata_command> {
            if (b.name.starts_with("sd")) {
                return sata.command();
            }
            return std::nullopt;
        }};
    const auto out =
        wipe::wipe_drives({block("nvme0n1", "NV-1", "nvme0"), block("nvme0n2", "NV-1", "nvme0"),
                           block("sda", "SATA-1"), block("vda", "")},
                          access, no_sleep());
    BOOST_TEST_REQUIRE(out.size() == 3U);
    BOOST_TEST(out[0].sanitized);
    BOOST_TEST(out[1].sanitized);
    BOOST_TEST(out[2].serial == "device-vda");
    BOOST_TEST(!out[2].sanitized);
    BOOST_TEST(out[2].detail == "no sanitize command reaches vda");
    m::wipe_report r{.drives = out, .tpm_cleared = true};
    BOOST_TEST(!m::wipe_report_fault(r).has_value());
    BOOST_TEST((m::drives_to_destroy(r) == std::vector<std::string>{"device-vda"}));
}

// block_drives finds each NVMe namespace's controller through sysfs.
BOOST_AUTO_TEST_CASE(nvme_namespaces_know_their_controller) {
    const auto root = fs::temp_directory_path() /
                      ("kythira-wipe-sysfs-" + std::to_string(std::random_device{}()));
    const auto put = [&](const fs::path& p, const std::string& text) {
        fs::create_directories(p.parent_path());
        std::ofstream(p) << text;
    };
    const auto ctrl = root / "sys/devices/pci0000:00/0000:00:04.0/nvme/nvme3";
    fs::create_directories(ctrl);
    put(ctrl / "serial", "NV-9\n");
    put(root / "sys/block/nvme3n1/size", "2048\n");
    fs::create_directory_symlink(ctrl, root / "sys/block/nvme3n1/device");
    put(root / "sys/block/sda/size", "2048\n");
    put(root / "sys/block/sda/device/serial", "SATA-9\n");
    const auto drives = m::inventory::block_drives(root);
    fs::remove_all(root);
    BOOST_TEST_REQUIRE(drives.size() == 2U);
    BOOST_TEST(drives[0].name == "nvme3n1");
    BOOST_TEST(drives[0].nvme_controller == "nvme3");
    BOOST_TEST(drives[0].drive.serial == "NV-9");
    BOOST_TEST(drives[1].nvme_controller.empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(report)

// The data layer's half and the image's agree: a host moved into wiping,
// its boot node's provisioning file read as the image reads it, the
// report posted (the boot node first down) and taken by accept_wipe with
// the registry's token; the same report again is refused as final.
BOOST_AUTO_TEST_CASE(the_wipe_image_report_finishes_the_step) {
    m::local_registry registry;
    m::simulated_fleet fleet;
    m::simulated_drivers drivers{fleet};
    m::workflow_config cfg;
    std::uint8_t next = 1;
    cfg.wipe_token = [&] { return m::bytes(32, next++); };
    m::workflow_engine engine(registry, cfg);
    m::boot_agent boot{"bn-1", registry, drivers.lookup()};
    m::simulated_environment env{fleet, registry};
    std::int64_t now = 1'000'000;
    const auto put = [&](m::registry_operation op) {
        const auto r =
            registry.propose({.now_ms = ++now, .actor = "operator", .op = std::move(op)});
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
        return *r;
    };
    put(m::put_boot_node_command{
        .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "bn-1.lan:8471"});
    const auto image = put(m::put_image_command{.name = "khold-1",
                                                .role = m::host_role::khold,
                                                .s3_bucket = "images",
                                                .s3_key = "khold-1.efi",
                                                .digest = m::bytes(32, 9),
                                                .pcr11 = m::bytes(32, 2)})
                           .id;
    m::register_host_command c;
    c.role = m::host_role::khold;
    c.identity = {.ek_hash = m::bytes(32, 3), .macs = {"02:00:00:00:0c:01"}, .serial = "SN-1"};
    c.power.driver = m::power_driver::simulated;
    c.image_id = image;
    c.boot_node = "bn-1";
    const auto id = put(c).id;
    env.play_wipe = false;
    put(m::set_goal_command{.host_id = id, .goal = m::host_goal::retired});
    m::host_record h;
    for (int i = 0; i < 400; ++i) {
        BOOST_TEST_REQUIRE(
            registry.read([&](const m::registry_state_machine<>& sm) { h = *sm.host(id); }));
        if (h.state == m::host_state::wiping && h.step.kind == m::step_kind::wipe &&
            h.step.state_entered == h.state_entered && h.step.powered) {
            break;
        }
        now += 1000;
        (void)engine.tick(now);
        (void)boot.tick(now);
        (void)env.tick(now);
    }
    BOOST_TEST_REQUIRE((h.state == m::host_state::wiping));
    std::string file;
    BOOST_TEST_REQUIRE(registry.read([&](const m::registry_state_machine<>& sm) {
        file = m::provisioning_file(h, *sm.boot_node("bn-1"));
    }));
    auto p = init::parse_host_provisioning(file);
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    auto order = wipe::wipe_order_of(*p);
    BOOST_TEST_REQUIRE(order.ok(), (order.ok() ? "" : order.error()));
    BOOST_TEST(order->seq == h.step.seq);
    BOOST_TEST(order->token == h.wipe_token);

    m::wipe_report report;
    report.drives.push_back({.serial = "NV-1",
                             .key_destroyed = true,
                             .method = m::sanitize_method::crypto_erase,
                             .sanitized = true,
                             .detail = "sanitize completed"});
    report.tpm_cleared = true;
    int calls = 0;
    std::vector<std::chrono::seconds> slept;
    const init::sender send = [&](std::string_view url,
                                  const https::request& r) -> t2::decoded<https::response> {
        BOOST_TEST(url == "https://bn-1.lan:8471/v1/wipe");
        if (++calls == 1) {
            return t2::failed("cannot connect");
        }
        const auto a = m::accept_wipe(registry, r.body, "bn-1", ++now);
        return https::response{static_cast<int>(a.status), m::encode_checks_answer(a)};
    };
    const auto posted =
        wipe::post_wipe(*order, report, send, [&](std::chrono::seconds s) { slept.push_back(s); });
    BOOST_TEST(posted.accepted, posted.detail);
    BOOST_TEST(posted.attempts == 2);
    BOOST_TEST((slept == std::vector<std::chrono::seconds>{std::chrono::seconds(2)}));
    BOOST_TEST_REQUIRE(
        registry.read([&](const m::registry_state_machine<>& sm) { h = *sm.host(id); }));
    BOOST_TEST(h.wipe_token.empty());
    BOOST_TEST_REQUIRE(h.wipe.has_value());
    BOOST_TEST(h.wipe->tpm_cleared);

    // A resend after a lost answer finds the step done and is answered as
    // done.
    calls = 1;
    slept.clear();
    const auto again =
        wipe::post_wipe(*order, report, send, [&](std::chrono::seconds s) { slept.push_back(s); });
    BOOST_TEST(again.accepted, again.detail);
    BOOST_TEST(again.attempts == 1);
    BOOST_TEST(slept.empty());
}

// A refusal is final: a 4xx is not sent again; a 5xx is, with backoff.
BOOST_AUTO_TEST_CASE(a_refused_report_is_not_sent_again) {
    wipe::wipe_order order{
        .host_id = 4, .seq = 9, .token = m::bytes(32, 1), .boot_url = "https://b"};
    std::deque<int> answers{503, 503, 403};
    std::vector<std::chrono::seconds> slept;
    const init::sender send = [&](std::string_view,
                                  const https::request&) -> t2::decoded<https::response> {
        const int s = answers.front();
        answers.pop_front();
        return https::response{s, R"({"Detail":"no"})"};
    };
    const auto posted = wipe::post_wipe(order, m::wipe_report{}, send,
                                        [&](std::chrono::seconds s) { slept.push_back(s); });
    BOOST_TEST(!posted.accepted);
    BOOST_TEST(posted.status == 403);
    BOOST_TEST(posted.attempts == 3);
    BOOST_TEST(slept.size() == 2U);
    BOOST_TEST(answers.empty());
}

BOOST_AUTO_TEST_CASE(a_file_without_a_wipe_is_no_wipe_order) {
    init::host_provisioning p;
    p.host_id = 4;
    BOOST_TEST(!wipe::wipe_order_of(p).ok());
    p.wipe_token = std::string(64, 'a');
    BOOST_TEST(!wipe::wipe_order_of(p).ok());
    p.wipe_step = 9;
    BOOST_TEST(wipe::wipe_order_of(p).ok());
    p.wipe_token = "abc";
    BOOST_TEST(wipe::wipe_order_of(p).error() == "wipe_token is not 64 hex digits");
}

BOOST_AUTO_TEST_SUITE_END()

// ---- against swtpm -------------------------------------------------------------

BOOST_AUTO_TEST_SUITE(swtpm_suite, *boost::unit_test::disabled())

// TPM2_Clear under the empty lockout password: the owner hierarchy gets
// a new seed, so the attestation and TLS keys made from their unique
// values (task 7a) are not made again, while the EK, from the endorsement
// seed TPM2_Clear keeps, still names the machine.
BOOST_AUTO_TEST_CASE(clearing_the_tpm_retires_its_keys) {
    kythira::metal::testing::swtpm tpm;
    auto t = ht::retrying(tpm.transport());
    const t2::bytes unique(32, 0x42);
    auto before = ht::load_enrollment_keys(t, unique, unique);
    BOOST_TEST_REQUIRE(before.ok(), (before.ok() ? "" : before.error()));
    ht::unload(t, *before);
    auto cleared = wipe::clear_tpm(t);
    BOOST_TEST_REQUIRE(cleared.ok(), (cleared.ok() ? "" : cleared.error()));
    auto after = ht::load_enrollment_keys(t, unique, unique);
    BOOST_TEST_REQUIRE(after.ok(), (after.ok() ? "" : after.error()));
    BOOST_TEST(after->ak.public_area.marshaled != before->ak.public_area.marshaled);
    BOOST_TEST(after->tls.public_area.marshaled != before->tls.public_area.marshaled);
    BOOST_TEST(m::ek_hash(after->ek.public_area) == m::ek_hash(before->ek.public_area));
    ht::unload(t, *after);
}

BOOST_AUTO_TEST_SUITE_END()
