// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira-metal-image: /init of the Kythira boot images
// (.kiro/specs/metal-host-lifecycle/ task 6b; image_init.hpp has the
// steps). Today it runs the discovery image; the host image (task 7) and
// the wipe image (task 12c) add theirs, chosen by the provisioning file's
// header.
//
// As PID 1 it mounts /proc, /sys and /dev, reads the provisioning file
// (/.extra/credentials/provisioning.cred, from systemd-stub), reports
// and powers the machine off. The kernel has already brought the network
// up (`ip=dhcp` on the UKI's command line). Run as any other process, for
// tests, the flags below point it elsewhere and it exits instead:
//
//   kythira-metal-image [--root DIR] [--provisioning FILE] [--ca FILE]
//                       [--tpm DEVICE|none]
//
// It exits (or powers off) 0 once the boot node accepted the report, 1
// otherwise.

#include <kythira/metal/image_init.hpp>

#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

namespace m = kythira::metal;
namespace init = kythira::metal::image_init;

namespace {

void say(const std::string& s) {
    std::fprintf(stdout, "kythira-metal-image: %s\n", s.c_str());
    std::fflush(stdout);
}

auto hex(const m::tpm2::bytes& b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto v : b) {
        out += digits[v >> 4U];
        out += digits[v & 0xFU];
    }
    return out;
}

void mount_one(const char* type, const char* where) {
    ::mkdir(where, 0755);
    if (::mount(type, where, type, MS_NOSUID | MS_NOEXEC, nullptr) != 0 && errno != EBUSY) {
        say(std::string("cannot mount ") + where + ": " + std::strerror(errno));
    }
}

struct options {
    std::string root = "/";
    std::string provisioning = "/.extra/credentials/provisioning.cred";
    std::string ca = "/etc/kythira/boot-ca.pem";
    std::string tpm = "/dev/tpmrm0";
};

auto run(const options& o) -> int {
    std::ifstream f(o.provisioning, std::ios::binary);
    if (!f) {
        say("no provisioning file at " + o.provisioning);
        return 1;
    }
    const std::string file{std::istreambuf_iterator<char>(f), {}};

    // The TPM first: PCR 15 takes the file before anything reads it.
    std::optional<m::host_tpm::device> tpm_device;
    m::host_tpm::transport tpm;
    if (o.tpm != "none" && std::filesystem::exists(o.tpm)) {
        tpm_device.emplace(o.tpm);
        if (!tpm_device->ok()) {
            say(tpm_device->error());
            return 1;
        }
        tpm = tpm_device->as_transport();
        if (auto pcr11 = m::host_tpm::read_pcr(tpm, m::image_pcr); pcr11.ok()) {
            say("PCR 11 sha256 " + hex(*pcr11));
        } else {
            say("cannot read PCR 11: " + pcr11.error());
        }
        auto measured = init::measure_provisioning(tpm, file);
        if (!measured.ok()) {
            // A file the TPM did not take is one nothing can vouch for.
            say("cannot measure the provisioning file: " + measured.error());
            return 1;
        }
        say("provisioning file sha256 " + hex(*measured) + " extended into PCR 15");
    } else {
        say("no TPM: reporting without an endorsement key");
    }

    auto p = init::parse_discovery_provisioning(file);
    if (!p) {
        say(p.error());
        return 1;
    }
    m::tpm2::bytes ek_hash;
    if (tpm) {
        auto ek = m::host_tpm::endorsement_key(tpm);
        if (!ek.ok()) {
            say("cannot read the endorsement key: " + ek.error());
            return 1;
        }
        ek_hash = m::ek_hash(*ek);
        say("endorsement key sha256 " + hex(ek_hash));
    }
    auto report = init::discovery_report_for(m::inventory::read(o.root), p->mac, ek_hash);
    say("reporting " + std::to_string(report.nics.size()) + " NICs, " +
        std::to_string(report.drives.size()) + " drives, serial \"" + report.serial + "\" to " +
        p->boot_node + " at " + p->boot_url);
    const m::image_https::tls_options tls{.ca_file = o.ca};
    const auto outcome = init::post_discovery(
        report, p->boot_url,
        [&](std::string_view url, const m::image_https::request& r) {
            return m::image_https::send(url, r, tls);
        },
        [](std::chrono::seconds s) { std::this_thread::sleep_for(s); });
    if (outcome.accepted) {
        say("discovery accepted (HTTP " + std::to_string(outcome.status) + ")");
        return 0;
    }
    say("discovery not accepted after " + std::to_string(outcome.attempts) + " attempts: " +
        (outcome.status != 0 ? "HTTP " + std::to_string(outcome.status) + " " : "") +
        outcome.detail);
    return 1;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    // A boot node that drops the connection fails one attempt; it must
    // not end the process.
    ::signal(SIGPIPE, SIG_IGN);
    options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (i + 1 < argc &&
            (a == "--root" || a == "--provisioning" || a == "--ca" || a == "--tpm")) {
            std::string& slot = a == "--root"           ? o.root
                                : a == "--provisioning" ? o.provisioning
                                : a == "--ca"           ? o.ca
                                                        : o.tpm;
            slot = argv[++i];
        } else if (::getpid() != 1) {
            std::fprintf(stderr,
                         "usage: kythira-metal-image [--root DIR] [--provisioning FILE] "
                         "[--ca FILE] [--tpm DEVICE|none]\n");
            return 2;
        }
    }
    if (::getpid() != 1) {
        return run(o);
    }
    // PID 1 of the image. The kernel passes init whatever follows `--` on
    // its command line; the image's is fixed, so nothing is expected.
    mount_one("proc", "/proc");
    mount_one("sysfs", "/sys");
    ::mkdir("/dev", 0755);
    if (::mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, nullptr) != 0 && errno != EBUSY) {
        say(std::string("cannot mount /dev: ") + std::strerror(errno));
    }
    const int rc = run(o);
    say(rc == 0 ? "powering off" : "powering off; the next netboot tries again");
    ::sync();
    ::reboot(RB_POWER_OFF);
    // reboot() returns only on failure; PID 1 must not exit.
    for (;;) {
        ::pause();
    }
}
