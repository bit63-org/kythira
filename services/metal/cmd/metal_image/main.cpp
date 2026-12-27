// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira-metal-image: /init of the Kythira boot images
// (.kiro/specs/metal-host-lifecycle/ tasks 6b and 7a; image_init.hpp has
// the steps). The provisioning file's header picks what it does:
//
// - the discovery image's (`kythira-metal-discovery 1`): report the
//   machine to its boot node;
// - a role image's (`kythira-metal-provisioning 1`): enroll with the
//   machine's TPM, write the certificate and the values that make its
//   keys again under the state directory, then run the image's service
//   (`--service`) until it exits, its TLS key the TPM's through the key
//   provider (`--provider`, task 7b-2a; image_init.hpp `state_files`);
// - a wipe boot's (the same header, with `wipe_token`): sanitize every
//   drive, clear the TPM and report to the boot node (image_wipe.hpp).
//
// As PID 1 it mounts /proc, /sys and /dev, reads the provisioning file
// (/.extra/credentials/provisioning.cred, from systemd-stub), does that,
// and powers the machine off. The kernel has already brought the network
// up (`ip=dhcp` on the UKI's command line). Run as any other process, for
// tests, the flags below point it elsewhere and it exits instead:
//
//   kythira-metal-image [--root DIR] [--provisioning FILE] [--ca FILE]
//                       [--tpm DEVICE|none] [--state DIR] [--service PATH]
//                       [--dev DIR] [--provider SO] [--data DIR] [--mkfs PATH]
//
// It exits (or powers off) 0 once the boot node accepted the report (the
// discovery or the wipe report), or the service ran and exited 0; 1
// otherwise.

#include <kythira/metal/image_init.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/image_data_drives.hpp>
#include <kythira/metal/image_wipe.hpp>

#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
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
#include <utility>
#include <vector>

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
    std::string state = "/run/kythira";
    std::string service = "/usr/libexec/kythira/service";
    std::string dev = "/dev";
    std::string provider = std::string(m::tpm_key::module_path);
    std::string data = std::string(m::image_drives::mount_base);
    std::string mkfs = std::string(m::image_drives::mkfs_path);
};

auto send_with(const options& o) -> init::sender {
    const m::image_https::tls_options tls{.ca_file = o.ca};
    return [tls](std::string_view url, const m::image_https::request& r) {
        return m::image_https::send(url, r, tls);
    };
}

void pause_for(std::chrono::seconds s) {
    std::this_thread::sleep_for(s);
}

auto write_file(const std::filesystem::path& p, std::string_view text, mode_t mode) -> bool {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    f.close();
    return f.good() && ::chmod(p.c_str(), mode) == 0;
}

auto run_discovery(const options& o, const m::host_tpm::transport& tpm, const std::string& file)
    -> int;
auto run_host(const options& o, const m::host_tpm::transport& tpm, const std::string& file) -> int;
auto run_wipe(const options& o, const m::host_tpm::transport& tpm, const init::host_provisioning& p)
    -> int;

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

    switch (init::provisioning_kind_of(file)) {
        case init::provisioning_kind::discovery:
            return run_discovery(o, tpm, file);
        case init::provisioning_kind::host:
            return run_host(o, tpm, file);
        case init::provisioning_kind::unknown:
            break;
    }
    say("the provisioning file is neither a discovery nor a role image's");
    return 1;
}

auto run_discovery(const options& o, const m::host_tpm::transport& tpm, const std::string& file)
    -> int {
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
    const auto outcome = init::post_discovery(report, p->boot_url, send_with(o), pause_for);
    if (outcome.accepted) {
        say("discovery accepted (HTTP " + std::to_string(outcome.status) + ")");
        return 0;
    }
    say("discovery not accepted after " + std::to_string(outcome.attempts) + " attempts: " +
        (outcome.status != 0 ? "HTTP " + std::to_string(outcome.status) + " " : "") +
        outcome.detail);
    return 1;
}

/// The self-checks (task 7b-1): measured, signed with the TLS key made
/// again from its unique value, and posted until the data layer takes
/// them. A host whose checks are not taken does not start its service.
auto run_checks(const options& o, const m::host_tpm::transport& tpm,
                const init::host_provisioning& p, const init::enrolled& e) -> bool {
    namespace checks = m::image_checks;
    const auto t = m::host_tpm::retrying(tpm);
    auto keys = m::host_tpm::load_enrollment_keys(t, e.ak_unique, e.tls_unique);
    if (!keys.ok()) {
        say("cannot make the TLS key again: " + keys.error());
        return false;
    }
    const auto report = checks::measure(o.root, m::image_wipe::device_access(o.dev));
    say("self-checks: " + std::to_string(report.memory_bytes >> 20U) + " MiB, " +
        std::to_string(report.cpus) + " CPUs, " + std::to_string(report.drives.size()) +
        " drives, " + std::to_string(report.links.size()) + " links, IOMMU " +
        (report.iommu ? "on" : "off") + ", Secure Boot " + (report.secure_boot ? "on" : "off"));
    const auto outcome = checks::post_checks(p.host_id, report, e.certificate_pem,
                                             checks::tpm_signer(t, keys->tls.handle), p.boot_url,
                                             send_with(o), pause_for);
    m::host_tpm::unload(t, *keys);
    if (outcome.accepted) {
        say("self-checks taken: " + outcome.detail);
        return true;
    }
    say("self-checks not taken after " + std::to_string(outcome.attempts) + " attempts: " +
        (outcome.status != 0 ? "HTTP " + std::to_string(outcome.status) + " " : "") +
        outcome.detail);
    return false;
}

/// Runs `arguments` (a path, then its arguments) and waits for it: its
/// exit status, or why it did not run. No shell.
auto run_program(const std::vector<std::string>& arguments) -> m::tpm2::decoded<int> {
    std::vector<char*> argv;
    for (const auto& a : arguments) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execv(argv[0], argv.data());
        ::_exit(127);
    }
    if (pid < 0) {
        return m::tpm2::decoded<int>::fail(std::string("fork: ") + std::strerror(errno));
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return m::tpm2::decoded<int>::fail(std::string("waitpid: ") + std::strerror(errno));
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

/// The data drives of a storage role, formatted where blank and mounted
/// (task 7b-2b, image_data_drives.hpp): their mount points, or none
/// after saying why.
auto ready_drives(const options& o, const init::host_provisioning& p)
    -> std::optional<std::vector<std::filesystem::path>> {
    namespace dd = m::image_drives;
    std::vector<std::filesystem::path> mounts;
    if (p.role != "khold" && p.role != "s3_storage") {
        return mounts;
    }
    const auto plan = dd::plan(m::inventory::block_drives(o.root), o.dev, o.data);
    const dd::operations ops{
        .read_magic = dd::read_device_magic,
        .run =
            [&o](const std::vector<std::string>& args) {
                auto with = args;
                with.front() = o.mkfs;
                return run_program(with);
            },
        .mount =
            [](const std::filesystem::path& device, const std::filesystem::path& at) {
                std::error_code ec;
                std::filesystem::create_directories(at, ec);
                if (::mount(device.c_str(), at.c_str(), "ext4", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                            nullptr) != 0) {
                    return "cannot mount " + device.string() + " at " + at.string() + ": " +
                           std::strerror(errno);
                }
                return std::string();
            },
    };
    auto ready = dd::prepare(plan, ops);
    if (!ready.ok()) {
        say(ready.error());
        return std::nullopt;
    }
    for (const auto& r : *ready) {
        say("drive " + r.drive.serial + " (" + r.drive.name + ") " +
            (r.formatted ? "formatted and " : "") + "mounted at " + r.drive.mount.string());
        mounts.push_back(r.drive.mount);
    }
    return mounts;
}

/// Everything the service starts with: the image's service.env, then this
/// host's id, drives and TLS identity (its key in the TPM, task 7b-2a),
/// which win.
auto service_settings(const options& o, const init::host_provisioning& p)
    -> std::optional<std::vector<std::pair<std::string, std::string>>> {
    namespace dd = m::image_drives;
    std::vector<std::pair<std::string, std::string>> image;
    const auto env_file =
        std::filesystem::path(o.root) / std::string(dd::service_env_path).substr(1);
    if (std::ifstream f(env_file); f) {
        const std::string text{std::istreambuf_iterator<char>(f), {}};
        auto parsed = dd::parse_service_env(text);
        if (!parsed.ok()) {
            say(parsed.error());
            return std::nullopt;
        }
        image = std::move(parsed).value();
    }
    auto mounts = ready_drives(o, p);
    if (!mounts) {
        return std::nullopt;
    }
    auto host = dd::role_environment(
        {.host_id = p.host_id, .role = p.role, .state_dir = o.state, .mounts = *mounts});
    for (auto& v : init::service_environment(o.state, p.host_id)) {
        host.push_back(std::move(v));
    }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(o.state) / "data", ec);
    return dd::merge_environment(image, host);
}

auto run_host(const options& o, const m::host_tpm::transport& tpm, const std::string& file) -> int {
    auto p = init::parse_host_provisioning(file);
    if (!p) {
        say(p.error());
        return 1;
    }
    if (!p->wipe_token.empty()) {
        return run_wipe(o, tpm, *p);
    }
    if (!tpm) {
        // A role image enrolls with its TPM; a machine without one enrolls
        // through an operator's window (Requirement 6.3), not this image.
        say("a role image needs a TPM to enroll");
        return 1;
    }
    say("host " + std::to_string(p->host_id) + " (" + p->role + ") enrolling through " +
        p->boot_node + " at " + p->boot_url);
    auto e = init::enroll_host(m::host_tpm::retrying(tpm), *p, send_with(o), pause_for);
    if (!e.ok()) {
        say(e.error());
        return 1;
    }
    say("enrolled: certificate until " + e->not_after);
    const std::filesystem::path dir = o.state;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    for (const auto& f : init::state_files(*e, file, {.module = o.provider, .tpm = o.tpm})) {
        if (!write_file(dir / f.name, f.text, f.mode)) {
            say("cannot write " + f.name + " under " + o.state);
            return 1;
        }
    }
    if (!run_checks(o, tpm, *p, *e)) {
        return 1;
    }
    if (!std::filesystem::exists(o.service)) {
        say("no service at " + o.service + "; nothing to run");
        return 0;
    }
    auto env = service_settings(o, *p);
    if (!env) {
        return 1;
    }
    say("starting " + o.service);
    const pid_t child = ::fork();
    if (child == 0) {
        for (const auto& [name, value] : *env) {
            ::setenv(name.c_str(), value.c_str(), 1);
        }
        ::execl(o.service.c_str(), o.service.c_str(), static_cast<char*>(nullptr));
        say(std::string("cannot run the service: ") + std::strerror(errno));
        ::_exit(127);
    }
    if (child < 0) {
        say(std::string("cannot start the service: ") + std::strerror(errno));
        return 1;
    }
    int status = 0;
    // As PID 1 every orphan is ours to reap; the service is the one that
    // ends the boot.
    for (;;) {
        const pid_t done = ::waitpid(-1, &status, 0);
        if (done == child || (done < 0 && errno != EINTR)) {
            break;
        }
    }
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    say("the service exited " + std::to_string(code));
    return code;
}

auto run_wipe(const options& o, const m::host_tpm::transport& tpm, const init::host_provisioning& p)
    -> int {
    namespace wipe = m::image_wipe;
    auto order = wipe::wipe_order_of(p);
    if (!order.ok()) {
        say(order.error());
        return 1;
    }
    const auto drives = m::inventory::block_drives(o.root);
    say("host " + std::to_string(p.host_id) + ": wiping " + std::to_string(drives.size()) +
        " drives for step " + std::to_string(order->seq));
    m::wipe_report report;
    report.drives = wipe::wipe_drives(drives, wipe::device_access(o.dev), pause_for);
    for (const auto& d : report.drives) {
        say("drive " + d.serial + ": " + std::string(m::to_string(d.method)) +
            (d.sanitized ? ", sanitized" : ", NOT sanitized") + " (" + d.detail + ")");
    }
    // Last, as the design orders it: nothing sealed to the TPM survives.
    if (tpm) {
        if (auto c = wipe::clear_tpm(m::host_tpm::retrying(tpm)); c.ok()) {
            report.tpm_cleared = true;
            say("TPM cleared: the owner hierarchy has a new seed");
        } else {
            say("cannot clear the TPM: " + c.error());
        }
    } else {
        say("no TPM to clear");
    }
    const auto outcome = wipe::post_wipe(*order, report, send_with(o), pause_for);
    if (outcome.accepted) {
        say("wipe report accepted (HTTP " + std::to_string(outcome.status) + ")");
        return 0;
    }
    say("wipe report not accepted after " + std::to_string(outcome.attempts) + " attempts: " +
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
        if (i + 1 < argc && (a == "--root" || a == "--provisioning" || a == "--ca" ||
                             a == "--tpm" || a == "--state" || a == "--service" || a == "--dev" ||
                             a == "--provider" || a == "--data" || a == "--mkfs")) {
            std::string& slot = a == "--root"           ? o.root
                                : a == "--provisioning" ? o.provisioning
                                : a == "--ca"           ? o.ca
                                : a == "--tpm"          ? o.tpm
                                : a == "--state"        ? o.state
                                : a == "--service"      ? o.service
                                : a == "--provider"     ? o.provider
                                : a == "--data"         ? o.data
                                : a == "--mkfs"         ? o.mkfs
                                                        : o.dev;
            slot = argv[++i];
        } else if (::getpid() != 1) {
            std::fprintf(
                stderr,
                "usage: kythira-metal-image [--root DIR] [--provisioning FILE] "
                "[--ca FILE] [--tpm DEVICE|none] [--state DIR] [--service PATH] [--dev DIR] "
                "[--provider SO] [--data DIR] [--mkfs PATH]\n");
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
    // Read only: the self-checks read the SecureBoot variable, and nothing
    // here may change one.
    if (::mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs",
                MS_NOSUID | MS_NOEXEC | MS_NODEV | MS_RDONLY, nullptr) != 0 &&
        errno != EBUSY && errno != ENOENT) {
        say(std::string("cannot mount efivarfs: ") + std::strerror(errno));
    }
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
