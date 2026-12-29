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
// A service VM image (task 7c-2) is marked by /etc/kythira/service-vm,
// which names its service. It reads its host's provisioning from the
// initrd hull passes (/kythira/host-provisioning): antikythera's binary
// AKPV frame, version 3 with the host's service VM layout, exactly as
// hull-init measured it into the host's PCR 15 (AK hull task 12). It does
// not measure it again (a VM cannot extend the host's PCRs through hull's
// TPM proxy). The boot node it enrolls through is the image's own
// `kythira.boot_url=` command-line word, since hull passes no command
// line. It enrolls as that service VM of the host once the host has,
// readies its drives and runs the service, and while the service runs it
// writes one byte every 5 s to hull on vsock port 2051, without which
// hull fences it (or to the command line's `kythira.heartbeat=`, which
// the QEMU check's image names, having no vsock). It posts no
// self-checks: the host's are the host's. Given metal's text file in
// place of a frame, it takes the host from that.
//
// As PID 1 it mounts /proc, /sys and /dev, reads the provisioning file
// (/.extra/credentials/provisioning.cred, from systemd-stub), does that,
// and powers the machine off. The kernel has already brought the network
// up (`ip=dhcp` on the UKI's command line). Run as any other process, for
// tests, the flags below point it elsewhere and it exits instead:
//
//   kythira-metal-image [--root DIR] [--provisioning FILE] [--ca FILE]
//                       [--tpm DEVICE|tcp:HOST:PORT|none] [--state DIR]
//                       [--service PATH] [--dev DIR] [--provider SO]
//                       [--data DIR] [--mkfs PATH] [--enroll-only] [--measured]
//                       [--boot-url URL] [--heartbeat vsock:CID:PORT|tcp:HOST:PORT|none]
//
// `--tpm tcp:HOST:PORT` is swtpm's raw command port, `--enroll-only`
// stops a role image once it has enrolled and written its state, before
// the checks and the service, `--measured` leaves PCR 15 as it is (an
// antikythera host's hull-init already measured its frame there), and
// `--boot-url` sends to the boot node
// there instead of at the file's `boot_url` (or the command line's), and
// `--heartbeat` sends a service VM's heartbeat elsewhere than the command
// line's or hull's vsock:2:2051: what a harness playing hull's host needs
// (services/metal/tests/tools/service_vm_boot_check.py).
//
// It exits (or powers off) 0 once the boot node accepted the report (the
// discovery or the wipe report), or the service ran and exited 0; 1
// otherwise.

#include <kythira/metal/image_init.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/image_data_drives.hpp>
#include <kythira/metal/image_heartbeat.hpp>
#include <kythira/metal/image_khold_vm.hpp>
#include <kythira/metal/image_wipe.hpp>

#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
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
    // As PID 1, the line goes to the kernel log as well, which reaches the
    // console synchronously. Under Cloud Hypervisor the service VM's tty
    // output never showed while the kernel's own lines did, and the image
    // has no other place to leave its reason before it powers off. /dev
    // is the image's devtmpfs, so lines before it is mounted go to the
    // console only.
    static int kmsg = -1;
    if (::getpid() != 1) {
        return;
    }
    if (kmsg < 0) {
        kmsg = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    }
    if (kmsg >= 0) {
        const std::string line = "kythira-metal-image: " + s + "\n";
        (void)::write(kmsg, line.data(), line.size());
    }
}

// What this init said can still sit in the console's tty buffer, and
// power-off drops it: a service VM under Cloud Hypervisor powered off
// without one line of why. Wait, at most two seconds so that a console
// that never drains cannot keep PID 1 from powering off, until the serial
// port has sent it.
void drain_console() {
    constexpr int steps = 200;  // of 10 ms
    for (int i = 0; i < steps; ++i) {
        int pending = 0;
        if (::ioctl(STDOUT_FILENO, TIOCOUTQ, &pending) != 0 || pending == 0) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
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
    std::string boot_url;
    /// A service VM's heartbeat to hull (antikythera proto/service_vm.hpp:
    /// host CID 2, port 2051, one byte per 5 s).
    /// Empty: the command line's `kythira.heartbeat=`, else hull's.
    std::string heartbeat;
    bool provisioning_given = false;
    bool enroll_only = false;
    /// PCR 15 already holds the host's provisioning (`--measured`, tests
    /// only): an antikythera host's hull-init measured its AKPV frame, and
    /// the QEMU check plays helm enrolling the host with that boot's PCRs.
    bool measured = false;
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
auto start_service(const options& o, const init::host_provisioning& p, bool heartbeat = false)
    -> int;
auto run_service(const std::vector<std::string>& argv,
                 const std::vector<std::pair<std::string, std::string>>& env, const options& o,
                 bool heartbeat) -> int;
auto run_wipe(const options& o, const m::host_tpm::transport& tpm, const init::host_provisioning& p)
    -> int;
auto run_service_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file,
                    const std::string& service) -> int;
auto run_khold_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file)
    -> int;

/// A role image's provisioning file, its boot node reached at
/// `--boot-url` when the harness gives one (the file is measured as
/// served; only where the requests go changes).
auto host_file(const options& o, const std::string& file)
    -> m::tpm2::decoded<init::host_provisioning> {
    auto p = init::parse_host_provisioning(file);
    if (!p || o.boot_url.empty()) {
        return p;
    }
    auto out = *p;
    out.boot_url = o.boot_url;
    return out;
}

auto slurp(const std::filesystem::path& p) -> std::optional<std::string> {
    std::ifstream f(p, std::ios::binary);
    if (!f) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>(f), {}};
}

auto print_pcr(const m::host_tpm::transport& tpm, std::uint32_t pcr) -> void {
    if (auto v = m::host_tpm::read_pcr(tpm, pcr); v.ok()) {
        say("PCR " + std::to_string(pcr) + " sha256 " + hex(*v));
    } else {
        say("cannot read PCR " + std::to_string(pcr) + ": " + v.error());
    }
}

auto run(options o) -> int {
    // A service VM image says so in its root, and its host's file is where
    // hull put it (task 7c-2).
    std::string service_vm;
    if (auto marker =
            slurp(std::filesystem::path(o.root) / std::string(init::service_vm_marker).substr(1))) {
        auto service = init::parse_service_vm_marker(*marker);
        if (!service.ok()) {
            say(service.error());
            return 1;
        }
        service_vm = *service;
        if (!o.provisioning_given) {
            o.provisioning = (std::filesystem::path(o.root) /
                              std::string(init::service_vm_provisioning).substr(1))
                                 .string();
        }
    }
    const auto read = slurp(o.provisioning);
    if (!read) {
        say("no provisioning file at " + o.provisioning);
        return 1;
    }
    const std::string& file = *read;

    // The TPM first: PCR 15 takes the file before anything reads it.
    std::optional<m::host_tpm::device> tpm_device;
    std::optional<m::tpm_key::channel> tpm_channel;
    m::host_tpm::transport tpm;
    if (o.tpm.starts_with("tcp:")) {
        tpm_channel.emplace(o.tpm);
        tpm = tpm_channel->as_transport();
    } else if (o.tpm != "none" && std::filesystem::exists(o.tpm)) {
        tpm_device.emplace(o.tpm);
        if (!tpm_device->ok()) {
            say(tpm_device->error());
            return 1;
        }
        tpm = tpm_device->as_transport();
    }
    if (service_vm == m::khold_vm::service) {
        // No virtual TPM: its certificate comes through helm (task 32).
        return run_khold_vm(o, tpm, file);
    }
    if (!service_vm.empty()) {
        if (!tpm) {
            say("a service VM needs its virtual TPM to enroll");
            return 1;
        }
        // What the host's boot left, which this VM's quote covers: its
        // image, the slot's extra files (this image among them) and its
        // provisioning file.
        for (const auto pcr : {m::image_pcr, m::extra_files_pcr, m::provisioning_pcr}) {
            print_pcr(tpm, pcr);
        }
        return run_service_vm(o, tpm, file, service_vm);
    }
    if (tpm && o.measured) {
        print_pcr(tpm, m::image_pcr);
        print_pcr(tpm, m::provisioning_pcr);
        say("PCR 15 already holds the host's provisioning (--measured): not extended");
    } else if (tpm) {
        print_pcr(tpm, m::image_pcr);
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
/// The image's service.env (none: no settings), or nothing after saying
/// why it is refused.
auto image_settings(const options& o)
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
    return image;
}

auto service_settings(const options& o, const init::host_provisioning& p)
    -> std::optional<std::vector<std::pair<std::string, std::string>>> {
    namespace dd = m::image_drives;
    auto image = image_settings(o);
    if (!image) {
        return std::nullopt;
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
    return dd::merge_environment(*image, host);
}

auto run_host(const options& o, const m::host_tpm::transport& tpm, const std::string& file) -> int {
    auto p = host_file(o, file);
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
    if (o.enroll_only) {
        say("enrolled only (--enroll-only): no checks, no service");
        return 0;
    }
    if (!run_checks(o, tpm, *p, *e)) {
        return 1;
    }
    return start_service(o, *p);
}

/// Readies the drives and runs the image's service until it exits: its
/// exit status (0 when the image has none).
auto start_service(const options& o, const init::host_provisioning& p, bool heartbeat) -> int {
    if (!std::filesystem::exists(o.service)) {
        say("no service at " + o.service + "; nothing to run");
        return 0;
    }
    auto env = service_settings(o, p);
    if (!env) {
        return 1;
    }
    return run_service({o.service}, *env, o, heartbeat);
}

/// Runs `argv` with `env` added until it exits, reaping orphans as PID 1
/// must, and beating to hull meanwhile when `heartbeat`: its exit status.
auto run_service(const std::vector<std::string>& argv,
                 const std::vector<std::pair<std::string, std::string>>& env, const options& o,
                 bool heartbeat) -> int {
    say("starting " + argv.front());
    std::vector<char*> args;
    for (const auto& a : argv) {
        args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    const pid_t child = ::fork();
    if (child == 0) {
        for (const auto& [name, value] : env) {
            ::setenv(name.c_str(), value.c_str(), 1);
        }
        ::execv(args[0], args.data());
        say(std::string("cannot run the service: ") + std::strerror(errno));
        ::_exit(127);
    }
    if (child < 0) {
        say(std::string("cannot start the service: ") + std::strerror(errno));
        return 1;
    }
    int status = 0;
    // As PID 1 every orphan is ours to reap; the service is the one that
    // ends the boot. A service VM beats to hull while its service runs: a
    // VM whose node died stops beating, and hull fences it.
    std::optional<m::heartbeat::beater> beat;
    auto to = o.heartbeat;
    if (heartbeat && to.empty()) {
        to = init::cmdline_value(slurp(std::filesystem::path(o.root) / "proc/cmdline").value_or(""),
                                 init::heartbeat_word);
    }
    if (to.empty()) {
        to = "vsock:" + std::to_string(m::heartbeat::host_cid) + ":" +
             std::to_string(m::heartbeat::port);
    }
    if (heartbeat && to != "none") {
        auto ep = m::heartbeat::parse_endpoint(to);
        if (!ep.ok()) {
            say("heartbeat: " + ep.error());
        } else {
            beat.emplace(*ep);
            say("heartbeat to " + to + " every " + std::to_string(m::heartbeat::interval.count()) +
                " ms");
        }
    }
    auto next = std::chrono::steady_clock::now();
    for (;;) {
        const pid_t done = ::waitpid(-1, &status, beat ? WNOHANG : 0);
        if (done == child || (done < 0 && errno != EINTR)) {
            break;
        }
        if (beat && done == 0) {
            if (std::chrono::steady_clock::now() >= next) {
                if (auto e = beat->beat(); !e.empty()) {
                    say("heartbeat: " + e);
                }
                next += m::heartbeat::interval;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    say("the service exited " + std::to_string(code));
    return code;
}

/// A service VM's host: from hull's frame, the boot node the image's
/// command line (or `--boot-url`) names; or metal's text file, as the
/// QEMU check hands it.
auto service_vm_host(const options& o, const std::string& file)
    -> m::tpm2::decoded<init::host_provisioning> {
    if (!init::is_akpv_frame(file)) {
        return host_file(o, file);
    }
    auto frame = init::decode_akpv_frame(file);
    if (!frame.ok()) {
        return m::tpm2::failed(frame.error());
    }
    auto url = o.boot_url;
    if (url.empty()) {
        url = init::boot_url_from_cmdline(
            slurp(std::filesystem::path(o.root) / "proc/cmdline").value_or(""));
    }
    return init::service_vm_host_from_frame(*frame, url);
}

auto run_service_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file,
                    const std::string& service) -> int {
    auto p = service_vm_host(o, file);
    if (!p) {
        say("the host's provisioning: " + p.error());
        return 1;
    }
    if (!p->wipe_token.empty()) {
        say("the host is being wiped; its service VMs do not run");
        return 1;
    }
    auto line = init::service_vm_line(*p, service);
    if (!line.ok()) {
        say(line.error());
        return 1;
    }
    say("service VM " + service + " of host " + std::to_string(p->host_id) + " (" + *line +
        ") enrolling through " + p->boot_node + " at " + p->boot_url);
    // The host enrolls first in each boot and hull starts this VM after:
    // a begin refused with 409 while the host's enrollment lands is
    // retried, as any 409.
    // hull's frame goes with the finish, so the data layer sees the layout
    // hull runs (task 16); metal's own text file, which only the QEMU
    // check hands a VM, does not.
    const std::string_view frame = init::is_akpv_frame(file) ? std::string_view(file) : "";
    auto e = init::enroll_host(m::host_tpm::retrying(tpm), *p, send_with(o), pause_for,
                               init::enrollment_attempts, service, frame);
    if (!e.ok()) {
        say(e.error());
        return 1;
    }
    say("enrolled as " + m::service_common_name(p->host_id, service) + ": certificate until " +
        e->not_after);
    const std::filesystem::path dir = o.state;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    for (const auto& f : init::state_files(*e, file, {.module = o.provider, .tpm = o.tpm})) {
        if (!write_file(dir / f.name, f.text, f.mode)) {
            say("cannot write " + f.name + " under " + o.state);
            return 1;
        }
    }
    if (o.enroll_only) {
        say("enrolled only (--enroll-only): no service");
        return 0;
    }
    // The drives and node settings are the service's, as on a host of
    // that role; the identity is the host's (Requirement 17.6).
    auto as_service = *p;
    as_service.role = service;
    return start_service(o, as_service, true);
}

/// Every address of every interface that is up, numeric.
auto interface_addresses() -> std::vector<m::khold_vm::interface_address> {
    std::vector<m::khold_vm::interface_address> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) {
        return out;
    }
    for (const ifaddrs* i = list; i != nullptr; i = i->ifa_next) {
        if (i->ifa_addr == nullptr || (i->ifa_flags & IFF_UP) == 0 ||
            (i->ifa_addr->sa_family != AF_INET && i->ifa_addr->sa_family != AF_INET6)) {
            continue;
        }
        const bool v6 = i->ifa_addr->sa_family == AF_INET6;
        std::array<char, NI_MAXHOST> host{};
        if (::getnameinfo(i->ifa_addr, v6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in), host.data(),
                          host.size(), nullptr, 0, NI_NUMERICHOST) != 0) {
            continue;
        }
        std::string a = host.data();
        if (const auto pct = a.find('%'); pct != std::string::npos) {
            a.resize(pct);  // a link-local's zone
        }
        out.push_back({.name = i->ifa_name,
                       .address = a,
                       .ipv6 = v6,
                       .loopback = (i->ifa_flags & IFF_LOOPBACK) != 0});
    }
    ::freeifaddrs(list);
    return out;
}

/// A khold service VM (khold task 32, image_khold_vm.hpp): the host from
/// hull's frame, the drives readied, then antikythera's ak-khold, which
/// gets the node's certificate through helm and beats hull itself, with
/// the image's khold_node under it.
auto run_khold_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file)
    -> int {
    namespace kv = m::khold_vm;
    namespace dd = m::image_drives;
    if (tpm) {
        // hull gives a khold VM none; a harness may. Nothing is extended.
        for (const auto pcr : {m::image_pcr, m::extra_files_pcr, m::provisioning_pcr}) {
            print_pcr(tpm, pcr);
        }
    }
    m::tpm2::decoded<init::host_provisioning> p = m::tpm2::failed("no frame");
    if (init::is_akpv_frame(file)) {
        auto frame = init::decode_akpv_frame(file);
        if (!frame.ok()) {
            say("the host's provisioning: " + frame.error());
            return 1;
        }
        p = init::service_vm_host_from_frame(*frame, "", false);
    } else {
        p = host_file(o, file);
    }
    if (!p) {
        say("the host's provisioning: " + p.error());
        return 1;
    }
    if (!p->wipe_token.empty()) {
        say("the host is being wiped; its service VMs do not run");
        return 1;
    }
    auto line = init::service_vm_line(*p, kv::service);
    if (!line.ok()) {
        say(line.error());
        return 1;
    }
    auto image = image_settings(o);
    if (!image) {
        return 1;
    }
    auto settings = kv::parse_settings(*image);
    if (!settings.ok()) {
        say(settings.error());
        return 1;
    }
    say("service VM khold of host " + std::to_string(p->host_id) + " (" + *line + ")");
    auto address = kv::storage_address(interface_addresses(), settings->link_if);
    if (!address.ok()) {
        say(address.error());
        return 1;
    }
    auto as_service = *p;
    as_service.role = std::string(kv::service);
    auto mounts = ready_drives(o, as_service);
    if (!mounts) {
        return 1;
    }
    if (mounts->empty()) {
        // ak-khold keeps replicas on drives only; hull passed it none.
        say("no data drives: hull passed the VM none");
        return 1;
    }
    std::vector<std::string> dirs;
    for (const auto& mnt : *mounts) {
        dirs.push_back(mnt.string());
    }
    const auto run = kv::command(*settings, {.host_id = p->host_id,
                                             .address = *address,
                                             .state_dir = o.state,
                                             .mounts = dirs,
                                             .node = o.service});
    std::error_code ec;
    for (const auto* sub : {"khold/layouts", "khold/reports", "data"}) {
        std::filesystem::create_directories(std::filesystem::path(o.state) / sub, ec);
    }
    auto host = dd::role_environment(
        {.host_id = p->host_id, .role = as_service.role, .state_dir = o.state, .mounts = *mounts});
    for (const auto& v : run.env) {
        host.push_back(v);
    }
    const auto env = kv::without_init_settings(dd::merge_environment(*image, host));
    say("storage address " + *address + ", " + std::to_string(dirs.size()) + " drives; " +
        "ak-khold enrolls through helm on " + settings->sideband);
    // ak-khold beats hull while its node runs; the init does not.
    return run_service(run.argv, env, o, false);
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
        if (i + 1 < argc &&
            (a == "--root" || a == "--provisioning" || a == "--ca" || a == "--tpm" ||
             a == "--state" || a == "--service" || a == "--dev" || a == "--provider" ||
             a == "--data" || a == "--mkfs" || a == "--boot-url" || a == "--heartbeat")) {
            std::string& slot = a == "--root"           ? o.root
                                : a == "--provisioning" ? o.provisioning
                                : a == "--ca"           ? o.ca
                                : a == "--tpm"          ? o.tpm
                                : a == "--state"        ? o.state
                                : a == "--service"      ? o.service
                                : a == "--provider"     ? o.provider
                                : a == "--data"         ? o.data
                                : a == "--mkfs"         ? o.mkfs
                                : a == "--boot-url"     ? o.boot_url
                                : a == "--heartbeat"    ? o.heartbeat
                                                        : o.dev;
            slot = argv[++i];
            o.provisioning_given = o.provisioning_given || a == "--provisioning";
        } else if (a == "--enroll-only" && ::getpid() != 1) {
            o.enroll_only = true;
        } else if (a == "--measured" && ::getpid() != 1) {
            o.measured = true;
        } else if (::getpid() != 1) {
            std::fprintf(
                stderr,
                "usage: kythira-metal-image [--root DIR] [--provisioning FILE] "
                "[--ca FILE] [--tpm DEVICE|tcp:HOST:PORT|none] [--state DIR] [--service PATH] "
                "[--dev DIR] [--provider SO] [--data DIR] [--mkfs PATH] [--enroll-only] "
                "[--measured] [--boot-url URL] [--heartbeat vsock:CID:PORT|tcp:HOST:PORT|none]\n");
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
    drain_console();
    ::reboot(RB_POWER_OFF);
    // reboot() returns only on failure; PID 1 must not exit.
    for (;;) {
        ::pause();
    }
}
