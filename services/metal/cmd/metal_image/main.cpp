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
// A role image keeps its last-known-good copy (az-cold-start task 4,
// image_boot_cache.hpp): once it enrolled and its self-checks were taken
// it writes itself to the boot-cache partition of drive 0 (laid out when
// the drive is blank), and a boot from that copy (marked by the
// `boot-cache.cred` credential beside it) first asks the boot node
// whether it is still the right one: it boots on, rolls back to the
// previous copy, or moves the copy aside and reboots to the network. With
// no answer in 30 s it runs with the copy's last certificate and its keys
// unsealed from the TPM.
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
//                       [--boot-cache DIR|none] [--mkfat PATH]
//
// `--tpm tcp:HOST:PORT` is swtpm's raw command port, `--enroll-only`
// stops a role image once it has enrolled and written its state, before
// the checks and the service, `--measured` leaves PCR 15 as it is (an
// antikythera host's hull-init already measured its frame there),
// `--boot-url` sends to the boot node there instead of at the file's
// `boot_url` (or the command line's),
// `--boot-cache DIR` uses a directory as the mounted cache (`none`, the
// default outside PID 1: no cache; only PID 1 lays out and mounts drive
// 0), `--mkfat` names mkfs.fat, and
// `--heartbeat` sends a service VM's heartbeat elsewhere than the command
// line's or hull's vsock:2:2051: what a harness playing hull's host needs
// (services/metal/tests/tools/service_vm_boot_check.py).
//
// It exits (or powers off) 0 once the boot node accepted the report (the
// discovery or the wipe report), or the service ran and exited 0; 3 (as
// PID 1, reboots) when a cached copy must make way for a netboot or a
// rollback; 1 otherwise.

#include <kythira/metal/build_options.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/image_boot_cache.hpp>
#include <kythira/metal/image_checks.hpp>
#include <kythira/metal/image_data_drives.hpp>
#include <kythira/metal/image_heartbeat.hpp>
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
#include <kythira/metal/image_khold_vm.hpp>
#endif
#include <kythira/metal/image_wipe.hpp>

#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/fs.h>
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
#include <charconv>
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
namespace bc = kythira::metal::boot_cache;

namespace {

/// What `run` returns when the machine must boot again (a cached copy
/// that is not what its boot node serves): PID 1 reboots.
constexpr int reboot_code = 3;

/// What the build has, kept in the binary for images/uki/build.sh, which
/// builds a service VM image only from an init that can run one and says
/// so in its log (antikythera's cardless-host-option, Requirement 4.3).
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
[[gnu::used]] const char build_options_marker[] =
    "kythira-metal-image build: ANTIKYTHERA_CARDLESS_HOSTS=y";
#else
[[gnu::used]] const char build_options_marker[] =
    "kythira-metal-image build: ANTIKYTHERA_CARDLESS_HOSTS=n";
#endif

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
    std::string mkfat = std::string(bc::mkfat_path);
    /// The boot cache (az-cold-start task 4): empty for the partition on
    /// drive 0, mounted when there is one; `none` for no cache; any other
    /// value a directory used as the mounted cache (the tests').
    std::string boot_cache;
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
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
auto run_service_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file,
                    const std::string& service) -> int;
auto run_khold_vm(const options& o, const m::host_tpm::transport& tpm, const std::string& file)
    -> int;
#endif
auto run_program(const std::vector<std::string>& arguments) -> m::tpm2::decoded<int>;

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
#if !KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
        // Service VMs run only beside helm on a cardless host.
        say("a " + service_vm + " service VM image: " + std::string(m::cardless_hosts_off));
        return 1;
#endif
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
#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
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
#endif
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
// ---- the boot cache (az-cold-start task 4, image_boot_cache.hpp) ---------------------

/// Drive 0 (the data drive with the lowest serial) and its geometry.
struct first_drive {
    std::filesystem::path device;
    std::uint32_t sector_bytes = 512;
    std::uint64_t sectors = 0;
};

auto drive_zero(const options& o) -> std::optional<first_drive> {
    auto drives = m::inventory::block_drives(o.root);
    const auto plan = m::image_drives::plan(drives, o.dev, o.data);
    if (plan.empty()) {
        return std::nullopt;
    }
    first_drive d{.device = plan.front().device};
    const auto queue = std::filesystem::path(o.root) / "sys/block" / plan.front().name / "queue";
    if (auto t = slurp(queue / "logical_block_size")) {
        std::uint32_t v = 0;
        if (std::from_chars(t->data(), t->data() + t->size(), v).ec == std::errc() && v != 0) {
            d.sector_bytes = v;
        }
    }
    for (const auto& b : drives) {
        if (b.name == plan.front().name) {
            d.sectors = b.drive.bytes / d.sector_bytes;
        }
    }
    return d;
}

auto drive_kind(const first_drive& d) -> bc::drive_kind {
    std::ifstream f(d.device, std::ios::binary);
    std::string head(std::max<std::size_t>(bc::head_bytes(d.sector_bytes), 1082), '\0');
    f.read(head.data(), static_cast<std::streamsize>(head.size()));
    head.resize(static_cast<std::size_t>(std::max<std::streamsize>(f.gcount(), 0)));
    return bc::classify(
        m::tpm2::byte_view(reinterpret_cast<const std::uint8_t*>(head.data()), head.size()),
        d.sector_bytes);
}

auto wait_for(const std::filesystem::path& p) -> bool {
    for (int i = 0; i < 100 && !std::filesystem::exists(p); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return std::filesystem::exists(p);
}

auto mount_cache(const std::filesystem::path& device) -> std::optional<std::filesystem::path> {
    std::filesystem::path at(bc::mount_point);
    std::error_code ec;
    std::filesystem::create_directories(at, ec);
    if (!wait_for(device) || ::mount(device.c_str(), at.c_str(), "vfat",
                                     MS_NOSUID | MS_NODEV | MS_NOEXEC, "umask=077") != 0) {
        say("boot cache: cannot mount " + device.string() + ": " + std::strerror(errno));
        return std::nullopt;
    }
    return at;
}

/// Lays drive 0 out with the boot cache and formats the cache.
auto make_cache(const options& o, const first_drive& d) -> bool {
    auto ids = m::host_tpm::random_bytes(48);
    if (!ids.ok()) {
        say("boot cache: " + ids.error());
        return false;
    }
    bc::guid disk{};
    bc::guid cache{};
    bc::guid data{};
    std::copy_n(ids->begin(), 16, disk.begin());
    std::copy_n(ids->begin() + 16, 16, cache.begin());
    std::copy_n(ids->begin() + 32, 16, data.begin());
    auto layout = bc::gpt_layout(d.sectors, d.sector_bytes, disk, cache, data);
    if (!layout.ok()) {
        say("boot cache: drive 0: " + layout.error());
        return false;
    }
    const int fd = ::open(d.device.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        say("boot cache: cannot open " + d.device.string() + ": " + std::strerror(errno));
        return false;
    }
    const auto put = [fd](const m::tpm2::bytes& b, std::uint64_t at) {
        return ::pwrite(fd, b.data(), b.size(), static_cast<off_t>(at)) ==
               static_cast<ssize_t>(b.size());
    };
    const bool wrote = put(layout->head, 0) &&
                       put(layout->tail, layout->tail_sector * d.sector_bytes) && ::fsync(fd) == 0;
    // The kernel reads the new table now, so the partitions' nodes appear.
    const bool reread = wrote && ::ioctl(fd, BLKRRPART) == 0;
    ::close(fd);
    if (!wrote || !reread) {
        say("boot cache: cannot write the partition table of " + d.device.string() + ": " +
            std::strerror(errno));
        return false;
    }
    const auto part = bc::partition_device(d.device, 1);
    if (!wait_for(part)) {
        say("boot cache: " + part.string() + " did not appear");
        return false;
    }
    auto args = bc::mkfat_arguments(part);
    args.front() = o.mkfat;
    auto status = run_program(args);
    if (!status.ok() || *status != 0) {
        say("boot cache: mkfs.fat failed on " + part.string());
        return false;
    }
    say("boot cache: drive 0 (" + d.device.string() + ") laid out, cache " + part.string());
    return true;
}

/// The mounted boot cache, if this machine has one; with `create`, one
/// made on a blank drive 0 when the image can.
auto open_boot_cache(const options& o, bool create) -> std::optional<std::filesystem::path> {
    if (o.boot_cache == "none") {
        return std::nullopt;
    }
    if (!o.boot_cache.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(o.boot_cache, ec);
        return std::filesystem::path(o.boot_cache);
    }
    static std::optional<std::filesystem::path> mounted;
    if (mounted) {
        return mounted;
    }
    auto d = drive_zero(o);
    if (!d) {
        if (create) {
            say("boot cache: no data drive; this host netboots every time");
        }
        return std::nullopt;
    }
    switch (drive_kind(*d)) {
        case bc::drive_kind::boot_cache:
            mounted = mount_cache(bc::partition_device(d->device, 1));
            return mounted;
        case bc::drive_kind::whole_ext4:
        case bc::drive_kind::foreign:
            if (create) {
                say("boot cache: drive 0 holds a file system or partition table this image did "
                    "not make; no cache until its next wipe");
            }
            return std::nullopt;
        case bc::drive_kind::blank:
            break;
    }
    if (!create) {
        return std::nullopt;
    }
    const auto fs = slurp(std::filesystem::path(o.root) / "proc/filesystems").value_or("");
    if (!std::filesystem::exists(o.mkfat) || fs.find("\tvfat\n") == std::string::npos) {
        say("boot cache: this image cannot make one (no mkfs.fat or no vfat)");
        return std::nullopt;
    }
    if (!make_cache(o, *d)) {
        return std::nullopt;
    }
    mounted = mount_cache(bc::partition_device(d->device, 1));
    return mounted;
}

/// What the boot node says this host should be booting, asked for up to
/// `budget`; none when it did not answer in time (the boot layer is down).
/// A boot node that does not boot this host (404) answers `exit`.
auto ask_lkg(const options& o, const init::host_provisioning& p, std::chrono::seconds budget)
    -> std::optional<bc::answer> {
    const auto until = std::chrono::steady_clock::now() + budget;
    const m::image_https::tls_options tls{.ca_file = o.ca};
    const m::image_https::request get{.method = "GET", .content_type = {}, .body = {}};
    const auto url = p.boot_url + "/v1/lkg?host=" + std::to_string(p.host_id);
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::seconds>(
                              until - std::chrono::steady_clock::now())
                              .count();
        if (left <= 0) {
            return std::nullopt;
        }
        auto r = m::image_https::send(url, get, tls, static_cast<int>(std::min<long>(left, 10)));
        if (r && r->status == 200) {
            auto a = bc::parse_answer(r->body);
            if (a.ok()) {
                return std::move(a).value();
            }
            say("boot cache: " + a.error());
        } else if (r && r->status == 404) {
            return bc::answer{
                .action = "exit", .image = {}, .provisioning_sha256 = {}, .provisioning = {}};
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
}

/// Makes this boot the host's last-known-good copy (Requirement 4.3):
/// called once it enrolled with a quote and its self-checks were taken.
/// Never fails the boot: a host without a copy netboots next time.
void promote_lkg(const options& o, const m::host_tpm::transport& tpm,
                 const init::host_provisioning& p, const std::string& file,
                 const init::enrolled& e) {
    auto cache = open_boot_cache(o, true);
    if (!cache) {
        return;
    }
    auto a = ask_lkg(o, p, bc::answer_budget);
    if (!a || a->action != "role_image") {
        say("boot cache: the boot node names no image for this host now; not promoted");
        return;
    }
    if (a->provisioning_sha256 != bc::sha256(file)) {
        say("boot cache: the boot node serves another provisioning file now; not promoted");
        return;
    }
    bc::promotion pr{.lkg = {.host_id = p.host_id,
                             .image = a->image,
                             .provisioning = a->provisioning_sha256,
                             .not_after = e.not_after},
                     .certificate_pem = e.certificate_pem,
                     .chain_pem = e.chain_pem,
                     .sealed_public = {},
                     .sealed_private = {},
                     .provisioning = file,
                     .image = std::nullopt};
    const auto cur = bc::current(*cache);
    if (!cur || cur->image != a->image) {
        const m::image_https::tls_options tls{.ca_file = o.ca};
        const m::image_https::request get{.method = "GET", .content_type = {}, .body = {}};
        auto img = m::image_https::send(p.boot_url + "/v1/images/" + hex(a->image) + ".efi", get,
                                        tls, 120, m::image_https::max_image);
        if (!img || img->status != 200) {
            say("boot cache: cannot fetch the image: " +
                (img ? "HTTP " + std::to_string(img->status) : img.error()));
            return;
        }
        pr.image = img->body;
    }
    auto s = bc::seal(m::host_tpm::retrying(tpm), bc::join_uniques(e.ak_unique, e.tls_unique));
    if (!s.ok()) {
        say("boot cache: cannot seal the keys: " + s.error());
        return;
    }
    pr.sealed_public = s->public_blob;
    pr.sealed_private = s->private_blob;
    if (auto why = bc::promote(*cache, pr); !why.empty()) {
        say("boot cache: " + why);
        return;
    }
    ::sync();
    say("boot cache: image " + hex(a->image).substr(0, 16) + " is this host's last-known-good");
}

/// A boot from the cached copy whose boot node cannot be reached: the
/// keys and certificate of the copy's enrollment, if they unseal.
auto cached_enrollment(const m::host_tpm::transport& tpm, const std::filesystem::path& cache,
                       const bc::record& r) -> std::optional<init::enrolled> {
    auto s = bc::read_sealed(cache);
    if (!s) {
        say("boot cache: the copy has no sealed keys");
        return std::nullopt;
    }
    auto secret = bc::unseal(m::host_tpm::retrying(tpm), *s);
    if (!secret.ok()) {
        say("boot cache: the keys do not unseal (" + secret.error() + ")");
        return std::nullopt;
    }
    auto uniques = bc::split_uniques(*secret);
    auto cert = slurp(cache / bc::current_dir / "certificate.pem");
    auto chain = slurp(cache / bc::current_dir / "chain.pem");
    if (!uniques || !cert || !chain) {
        say("boot cache: the copy's certificate or keys are incomplete");
        return std::nullopt;
    }
    return init::enrolled{.certificate_pem = *cert,
                          .chain_pem = *chain,
                          .not_after = r.not_after,
                          .ak_unique = uniques->first,
                          .tls_unique = uniques->second,
                          .attempts = 0};
}

auto write_state(const options& o, const init::enrolled& e, const std::string& file) -> bool {
    const std::filesystem::path dir = o.state;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    for (const auto& f : init::state_files(e, file, {.module = o.provider, .tpm = o.tpm})) {
        if (!write_file(dir / f.name, f.text, f.mode)) {
            say("cannot write " + f.name + " under " + o.state);
            return false;
        }
    }
    return true;
}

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
    auto plan = dd::plan(m::inventory::block_drives(o.root), o.dev, o.data);
    // Drive 0 laid out with the boot cache keeps its data in partition 2.
    if (auto d = drive_zero(o); d && !plan.empty() && o.boot_cache.empty() &&
                                drive_kind(*d) == bc::drive_kind::boot_cache) {
        plan.front().device = bc::partition_device(d->device, 2);
    }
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
    // A boot from the cached copy (az-cold-start task 4): boot on only
    // when it is what the boot node serves, or the boot node cannot be
    // reached in 30 s.
    const bool from_cache =
        std::filesystem::exists(std::filesystem::path(o.root) / bc::marker_path.substr(1));
    auto cache = from_cache ? open_boot_cache(o, false) : std::nullopt;
    if (from_cache && !cache) {
        // A copy this image cannot reach to move aside: rebooting would
        // boot it again, so this boot carries on as a netboot would.
        say("boot cache: booted from a copy whose partition does not mount; enrolling as usual");
    }
    if (cache) {
        auto cur = bc::current(*cache);
        if (!cur || cur->host_id != p->host_id || cur->provisioning != bc::sha256(file)) {
            say("boot cache: booted from a copy this cache does not hold; netbooting");
            if (auto why = bc::retire_current(*cache); !why.empty()) {
                say("boot cache: " + why);
            }
            ::sync();
            return reboot_code;
        }
        const auto a = ask_lkg(o, *p, bc::answer_budget);
        switch (bc::decide(*cur, bc::previous(*cache), a)) {
            case bc::choice::netboot:
                say("boot cache: the boot node serves " +
                    (a->action == "role_image" ? "another image" : a->action) + "; netbooting");
                if (auto why = bc::retire_current(*cache); !why.empty()) {
                    say("boot cache: " + why);
                }
                ::sync();
                return reboot_code;
            case bc::choice::rollback:
                say("boot cache: rolling back to the previous copy");
                if (auto why = bc::roll_back(*cache, a->provisioning); !why.empty()) {
                    say("boot cache: " + why + "; netbooting");
                    (void)bc::retire_current(*cache);
                }
                ::sync();
                return reboot_code;
            case bc::choice::boot:
                break;
        }
        if (!a) {
            say("boot cache: no boot node answered in " +
                std::to_string(bc::answer_budget.count()) +
                " s; running the last-known-good copy with its last certificate (until " +
                cur->not_after + ")");
            if (auto e = cached_enrollment(tpm, *cache, *cur)) {
                if (!write_state(o, *e, file)) {
                    return 1;
                }
                // The self-checks passed when this copy was promoted; the
                // boot node that would take them again is not up.
                return start_service(o, *p);
            }
            say("boot cache: waiting for the boot node to enroll");
        }
    }
    say("host " + std::to_string(p->host_id) + " (" + p->role + ") enrolling through " +
        p->boot_url);
    auto e = init::enroll_host(m::host_tpm::retrying(tpm), *p, send_with(o), pause_for);
    // A cached boot has no netboot to fall back to: it waits for the boot
    // node however long the zone takes to come back.
    while (!e.ok() && cache && ::getpid() == 1) {
        say(e.error() + "; trying again in 30 s");
        pause_for(std::chrono::seconds(30));
        e = init::enroll_host(m::host_tpm::retrying(tpm), *p, send_with(o), pause_for);
    }
    if (!e.ok()) {
        say(e.error());
        return 1;
    }
    say("enrolled: certificate until " + e->not_after);
    if (!write_state(o, *e, file)) {
        return 1;
    }
    if (o.enroll_only) {
        say("enrolled only (--enroll-only): no checks, no service");
        return 0;
    }
    if (!run_checks(o, tpm, *p, *e)) {
        return 1;
    }
    promote_lkg(o, tpm, *p, file, *e);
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

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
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
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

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
             a == "--data" || a == "--mkfs" || a == "--boot-url" || a == "--heartbeat" ||
             a == "--boot-cache" || a == "--mkfat")) {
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
                                : a == "--boot-cache"   ? o.boot_cache
                                : a == "--mkfat"        ? o.mkfat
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
                "[--measured] [--boot-url URL] [--heartbeat vsock:CID:PORT|tcp:HOST:PORT|none] "
                "[--boot-cache DIR|none] [--mkfat PATH]\n");
            return 2;
        }
    }
    if (::getpid() != 1) {
        // Run as a test's process, the machine's drives are not this
        // image's to lay out: only a directory given as the cache is used.
        if (o.boot_cache.empty()) {
            o.boot_cache = "none";
        }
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
    ::sync();
    if (rc == reboot_code) {
        say("rebooting");
        drain_console();
        ::reboot(RB_AUTOBOOT);
    }
    say(rc == 0 ? "powering off" : "powering off; the next netboot tries again");
    drain_console();
    ::reboot(RB_POWER_OFF);
    // reboot() returns only on failure; PID 1 must not exit.
    for (;;) {
        ::pause();
    }
}
