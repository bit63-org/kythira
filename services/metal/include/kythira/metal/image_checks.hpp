// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file image_checks.hpp
/// @brief A role image's self-checks (.kiro/specs/metal-host-lifecycle/
///        task 7b-1, Requirement 7.1): what the machine is, read from
///        sysfs and its drives, signed in the TPM with the key the host
///        just enrolled, and posted to its boot node.
///
/// The report (`self_check_report`, host_checks_json.hpp has the format):
///
/// - memory and CPUs as the discovery report reads them;
/// - each drive's health: an NVMe drive's SMART / Health log (log 0x02),
///   healthy when no critical warning is set and the available spare is
///   at or above its threshold; a SATA drive's SMART RETURN STATUS,
///   healthy unless a threshold is exceeded. A drive neither command
///   reaches is reported unhealthy, and the role's checks decide;
/// - each drive's IOMMU group, the first ancestor of its device in sysfs
///   that has one, and whether the group holds nothing but it and bridges;
/// - each physical NIC's negotiated speed, every one that has a link
///   counted as a storage link: the image has one network, so the link it
///   booted over carries storage too;
/// - whether an IOMMU is on (any IOMMU group exists) and Secure Boot is on
///   (the `SecureBoot` EFI variable);
/// - the topology: NUMA nodes with their CPUs and memory, each core's
///   threads, each drive's node, and whether every IOMMU group uses strict
///   invalidation (`type` is `DMA`, not the lazy `DMA-FQ`).
///
/// The report names the checks step it finishes, which begins only once
/// enrollment is done, after the provisioning file was written. So the
/// image first signs a report for step 0; the data layer, having verified
/// the signature, answers 409 with the step that is current (`CurrentSeq`,
/// host_checks_wire.hpp), and the image signs again for that step. A 409
/// without one (the step has not begun yet), no answer or a 5xx is tried
/// again after 2, 4, 8 ... seconds; any other refusal is final.

#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/host_attestation.hpp>
#include <kythira/metal/host_checks_json.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/image_wipe.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal::image_checks {

namespace fs = std::filesystem;
using tpm2::byte_view;
using tpm2::bytes;
using tpm2::decoded;

// ---- drive health ------------------------------------------------------------------

/// The fields of the NVMe SMART / Health Information log the check reads.
struct nvme_health {
    std::uint8_t critical_warning = 0;
    std::uint8_t available_spare = 0;
    std::uint8_t spare_threshold = 0;
};

inline constexpr std::uint8_t health_log = 0x02;

[[nodiscard]] inline auto parse_health_log(const bytes& log) -> std::optional<nvme_health> {
    if (log.size() < 5) {
        return std::nullopt;
    }
    return nvme_health{
        .critical_warning = log[0], .available_spare = log[3], .spare_threshold = log[4]};
}

/// Whether the NVMe controller `admin` speaks to is healthy, and why not.
[[nodiscard]] inline auto nvme_healthy(const image_wipe::nvme_admin& admin)
    -> std::pair<bool, std::string> {
    image_wipe::nvme_command c{.opcode = image_wipe::nvme::get_log_page,
                               .nsid = 0xFFFFFFFFU,
                               .cdw10 = health_log | (127U << 16U),
                               .data = bytes(512)};
    admin(c);
    const auto h = c.status == 0 ? parse_health_log(c.data) : std::nullopt;
    if (!h) {
        return {false, "the health log cannot be read (status " + std::to_string(c.status) + ")"};
    }
    if (h->critical_warning != 0) {
        return {false, "critical warning " + std::to_string(h->critical_warning)};
    }
    if (h->available_spare < h->spare_threshold) {
        return {false, "available spare " + std::to_string(h->available_spare) +
                           "% is below its threshold of " + std::to_string(h->spare_threshold) +
                           "%"};
    }
    return {true, {}};
}

/// Whether the SATA drive `ata` speaks to passes SMART RETURN STATUS.
[[nodiscard]] inline auto ata_healthy(const image_wipe::ata_command& ata)
    -> std::pair<bool, std::string> {
    namespace a = image_wipe::ata;
    image_wipe::ata_request r{.command = a::smart,
                              .features = a::smart_return_status,
                              .lba = a::smart_signature,
                              .check_condition = true};
    ata(r);
    if (!r.ok) {
        return {false, "SMART RETURN STATUS failed: " + r.detail};
    }
    const auto sig = r.lba_out & 0xFFFF00U;
    if (sig == a::smart_threshold_exceeded) {
        return {false, "SMART reports a threshold exceeded"};
    }
    if (sig != a::smart_signature) {
        return {false, "SMART RETURN STATUS left no status"};
    }
    return {true, {}};
}

// ---- sysfs ---------------------------------------------------------------------------

/// Where a drive's PCIe function sits: its IOMMU group, whether the group
/// holds only it (and bridges), and its NUMA node.
struct pci_place {
    std::optional<std::uint32_t> iommu_group;
    bool alone = false;
    std::optional<std::uint32_t> numa_node;
};

namespace checks_detail {

inline auto to_u32(std::string_view s) -> std::optional<std::uint32_t> {
    const auto v = inventory::detail::to_u64(inventory::detail::trim(s));
    if (!v || *v > 0xFFFFFFFFU) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(*v);
}

/// A PCI device's class is a bridge's (0x0604xx).
inline auto is_bridge(const fs::path& device) -> bool {
    const auto c = inventory::detail::read_file(device / "class");
    return c && inventory::detail::trim(*c).starts_with("0x0604");
}

}  // namespace checks_detail

/// The PCIe function of block device `name` under `root`: the nearest
/// ancestor of its device that has an IOMMU group, and the nearest that
/// reports a NUMA node.
[[nodiscard]] inline auto pci_place_of(const fs::path& root, const std::string& name) -> pci_place {
    pci_place out;
    std::error_code ec;
    auto at = fs::canonical(root / "sys/block" / name / "device", ec);
    if (ec) {
        return out;
    }
    const auto sys = fs::weakly_canonical(root / "sys", ec);
    for (; !at.empty() && at != at.root_path() && at != sys; at = at.parent_path()) {
        if (!out.numa_node) {
            if (const auto n = inventory::detail::read_file(at / "numa_node")) {
                const auto t = inventory::detail::trim(*n);
                out.numa_node = t.starts_with('-') ? 0U : checks_detail::to_u32(t).value_or(0);
            }
        }
        if (!out.iommu_group && fs::exists(at / "iommu_group", ec)) {
            const auto group = fs::canonical(at / "iommu_group", ec);
            if (ec) {
                break;
            }
            out.iommu_group = checks_detail::to_u32(group.filename().string());
            std::size_t others = 0;
            for (const auto& d : inventory::detail::entries(group / "devices")) {
                const auto dev = group / "devices" / d;
                if (fs::equivalent(dev, at, ec) || checks_detail::is_bridge(dev)) {
                    continue;
                }
                ++others;
            }
            out.alone = others == 0;
        }
        if (out.iommu_group && out.numa_node) {
            break;
        }
    }
    return out;
}

/// Whether Secure Boot is on: the `SecureBoot` variable's one data byte
/// after its four attribute bytes.
[[nodiscard]] inline auto secure_boot(const fs::path& root) -> bool {
    const auto v = inventory::detail::read_file(
        root / "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    return v && v->size() >= 5 && (*v)[4] == 1;
}

/// Each physical NIC with its speed (0 without a link).
[[nodiscard]] inline auto links(const fs::path& root) -> std::vector<checked_link> {
    std::vector<checked_link> out;
    const auto net = root / "sys/class/net";
    for (const auto& n : inventory::detail::entries(net)) {
        if (!inventory::detail::has_device(net / n) || out.size() >= check_limits::links) {
            continue;
        }
        const auto carrier = inventory::detail::read_file(net / n / "carrier");
        std::uint32_t mbps = 0;
        if (carrier && inventory::detail::trim(*carrier) == "1") {
            if (const auto s = inventory::detail::read_file(net / n / "speed")) {
                mbps = std::min(checks_detail::to_u32(*s).value_or(0), check_limits::max_mbps);
            }
        }
        out.push_back({.name = n.substr(0, check_limits::name), .mbps = mbps, .storage = mbps > 0});
    }
    return out;
}

/// The NUMA nodes, cores and IOMMU mode; drive nodes are added by the
/// caller, which knows the serials.
[[nodiscard]] inline auto topology(const fs::path& root, std::uint64_t memory_bytes)
    -> host_topology {
    host_topology t;
    const auto nodes = root / "sys/devices/system/node";
    for (const auto& n : inventory::detail::entries(nodes)) {
        if (!n.starts_with("node") || t.nodes.size() >= topology_limits::nodes) {
            continue;
        }
        const auto id = checks_detail::to_u32(std::string_view(n).substr(4));
        const auto cpus = inventory::detail::read_file(nodes / n / "cpulist");
        if (!id || !cpus) {
            continue;
        }
        std::uint64_t kib = 0;
        if (const auto mem = inventory::detail::read_file(nodes / n / "meminfo")) {
            const auto at = mem->find("MemTotal:");
            if (at != std::string::npos) {
                auto rest = std::string_view(*mem).substr(at + 9);
                rest = rest.substr(0, rest.find("kB"));
                kib = inventory::detail::to_u64(inventory::detail::trim(rest)).value_or(0);
            }
        }
        t.nodes.push_back({.id = *id,
                           .cpus = std::string(inventory::detail::trim(*cpus)),
                           .memory_mib = kib / 1024});
    }
    std::ranges::sort(t.nodes, {}, &numa_node::id);
    if (t.nodes.empty()) {
        const auto online = inventory::detail::read_file(root / "sys/devices/system/cpu/online");
        t.nodes.push_back({.id = 0,
                           .cpus = online ? std::string(inventory::detail::trim(*online)) : "0",
                           .memory_mib = memory_bytes >> 20U});
    }
    std::set<std::string> cores;
    const auto cpus = root / "sys/devices/system/cpu";
    for (const auto& c : inventory::detail::entries(cpus)) {
        if (!c.starts_with("cpu") || c.size() < 4 || c[3] < '0' || c[3] > '9') {
            continue;
        }
        if (const auto s =
                inventory::detail::read_file(cpus / c / "topology/thread_siblings_list")) {
            if (cores.size() < topology_limits::cores) {
                cores.insert(std::string(inventory::detail::trim(*s)));
            }
        }
    }
    t.cores.assign(cores.begin(), cores.end());
    const auto groups = inventory::detail::entries(root / "sys/kernel/iommu_groups");
    t.iommu_strict = !groups.empty() && std::ranges::all_of(groups, [&](const std::string& g) {
        const auto type =
            inventory::detail::read_file(root / "sys/kernel/iommu_groups" / g / "type");
        return type && inventory::detail::trim(*type) == "DMA";
    });
    return t;
}

/// The machine's self-check report, its drives' health read through
/// `access`.
[[nodiscard]] inline auto measure(const fs::path& root, const image_wipe::drive_access& access)
    -> self_check_report {
    self_check_report r;
    r.memory_bytes = inventory::memory_bytes(root);
    r.cpus = inventory::cpu(root).cores;
    r.iommu = !inventory::detail::entries(root / "sys/kernel/iommu_groups").empty();
    r.secure_boot = secure_boot(root);
    r.links = links(root);
    auto t = topology(root, r.memory_bytes);
    for (const auto& b : inventory::block_drives(root)) {
        if (b.drive.boot || r.drives.size() >= check_limits::drives) {
            continue;
        }
        const auto serial = image_wipe::report_serial(b);
        if (std::ranges::any_of(r.drives,
                                [&](const checked_drive& d) { return d.serial == serial; })) {
            continue;  // another namespace of a controller already checked
        }
        std::pair<bool, std::string> health{false, "no health command reaches " + b.name};
        if (!b.nvme_controller.empty()) {
            if (auto admin = access.nvme(b)) {
                health = nvme_healthy(*admin);
            }
        } else if (auto cmd = access.ata(b)) {
            health = ata_healthy(*cmd);
        }
        const auto place = pci_place_of(root, b.name);
        r.drives.push_back({.serial = serial,
                            .healthy = health.first,
                            .iommu_group = place.iommu_group.value_or(0),
                            .alone = place.iommu_group.has_value() && place.alone});
        if (t.drive_nodes.size() < topology_limits::drives) {
            t.drive_nodes[serial] = place.numa_node.value_or(0);
        }
    }
    r.topology = std::move(t);
    return r;
}

// ---- signed and posted ----------------------------------------------------------------

/// Signs report bytes in the TPM with the key at `handle`: what the data
/// layer verifies against the certificate enrolled for that key.
using report_signer = std::function<decoded<bytes>(byte_view sha256_digest)>;

[[nodiscard]] inline auto tpm_signer(const host_tpm::transport& tpm, std::uint32_t handle)
    -> report_signer {
    return [tpm, handle](byte_view digest) -> decoded<bytes> {
        auto r = tpm(host_tpm::sign_command(handle, digest));
        if (!r.ok()) {
            return decoded<bytes>::fail(r.error());
        }
        return host_tpm::parse_sign_response(*r);
    };
}

/// The signed body for step `seq`.
[[nodiscard]] inline auto signed_body(std::uint64_t host_id, std::uint64_t seq,
                                      const self_check_report& report,
                                      const std::string& certificate_pem, const report_signer& sign)
    -> decoded<std::string> {
    auto json = encode_checks_json({.host_id = host_id, .seq = seq, .report = report});
    const bytes data(json.begin(), json.end());
    auto sig = sign(tpm2::digest(tpm2::alg::sha256, data));
    if (!sig.ok()) {
        return decoded<std::string>::fail("cannot sign the report: " + sig.error());
    }
    return encode_signed_checks({.report = std::move(json),
                                 .certificate_pem = certificate_pem,
                                 .signature = std::move(sig).value()});
}

/// The step a 409 answer names (`CurrentSeq`), if it names one.
[[nodiscard]] inline auto current_seq(std::string_view body) -> std::optional<std::uint64_t> {
    boost::system::error_code ec;
    const auto v = boost::json::parse(body, ec);
    if (ec || !v.is_object()) {
        return std::nullopt;
    }
    const auto* s = v.as_object().if_contains("CurrentSeq");
    if (s == nullptr || !s->is_number()) {
        return std::nullopt;
    }
    const auto n = s->to_number<std::uint64_t>(ec);
    return ec ? std::nullopt : std::optional(n);
}

inline constexpr int check_attempts = 10;

/// Posts `report` for host `host_id` to `boot_url`'s `/v1/checks`, signed
/// by `sign` and carrying `certificate_pem`, learning its step as the file
/// header says.
[[nodiscard]] inline auto post_checks(std::uint64_t host_id, const self_check_report& report,
                                      const std::string& certificate_pem, const report_signer& sign,
                                      const std::string& boot_url, const image_init::sender& send,
                                      const image_wipe::sleeper& sleep,
                                      int attempts = check_attempts) -> image_init::posted {
    image_init::posted out;
    std::uint64_t seq = 0;
    int waits = 0;
    for (int i = 0; i < attempts; ++i) {
        out.attempts = i + 1;
        auto body = signed_body(host_id, seq, report, certificate_pem, sign);
        if (!body.ok()) {
            out.status = 0;
            out.detail = body.error();
            return out;
        }
        image_https::request req;
        req.body = std::move(body).value();
        auto r = send(boot_url + "/v1/checks", req);
        out.status = r.ok() ? r->status : 0;
        out.detail = r.ok() ? r->body : r.error();
        if (r.ok() && r->status >= 200 && r->status < 300) {
            out.accepted = true;
            return out;
        }
        if (r.ok() && r->status == 409) {
            if (const auto now = current_seq(r->body); now && *now != seq) {
                seq = *now;  // signed again for it at once
                continue;
            }
        } else if (r.ok() && r->status < 500) {
            return out;
        }
        sleep(std::chrono::seconds(2LL << std::min(waits++, 5)));
    }
    return out;
}

}  // namespace kythira::metal::image_checks
