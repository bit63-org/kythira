// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7b-1, Requirement 7.1: what a role image reports about itself
// (image_checks.hpp): each drive's health from its NVMe health log or
// SATA SMART status, the ATA registers that status comes back in, and a
// machine read from a sysfs tree: drives with their IOMMU groups and NUMA
// nodes, links, Secure Boot, the IOMMU's mode and the topology. The post
// itself, through the data layer's handler, is in
// metal_host_checks_wire_test.

#define BOOST_TEST_MODULE metal_image_checks_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/image_checks.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace m = kythira::metal;
namespace ic = kythira::metal::image_checks;
namespace wipe = kythira::metal::image_wipe;
namespace fs = std::filesystem;

namespace {

auto health_admin(std::uint8_t warning, std::uint8_t spare, std::uint8_t threshold, int status = 0)
    -> wipe::nvme_admin {
    return [=](wipe::nvme_command& c) {
        BOOST_TEST(c.opcode == wipe::nvme::get_log_page);
        BOOST_TEST((c.cdw10 & 0xFFU) == ic::health_log);
        BOOST_TEST(c.nsid == 0xFFFFFFFFU);
        c.status = status;
        c.data[0] = warning;
        c.data[3] = spare;
        c.data[4] = threshold;
    };
}

auto smart(std::uint32_t lba_out, bool ok = true) -> wipe::ata_command {
    return [=](wipe::ata_request& r) {
        BOOST_TEST(r.command == wipe::ata::smart);
        BOOST_TEST(r.features == wipe::ata::smart_return_status);
        BOOST_TEST(r.lba == wipe::ata::smart_signature);
        BOOST_TEST(r.check_condition);
        r.ok = ok;
        r.lba_out = lba_out;
        r.detail = ok ? "" : "aborted";
    };
}

/// A sysfs tree under a temporary root, removed with it.
struct tree {
    fs::path root = fs::temp_directory_path() /
                    ("kythira-checks-sysfs-" + std::to_string(std::random_device{}()));
    ~tree() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
    tree() = default;
    tree(const tree&) = delete;
    auto operator=(const tree&) -> tree& = delete;

    void put(const fs::path& p, const std::string& text) const {
        fs::create_directories((root / p).parent_path());
        std::ofstream(root / p, std::ios::binary) << text;
    }
    /// A relative symlink at `link` to `target`, both under the root.
    void link(const fs::path& target, const fs::path& link) const {
        fs::create_directories((root / link).parent_path());
        fs::create_directories(root / target);
        fs::create_directory_symlink(fs::relative(root / target, (root / link).parent_path()),
                                     root / link);
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(health)

BOOST_AUTO_TEST_CASE(nvme_health_from_the_smart_log) {
    BOOST_TEST(ic::nvme_healthy(health_admin(0, 100, 10)).first);
    auto h = ic::nvme_healthy(health_admin(0x04, 100, 10));
    BOOST_TEST(!h.first);
    BOOST_TEST(h.second == "critical warning 4");
    h = ic::nvme_healthy(health_admin(0, 5, 10));
    BOOST_TEST(!h.first);
    BOOST_TEST(h.second == "available spare 5% is below its threshold of 10%");
    h = ic::nvme_healthy(health_admin(0, 100, 10, 0x4002));
    BOOST_TEST(!h.first);
    BOOST_TEST(h.second.find("cannot be read") != std::string::npos);
    BOOST_TEST(!ic::parse_health_log(m::bytes(4)).has_value());
}

BOOST_AUTO_TEST_CASE(sata_health_from_smart_return_status) {
    BOOST_TEST(ic::ata_healthy(smart(wipe::ata::smart_signature)).first);
    auto h = ic::ata_healthy(smart(wipe::ata::smart_threshold_exceeded | 0x12U));
    BOOST_TEST(!h.first);
    BOOST_TEST(h.second == "SMART reports a threshold exceeded");
    BOOST_TEST(ic::ata_healthy(smart(0)).second == "SMART RETURN STATUS left no status");
    BOOST_TEST(ic::ata_healthy(smart(0, false)).second == "SMART RETURN STATUS failed: aborted");
}

// CK_COND and the LBA in the CDB; the registers read back from an ATA
// status return descriptor after another descriptor.
BOOST_AUTO_TEST_CASE(ata_registers_go_out_and_come_back) {
    wipe::ata_request r{.command = wipe::ata::smart,
                        .features = wipe::ata::smart_return_status,
                        .lba = wipe::ata::smart_signature,
                        .check_condition = true};
    const auto cdb = wipe::ata_pass_through_cdb(r);
    BOOST_TEST(cdb[2] == 0x20U);
    BOOST_TEST(cdb[4] == 0xDAU);
    BOOST_TEST(cdb[8] == 0x00U);
    BOOST_TEST(cdb[10] == 0x4FU);
    BOOST_TEST(cdb[12] == 0xC2U);
    BOOST_TEST(cdb[14] == wipe::ata::smart);

    std::array<std::uint8_t, 32> sense{};
    sense[0] = 0x72;
    sense[7] = 4 + 14;
    sense[8] = 0x02;  // a sense-key-specific descriptor first
    sense[9] = 0x02;
    const std::size_t d = 12;
    sense[d] = 0x09;
    sense[d + 1] = 0x0C;
    sense[d + 7] = 0x00;
    sense[d + 9] = 0xF4;
    sense[d + 11] = 0x2C;
    sense[d + 13] = 0x50;
    const auto got = wipe::ata_returned_lba(sense);
    BOOST_TEST_REQUIRE(got.has_value());
    BOOST_TEST(got->first == wipe::ata::smart_threshold_exceeded);
    BOOST_TEST(got->second == 0x50U);
    sense[0] = 0x70;  // fixed format carries no descriptor
    BOOST_TEST(!wipe::ata_returned_lba(sense).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(sysfs)

// A two-node machine with an NVMe drive alone in its IOMMU group (beside
// a bridge), a SATA drive sharing its group, a NIC with a 25 Gb/s link
// and one without, Secure Boot on and every group strict.
BOOST_AUTO_TEST_CASE(a_machine_is_read_from_sysfs) {
    const tree t;
    t.put("proc/meminfo", "MemTotal:       67108864 kB\n");
    t.put("proc/cpuinfo",
          "processor\t: 0\nmodel name\t: Test CPU\nprocessor\t: 1\n"
          "model name\t: Test CPU\nprocessor\t: 2\nprocessor\t: 3\n");
    for (int c = 0; c < 4; ++c) {
        t.put("sys/devices/system/cpu/cpu" + std::to_string(c) + "/topology/thread_siblings_list",
              c < 2 ? "0-1\n" : "2-3\n");
    }
    t.put("sys/devices/system/cpu/online", "0-3\n");
    t.put("sys/devices/system/node/node0/cpulist", "0-1\n");
    t.put("sys/devices/system/node/node0/meminfo", "Node 0 MemTotal:       33554432 kB\n");
    t.put("sys/devices/system/node/node1/cpulist", "2-3\n");
    t.put("sys/devices/system/node/node1/meminfo", "Node 1 MemTotal:       33554432 kB\n");

    const fs::path nvme_pci = "sys/devices/pci0000:00/0000:00:04.0";
    const fs::path bridge = "sys/devices/pci0000:00/0000:00:01.0";
    const fs::path sata_pci = "sys/devices/pci0000:00/0000:00:1f.2";
    const fs::path other = "sys/devices/pci0000:00/0000:00:1f.3";
    t.put(nvme_pci / "numa_node", "1\n");
    t.put(nvme_pci / "nvme/nvme0/serial", "NV-1\n");
    t.put(bridge / "class", "0x060400\n");
    t.put(sata_pci / "numa_node", "-1\n");
    t.put(sata_pci / "ata1/host0/target0:0:0/0:0:0:0/serial", "SATA-1\n");
    t.put(other / "class", "0x0c0500\n");
    t.put("sys/kernel/iommu_groups/7/type", "DMA\n");
    t.put("sys/kernel/iommu_groups/9/type", "DMA\n");
    t.link(nvme_pci, "sys/kernel/iommu_groups/7/devices/0000:00:04.0");
    t.link(bridge, "sys/kernel/iommu_groups/7/devices/0000:00:01.0");
    t.link(sata_pci, "sys/kernel/iommu_groups/9/devices/0000:00:1f.2");
    t.link(other, "sys/kernel/iommu_groups/9/devices/0000:00:1f.3");
    t.link("sys/kernel/iommu_groups/7", nvme_pci / "iommu_group");
    t.link("sys/kernel/iommu_groups/9", sata_pci / "iommu_group");
    t.put("sys/block/nvme0n1/size", "2048\n");
    t.link(nvme_pci / "nvme/nvme0", "sys/block/nvme0n1/device");
    t.put("sys/block/sda/size", "2048\n");
    t.link(sata_pci / "ata1/host0/target0:0:0/0:0:0:0", "sys/block/sda/device");

    t.put("sys/class/net/eth0/address", "52:54:00:00:00:01\n");
    t.put("sys/class/net/eth0/carrier", "1\n");
    t.put("sys/class/net/eth0/speed", "25000\n");
    t.link("sys/devices/pci0000:00/0000:00:03.0", "sys/class/net/eth0/device");
    t.put("sys/class/net/eth1/address", "52:54:00:00:00:02\n");
    t.put("sys/class/net/eth1/carrier", "0\n");
    t.put("sys/class/net/eth1/speed", "-1\n");
    t.link("sys/devices/pci0000:00/0000:00:03.1", "sys/class/net/eth1/device");
    t.put("sys/class/net/lo/address", "00:00:00:00:00:00\n");
    std::string sb = {0x06, 0x00, 0x00, 0x00, 0x01};
    t.put("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", sb);

    const wipe::drive_access access{
        .nvme = [](const m::inventory::block_drive& b) -> std::optional<wipe::nvme_admin> {
            BOOST_TEST(b.nvme_controller == "nvme0");
            return health_admin(0, 100, 10);
        },
        .ata = [](const m::inventory::block_drive&) -> std::optional<wipe::ata_command> {
            return smart(wipe::ata::smart_threshold_exceeded);
        }};
    const auto r = ic::measure(t.root, access);
    BOOST_TEST(r.memory_bytes == std::uint64_t{64} << 30U);
    BOOST_TEST(r.iommu);
    BOOST_TEST(r.secure_boot);
    BOOST_TEST_REQUIRE(r.drives.size() == 2U);
    BOOST_TEST(r.drives[0].serial == "NV-1");
    BOOST_TEST(r.drives[0].healthy);
    BOOST_TEST(r.drives[0].iommu_group == 7U);
    BOOST_TEST(r.drives[0].alone);  // the bridge does not count
    BOOST_TEST(r.drives[1].serial == "SATA-1");
    BOOST_TEST(!r.drives[1].healthy);
    BOOST_TEST(r.drives[1].iommu_group == 9U);
    BOOST_TEST(!r.drives[1].alone);
    BOOST_TEST_REQUIRE(r.links.size() == 2U);
    BOOST_TEST(r.links[0].name == "eth0");
    BOOST_TEST(r.links[0].mbps == 25'000U);
    BOOST_TEST(r.links[0].storage);
    BOOST_TEST(r.links[1].mbps == 0U);
    BOOST_TEST(!r.links[1].storage);
    BOOST_TEST_REQUIRE(r.topology.has_value());
    const auto& top = *r.topology;
    BOOST_TEST_REQUIRE(top.nodes.size() == 2U);
    BOOST_TEST(top.nodes[1].cpus == "2-3");
    BOOST_TEST(top.nodes[1].memory_mib == 32768U);
    BOOST_TEST((top.cores == std::vector<std::string>{"0-1", "2-3"}));
    BOOST_TEST(top.drive_nodes.at("NV-1") == 1U);
    BOOST_TEST(top.drive_nodes.at("SATA-1") == 0U);
    BOOST_TEST(top.iommu_strict);
    BOOST_TEST(!m::topology_fault(top).has_value());
    BOOST_TEST(!m::check_report_fault(r).has_value());

    // A lazy group makes the IOMMU not strict; no EFI variable, no
    // Secure Boot; no groups at all, no IOMMU.
    t.put("sys/kernel/iommu_groups/9/type", "DMA-FQ\n");
    fs::remove(t.root / "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    const auto lazy = ic::measure(t.root, access);
    BOOST_TEST(!lazy.topology->iommu_strict);
    BOOST_TEST(!lazy.secure_boot);
    fs::remove_all(t.root / "sys/kernel/iommu_groups");
    BOOST_TEST(!ic::measure(t.root, access).iommu);
}

// No NUMA nodes in sysfs: one node with every online CPU and all memory;
// a drive nothing reaches is reported, unhealthy.
BOOST_AUTO_TEST_CASE(a_machine_without_numa_or_drive_commands) {
    const tree t;
    t.put("proc/meminfo", "MemTotal:       4194304 kB\n");
    t.put("sys/devices/system/cpu/online", "0-1\n");
    t.put("sys/block/vda/size", "2048\n");
    t.link("sys/devices/pci0000:00/0000:00:05.0/virtio2", "sys/block/vda/device");
    const wipe::drive_access none{
        .nvme = [](const m::inventory::block_drive&) -> std::optional<wipe::nvme_admin> {
            return std::nullopt;
        },
        .ata = [](const m::inventory::block_drive&) -> std::optional<wipe::ata_command> {
            return std::nullopt;
        }};
    const auto r = ic::measure(t.root, none);
    BOOST_TEST_REQUIRE(r.topology->nodes.size() == 1U);
    BOOST_TEST(r.topology->nodes[0].cpus == "0-1");
    BOOST_TEST(r.topology->nodes[0].memory_mib == 4096U);
    BOOST_TEST_REQUIRE(r.drives.size() == 1U);
    BOOST_TEST(r.drives[0].serial == "device-vda");
    BOOST_TEST(!r.drives[0].healthy);
    BOOST_TEST(!r.drives[0].alone);
}

BOOST_AUTO_TEST_SUITE_END()
