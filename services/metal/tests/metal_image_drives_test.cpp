// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 7b-2b (.kiro/specs/metal-host-lifecycle/, Requirements 4.4, 7.3 and
// 7.4): the host image's data drives and its service's settings
// (image_data_drives.hpp), against scripted drives.
//
// - Drives are ordered by serial whatever order the kernel named them in.
// - A blank drive is formatted and mounted; one with ext4 is only mounted
//   (an image upgrade keeps its data); one that has ext4 and will not
//   mount stops the boot without being formatted; a failed mke2fs stops
//   it too.
// - The ext4 magic is read at byte 1080 of a real file.
// - service.env is parsed strictly, the role's names are filled in, and
//   the host's values win over the image's.

#define BOOST_TEST_MODULE metal_image_drives_test
#include <boost/test/unit_test.hpp>

#include <kythira/metal/image_data_drives.hpp>

#include <filesystem>
#include <fstream>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace dd = kythira::metal::image_drives;
namespace inv = kythira::metal::inventory;
namespace fs = std::filesystem;

namespace {

auto drive(const std::string& name, const std::string& serial) -> inv::block_drive {
    inv::block_drive b;
    b.name = name;
    b.drive.serial = serial;
    b.drive.bytes = 1U << 30U;
    return b;
}

/// Scripted drives: which have ext4, which refuse to mount, what ran.
struct script {
    std::set<std::string> ext4;
    std::set<std::string> unmountable;
    int mkfs_status = 0;
    std::vector<std::vector<std::string>> ran;
    std::vector<std::pair<std::string, std::string>> mounted;

    auto ops() -> dd::operations {
        return {
            .read_magic =
                [this](const fs::path& dev) -> dd::decoded<std::pair<std::uint8_t, std::uint8_t>> {
                if (ext4.contains(dev.string())) {
                    return std::pair<std::uint8_t, std::uint8_t>{0x53, 0xEF};
                }
                return std::pair<std::uint8_t, std::uint8_t>{0, 0};
            },
            .run = [this](const std::vector<std::string>& args) -> dd::decoded<int> {
                ran.push_back(args);
                if (mkfs_status == 0) {
                    ext4.insert(args.back());
                }
                return mkfs_status;
            },
            .mount = [this](const fs::path& dev, const fs::path& at) -> std::string {
                if (unmountable.contains(dev.string())) {
                    return "bad superblock";
                }
                mounted.emplace_back(dev.string(), at.string());
                return {};
            },
        };
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(drives_are_ordered_by_serial_whatever_the_kernel_named_them) {
    const auto p =
        dd::plan({drive("nvme1n1", "S-B"), drive("nvme0n1", "S-C"), drive("sda", "S-A")});
    BOOST_TEST_REQUIRE(p.size() == 3U);
    BOOST_TEST(p[0].serial == "S-A");
    BOOST_TEST(p[0].device == fs::path("/dev/sda"));
    BOOST_TEST(p[0].mount == fs::path("/var/lib/kythira/drive0"));
    BOOST_TEST(p[1].serial == "S-B");
    BOOST_TEST(p[1].mount == fs::path("/var/lib/kythira/drive1"));
    BOOST_TEST(p[2].serial == "S-C");
    BOOST_TEST(p[2].device == fs::path("/dev/nvme0n1"));
    // Two drives with no serial keep the kernel's order between them.
    const auto q = dd::plan({drive("vdb", ""), drive("vda", "")}, "/d", "/m");
    BOOST_TEST(q[0].device == fs::path("/d/vda"));
    BOOST_TEST(q[1].mount == fs::path("/m/drive1"));
}

BOOST_AUTO_TEST_CASE(a_blank_drive_is_formatted_and_one_with_ext4_only_mounted) {
    script s;
    s.ext4.insert("/dev/nvme1n1");
    const auto p = dd::plan({drive("nvme0n1", "S-1"), drive("nvme1n1", "S-2")});
    auto r = dd::prepare(p, s.ops());
    BOOST_TEST_REQUIRE(r.ok(), (r.ok() ? "" : r.error()));
    BOOST_TEST_REQUIRE(r->size() == 2U);
    BOOST_TEST((*r)[0].formatted);
    BOOST_TEST(!(*r)[1].formatted);
    BOOST_TEST_REQUIRE(s.ran.size() == 1U);
    BOOST_TEST(s.ran[0] == dd::mkfs_arguments("/dev/nvme0n1"), boost::test_tools::per_element());
    BOOST_TEST(s.mounted.size() == 2U);
    // The next boot (an image upgrade with the same role) formats nothing.
    s.ran.clear();
    s.mounted.clear();
    auto again = dd::prepare(p, s.ops());
    BOOST_TEST_REQUIRE(again.ok());
    BOOST_TEST(s.ran.empty());
    BOOST_TEST(!(*again)[0].formatted);
}

BOOST_AUTO_TEST_CASE(a_file_system_that_will_not_mount_is_not_formatted_again) {
    script s;
    s.ext4.insert("/dev/nvme0n1");
    s.unmountable.insert("/dev/nvme0n1");
    auto r = dd::prepare(dd::plan({drive("nvme0n1", "S-1")}), s.ops());
    BOOST_TEST(!r.ok());
    BOOST_TEST(r.error().find("bad superblock") != std::string::npos);
    BOOST_TEST(s.ran.empty());
}

BOOST_AUTO_TEST_CASE(a_failed_mke2fs_stops_the_boot) {
    script s;
    s.mkfs_status = 1;
    auto r = dd::prepare(dd::plan({drive("nvme0n1", "S-1"), drive("nvme1n1", "S-2")}), s.ops());
    BOOST_TEST(!r.ok());
    BOOST_TEST(r.error().find("mke2fs exited 1") != std::string::npos);
    BOOST_TEST(s.mounted.empty());
}

BOOST_AUTO_TEST_CASE(mke2fs_makes_ext4_with_the_label_and_no_discard) {
    const auto a = dd::mkfs_arguments("/dev/sdb");
    BOOST_TEST(a.front() == "/usr/sbin/mke2fs");
    BOOST_TEST(a.back() == "/dev/sdb");
    const std::string all = [&] {
        std::string out;
        for (const auto& x : a) {
            out += x + " ";
        }
        return out;
    }();
    BOOST_TEST(all.find("-t ext4") != std::string::npos);
    BOOST_TEST(all.find("-L kythira-data") != std::string::npos);
    BOOST_TEST(all.find("nodiscard") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_ext4_magic_is_read_at_byte_1080) {
    const auto p = fs::temp_directory_path() /
                   ("kythira-metal-drive-" + std::to_string(std::random_device{}()));
    {
        std::ofstream f(p, std::ios::binary);
        std::string block(4096, '\0');
        block[1080] = static_cast<char>(0x53);
        block[1081] = static_cast<char>(0xEF);
        f << block;
    }
    auto m = dd::read_device_magic(p);
    BOOST_TEST_REQUIRE(m.ok());
    BOOST_TEST(dd::is_ext4_magic(m->first, m->second));
    fs::resize_file(p, 1000);
    BOOST_TEST(!dd::read_device_magic(p).ok());
    fs::remove(p);
    BOOST_TEST(!dd::read_device_magic(p).ok());
    BOOST_TEST(!dd::is_ext4_magic(0xEF, 0x53));
}

BOOST_AUTO_TEST_CASE(service_env_is_parsed_strictly) {
    auto ok = dd::parse_service_env("# controller\nKYTHIRA_KHOLD_PORT=7460\n\nA_1=x=y\n");
    BOOST_TEST_REQUIRE(ok.ok(), (ok.ok() ? "" : ok.error()));
    BOOST_TEST_REQUIRE(ok->size() == 2U);
    BOOST_TEST((*ok)[1].first == "A_1");
    BOOST_TEST((*ok)[1].second == "x=y");
    for (const std::string& bad :
         {std::string("NO_EQUALS\n"), std::string("=v\n"), std::string("lower=1\n"),
          std::string("1A=1\n"), std::string("A=1\nA=2\n"), std::string(" A=1\n")}) {
        BOOST_TEST(!dd::parse_service_env(bad).ok(), bad);
    }
}

BOOST_AUTO_TEST_CASE(the_role_gets_its_names_and_the_host_wins) {
    const auto k =
        dd::role_environment({.host_id = 7,
                              .role = "khold",
                              .state_dir = "/run/kythira",
                              .mounts = {"/var/lib/kythira/drive0", "/var/lib/kythira/drive1"}});
    const std::map<std::string, std::string> kv(k.begin(), k.end());
    BOOST_TEST(kv.at("KYTHIRA_NODE_ID") == "7");
    BOOST_TEST(kv.at("KYTHIRA_NODE_DATA_DIR") == "/var/lib/kythira/drive0");
    BOOST_TEST(kv.at("KYTHIRA_KHOLD_DRIVES") == "/var/lib/kythira/drive0,/var/lib/kythira/drive1");
    BOOST_TEST(!kv.contains("KYTHIRA_S3_NODE_ID"));

    const auto s3 =
        dd::role_environment({.host_id = 9, .role = "s3_storage", .state_dir = "/run/kythira"});
    const std::map<std::string, std::string> sv(s3.begin(), s3.end());
    BOOST_TEST(sv.at("KYTHIRA_S3_NODE_ID") == "9");
    BOOST_TEST(sv.at("KYTHIRA_S3_DATA_DIR") == "/run/kythira/data");
    BOOST_TEST(sv.at("KYTHIRA_S3_TLS_KEY") == "/run/kythira/tls.key");
    BOOST_TEST(sv.at("KYTHIRA_S3_INTERNAL_TLS_CA") == "/run/kythira/chain.pem");
    BOOST_TEST(!sv.contains("KYTHIRA_KHOLD_DRIVES"));

    const auto merged = dd::merge_environment({{"KYTHIRA_NODE_ID", "999"}, {"KEEP", "1"}}, k);
    const std::map<std::string, std::string> mv(merged.begin(), merged.end());
    BOOST_TEST(mv.at("KYTHIRA_NODE_ID") == "7");
    BOOST_TEST(mv.at("KEEP") == "1");
    BOOST_TEST(merged.size() == mv.size());
}
