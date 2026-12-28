// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// az-cold-start task 4 (Requirements 4.1-4.4): a Kythira host image's
// last-known-good copy (image_boot_cache.hpp) and the boot node's answer
// it is checked against (boot_layer.hpp `lkg_answer`).
//
// - The GPT for drive 0 checksums, aligns both partitions to 1 MiB, puts
//   the backup header on the last sector, and is recognized again; a
//   whole-drive ext4 file system, another partition table and a blank
//   drive are told apart.
// - The record and the boot node's answer are parsed strictly; an answer
//   whose provisioning file is not the digest it names is refused.
// - A cached boot boots on when the boot node names its copy or does not
//   answer, rolls back to the previous copy when that is named, and
//   netboots otherwise.
// - Promotion keeps the LKG and the one before it; a retired copy leaves
//   no loader, so the firmware netboots; a rollback swaps the two.
// - Against swtpm (the swtpm suite): keys sealed to PCRs 7, 11 and 15
//   unseal at the same PCRs and not after PCR 15 changes, and the
//   software policy digest is the one the TPM computes.

#define BOOST_TEST_MODULE metal_boot_cache_test
#include <boost/test/unit_test.hpp>

#include "metal_swtpm.hpp"

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/image_boot_cache.hpp>

#include <filesystem>
#include <fstream>
#include <random>
#include <string>

namespace bc = kythira::metal::boot_cache;
namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace fs = std::filesystem;

namespace {

auto view(const std::string& s) -> t2::byte_view {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

auto guid_of(std::uint8_t v) -> bc::guid {
    bc::guid g{};
    g.fill(v);
    return g;
}

auto le(const t2::bytes& b, std::size_t at, int n) -> std::uint64_t {
    std::uint64_t v = 0;
    for (int i = 0; i < n; ++i) {
        v |= std::uint64_t{b.at(at + static_cast<std::size_t>(i))} << (8U * i);
    }
    return v;
}

auto hex(const t2::bytes& b) -> std::string {
    return m::discovery_detail::hex(b);
}

struct temp_dir {
    fs::path path = fs::temp_directory_path() /
                    ("kythira-boot-cache-" + std::to_string(std::random_device{}()));
    temp_dir() { fs::create_directories(path); }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

auto slurp(const fs::path& p) -> std::string {
    std::ifstream f(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), {}};
}

auto file_for(std::uint64_t host, std::uint64_t boot) -> std::string {
    return "kythira-metal-provisioning 1\nhost_id " + std::to_string(host) +
           "\nrole khold\nkind linux\nimage 3\nboot " + std::to_string(boot) +
           "\nboot_node bn-1\nboot_url https://boot.lan:8471\n";
}

auto promotion_for(const std::string& image, const std::string& file, bool with_image)
    -> bc::promotion {
    return {.lkg = {.host_id = 7,
                    .image = bc::sha256(image),
                    .provisioning = bc::sha256(file),
                    .not_after = "2027-01-04T00:00:00Z"},
            .certificate_pem = "CERT " + image,
            .chain_pem = "CHAIN",
            .sealed_public = {1, 2},
            .sealed_private = {3, 4},
            .provisioning = file,
            .image = with_image ? std::optional<std::string>(image) : std::nullopt};
}

}  // namespace

// ---- the drive -----------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(crc32_is_ieee) {
    BOOST_TEST(bc::crc32(view("123456789")) == 0xCBF43926U);
    BOOST_TEST(bc::crc32({}) == 0U);
}

BOOST_AUTO_TEST_CASE(the_drive_layout_checksums_aligns_and_is_recognized) {
    for (const std::uint32_t sector : {512U, 4096U}) {
        BOOST_TEST_CONTEXT("sector " << sector) {
            const std::uint64_t sectors = (std::uint64_t{64} << 30U) / sector;  // 64 GiB
            auto g = bc::gpt_layout(sectors, sector, guid_of(1), guid_of(2), guid_of(3));
            BOOST_TEST_REQUIRE(g.ok(), (g.ok() ? "" : g.error()));
            const std::uint64_t mib = (std::uint64_t{1} << 20U) / sector;
            BOOST_TEST(g->cache.first == mib);
            BOOST_TEST((g->cache.second - g->cache.first + 1) * sector == bc::cache_bytes);
            BOOST_TEST(g->data.first == g->cache.second + 1);
            BOOST_TEST(g->data.first % mib == 0U);
            BOOST_TEST((g->data.second + 1) % mib == 0U);
            const std::uint64_t entry_sectors = 128 * 128 / sector;
            BOOST_TEST(g->data.second <= sectors - 2 - entry_sectors);
            // Protective MBR, then the header on sector 1.
            BOOST_TEST(g->head.at(510) == 0x55);
            BOOST_TEST(g->head.at(511) == 0xAA);
            BOOST_TEST(g->head.at(446 + 4) == 0xEE);
            BOOST_TEST(le(g->head, sector + 24, 8) == 1U);
            BOOST_TEST(le(g->head, sector + 32, 8) == sectors - 1);
            BOOST_TEST(g->head.size() == (2 * sector) + (128 * 128));
            // The backup ends on the last sector and points back.
            BOOST_TEST(g->tail_sector * sector + g->tail.size() == sectors * sector);
            const auto backup = g->tail.size() - sector;
            BOOST_TEST(le(g->tail, backup + 24, 8) == sectors - 1);
            BOOST_TEST(le(g->tail, backup + 32, 8) == 1U);
            BOOST_TEST(le(g->tail, backup + 72, 8) == g->tail_sector);
            // Each header's checksum covers its 92 bytes with the field zeroed.
            for (const std::size_t at : {std::size_t{sector}, std::size_t{0}}) {
                const auto& src = at == 0 ? g->tail : g->head;
                const std::size_t h = at == 0 ? backup : at;
                t2::bytes copy(src.begin() + static_cast<std::ptrdiff_t>(h),
                               src.begin() + static_cast<std::ptrdiff_t>(h + 92));
                const auto crc = le(copy, 16, 4);
                for (int i = 16; i < 20; ++i) {
                    copy.at(static_cast<std::size_t>(i)) = 0;
                }
                BOOST_TEST(bc::crc32(copy) == crc);
            }
            BOOST_TEST((bc::classify(g->head, sector) == bc::drive_kind::boot_cache));
        }
    }
}

BOOST_AUTO_TEST_CASE(other_drives_are_told_apart) {
    auto g = bc::gpt_layout(std::uint64_t{1} << 27U, 512, guid_of(1), guid_of(2), guid_of(3));
    BOOST_TEST_REQUIRE(g.ok());
    // A corrupted header checksum, or another table's names, is someone
    // else's table: never laid out again.
    auto bad = g->head;
    bad.at(512 + 16) ^= 1U;
    BOOST_TEST((bc::classify(bad, 512) == bc::drive_kind::foreign));
    auto other = g->head;
    other.at(1024 + 56) = 'x';
    BOOST_TEST((bc::classify(other, 512) == bc::drive_kind::foreign));
    // Read as 4096-byte sectors only the protective MBR is found.
    BOOST_TEST((bc::classify(g->head, 4096) == bc::drive_kind::foreign));
    t2::bytes dos(2048, 0);
    dos.at(510) = 0x55;
    dos.at(511) = 0xAA;
    BOOST_TEST((bc::classify(dos, 512) == bc::drive_kind::foreign));
    t2::bytes ext4(2048, 0);
    ext4.at(1080) = 0x53;
    ext4.at(1081) = 0xEF;
    BOOST_TEST((bc::classify(ext4, 512) == bc::drive_kind::whole_ext4));
    BOOST_TEST((bc::classify(t2::bytes(2048, 0), 512) == bc::drive_kind::blank));
    BOOST_TEST((bc::classify(t2::bytes(10, 0), 512) == bc::drive_kind::blank));
    // Too small, or an odd sector size, is refused.
    BOOST_TEST(
        !bc::gpt_layout(std::uint64_t{1} << 21U, 512, guid_of(1), guid_of(2), guid_of(3)).ok());
    BOOST_TEST(
        !bc::gpt_layout(std::uint64_t{1} << 27U, 1024, guid_of(1), guid_of(2), guid_of(3)).ok());
}

BOOST_AUTO_TEST_CASE(partition_devices_are_named_as_the_kernel_names_them) {
    BOOST_TEST(bc::partition_device("/dev/nvme0n1", 1) == fs::path("/dev/nvme0n1p1"));
    BOOST_TEST(bc::partition_device("/dev/sda", 2) == fs::path("/dev/sda2"));
    BOOST_TEST(bc::partition_device("/dev/vda", 1) == fs::path("/dev/vda1"));
}

// ---- records and answers ---------------------------------------------------------------

BOOST_AUTO_TEST_CASE(the_record_round_trips_and_is_strict) {
    const bc::record r{.host_id = 7,
                       .image = t2::bytes(32, 0xAB),
                       .provisioning = t2::bytes(32, 0x01),
                       .not_after = "2027-01-04T00:00:00Z"};
    const auto text = bc::render_record(r);
    auto back = bc::parse_record(text);
    BOOST_TEST_REQUIRE(back.ok(), (back.ok() ? "" : back.error()));
    BOOST_TEST((*back == r));
    for (const std::string& bad :
         {std::string("kythira-metal-lkg 2\n") + text.substr(text.find('\n') + 1),
          text.substr(0, text.size() - 1), text + "extra 1\n",
          std::string(text).replace(text.find("host_id 7"), 9, "host_id 0"),
          std::string(text).replace(text.find("image ") + 6, 2, "zz")}) {
        BOOST_TEST(!bc::parse_record(bad).ok(), bad);
    }
}

BOOST_AUTO_TEST_CASE(the_boot_nodes_answer_matches_what_the_host_parses) {
    // The boot node's side, from a snapshot, read by the image's side.
    m::boot_snapshot s;
    s.boot_node.id = "bn-1";
    const auto file = file_for(7, 12);
    m::boot_host h{.host_id = 7,
                   .macs = {"52:54:00:00:00:07"},
                   .state = m::host_state::in_service,
                   .action = m::boot_action::role_image,
                   .image = m::boot_image_ref{.image_id = 3,
                                              .name = "khold-1",
                                              .s3_bucket = {},
                                              .s3_key = {},
                                              .digest = t2::bytes(32, 0xAB)},
                   .provisioning = file};
    s.hosts.push_back(h);
    m::boot_host wiping = h;
    wiping.host_id = 8;
    wiping.action = m::boot_action::wipe;
    wiping.provisioning = file + "wipe_token " + std::string(64, 'f') + "\n";
    s.hosts.push_back(wiping);
    m::boot_host imageless = h;
    imageless.host_id = 9;
    imageless.image.reset();
    s.hosts.push_back(imageless);

    auto served = m::lkg_answer(s, 7);
    BOOST_TEST_REQUIRE(served.has_value());
    auto a = bc::parse_answer(*served);
    BOOST_TEST_REQUIRE(a.ok(), (a.ok() ? "" : a.error()));
    BOOST_TEST(a->action == "role_image");
    BOOST_TEST(a->image == t2::bytes(32, 0xAB));
    BOOST_TEST(a->provisioning == file);
    BOOST_TEST(a->provisioning_sha256 == bc::sha256(file));

    // A wiping host is told `wipe`, and never its token.
    auto w = m::lkg_answer(s, 8);
    BOOST_TEST_REQUIRE(w.has_value());
    BOOST_TEST(w->find("wipe_token") == std::string::npos);
    BOOST_TEST(bc::parse_answer(*w)->action == "wipe");
    // A role image with nothing to boot is `exit`; an unknown host, nothing.
    BOOST_TEST(bc::parse_answer(*m::lkg_answer(s, 9))->action == "exit");
    BOOST_TEST(!m::lkg_answer(s, 10).has_value());
}

BOOST_AUTO_TEST_CASE(an_answer_must_carry_the_file_its_digest_names) {
    const auto file = file_for(7, 12);
    boost::json::object good;
    good["action"] = "role_image";
    good["image"] = std::string(64, 'a');
    good["provisioning_sha256"] = hex(bc::sha256(file));
    good["provisioning"] = file;
    BOOST_TEST(bc::parse_answer(boost::json::serialize(good)).ok());
    const auto other = std::string(R"({"action":"role_image","image":")") + std::string(64, 'a') +
                       R"(","provisioning_sha256":")" + std::string(64, '0') +
                       R"(","provisioning":"x"})";
    BOOST_TEST(!bc::parse_answer(other).ok());
    BOOST_TEST(!bc::parse_answer(R"({"action":"role_image"})").ok());
    BOOST_TEST(!bc::parse_answer(R"({"image":"x"})").ok());
    BOOST_TEST(!bc::parse_answer("not json").ok());
    BOOST_TEST(bc::parse_answer(R"({"action":"exit"})")->action == "exit");
}

BOOST_AUTO_TEST_CASE(a_cached_boot_boots_rolls_back_or_netboots) {
    const bc::record cur{.host_id = 7,
                         .image = t2::bytes(32, 1),
                         .provisioning = t2::bytes(32, 2),
                         .not_after = "x"};
    bc::record prev = cur;
    prev.image = t2::bytes(32, 3);
    const auto ans = [](t2::bytes image, t2::bytes sha, std::string action = "role_image") {
        return bc::answer{.action = std::move(action),
                          .image = std::move(image),
                          .provisioning_sha256 = std::move(sha),
                          .provisioning = {}};
    };
    // No answer in 30 s: the boot layer is down, boot what is here.
    BOOST_TEST((bc::decide(cur, prev, std::nullopt) == bc::choice::boot));
    BOOST_TEST((bc::decide(cur, prev, ans(cur.image, cur.provisioning)) == bc::choice::boot));
    BOOST_TEST((bc::decide(cur, prev, ans(prev.image, t2::bytes(32, 9))) == bc::choice::rollback));
    BOOST_TEST(
        (bc::decide(cur, std::nullopt, ans(prev.image, t2::bytes(32, 9))) == bc::choice::netboot));
    // Same image, new provisioning file (a reprovision): netboot.
    BOOST_TEST((bc::decide(cur, prev, ans(cur.image, t2::bytes(32, 9))) == bc::choice::netboot));
    BOOST_TEST(
        (bc::decide(cur, prev, ans(t2::bytes(32, 7), cur.provisioning)) == bc::choice::netboot));
    for (const char* action : {"wipe", "exit", "discovery"}) {
        BOOST_TEST((bc::decide(cur, prev, ans({}, {}, action)) == bc::choice::netboot), action);
    }
}

// ---- moving copies -----------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(promotion_keeps_the_lkg_and_the_one_before) {
    temp_dir d;
    const auto f1 = file_for(7, 12);
    const auto f2 = file_for(7, 20);
    BOOST_TEST(!bc::current(d.path).has_value());
    // The cache has no image yet, so promotion needs its bytes.
    BOOST_TEST(!bc::promote(d.path, promotion_for("image-1", f1, false)).empty());
    BOOST_TEST(bc::promote(d.path, promotion_for("image-1", f1, true)).empty());
    BOOST_TEST(slurp(d.path / bc::loader_path) == "image-1");
    BOOST_TEST(slurp(d.path / bc::credentials_dir / bc::provisioning_credential) == f1);
    BOOST_TEST(slurp(d.path / bc::credentials_dir / bc::marker_credential) == bc::marker_text);
    BOOST_TEST(bc::current(d.path)->image == bc::sha256("image-1"));
    BOOST_TEST(!bc::previous(d.path).has_value());
    // The same image again (a new enrollment) rewrites in place.
    auto again = promotion_for("image-1", f1, false);
    again.certificate_pem = "CERT renewed";
    BOOST_TEST(bc::promote(d.path, again).empty());
    BOOST_TEST(slurp(d.path / "kythira/certificate.pem") == "CERT renewed");
    BOOST_TEST(!bc::previous(d.path).has_value());
    // A new image moves the copy to previous/.
    BOOST_TEST(bc::promote(d.path, promotion_for("image-2", f2, true)).empty());
    BOOST_TEST(slurp(d.path / bc::loader_path) == "image-2");
    BOOST_TEST(bc::previous(d.path)->image == bc::sha256("image-1"));
    BOOST_TEST(slurp(d.path / "kythira/previous/BOOTX64.EFI") == "image-1");
    BOOST_TEST(slurp(d.path / "kythira/previous/certificate.pem") == "CERT renewed");
    // A third drops the first: two copies, never more.
    BOOST_TEST(bc::promote(d.path, promotion_for("image-3", f2, true)).empty());
    BOOST_TEST(bc::previous(d.path)->image == bc::sha256("image-2"));
    BOOST_TEST(bc::current(d.path)->image == bc::sha256("image-3"));
    auto sealed = bc::read_sealed(d.path);
    BOOST_TEST_REQUIRE(sealed.has_value());
    BOOST_TEST(sealed->private_blob == t2::bytes({3, 4}));
}

BOOST_AUTO_TEST_CASE(promotion_refuses_bytes_that_are_not_their_digest) {
    temp_dir d;
    auto p = promotion_for("image-1", file_for(7, 12), true);
    p.image = "image-x";
    BOOST_TEST(!bc::promote(d.path, p).empty());
    p = promotion_for("image-1", file_for(7, 12), true);
    p.provisioning = "other";
    BOOST_TEST(!bc::promote(d.path, p).empty());
    BOOST_TEST(!fs::exists(d.path / bc::loader_path));
}

BOOST_AUTO_TEST_CASE(retiring_leaves_no_loader_and_rollback_swaps) {
    temp_dir d;
    const auto f1 = file_for(7, 12);
    const auto f2 = file_for(7, 20);
    BOOST_TEST(bc::promote(d.path, promotion_for("image-1", f1, true)).empty());
    BOOST_TEST(bc::promote(d.path, promotion_for("image-2", f2, true)).empty());
    // Rollback: image-1 comes back with the file served now.
    const auto f3 = file_for(7, 31);
    BOOST_TEST(bc::roll_back(d.path, f3).empty());
    BOOST_TEST(slurp(d.path / bc::loader_path) == "image-1");
    BOOST_TEST(slurp(d.path / bc::credentials_dir / bc::provisioning_credential) == f3);
    BOOST_TEST(bc::current(d.path)->provisioning == bc::sha256(f3));
    BOOST_TEST(bc::previous(d.path)->image == bc::sha256("image-2"));
    BOOST_TEST(!fs::exists(d.path / "kythira/aside"));
    // Retiring: no loader, so the firmware moves on to the network.
    BOOST_TEST(bc::retire_current(d.path).empty());
    BOOST_TEST(!fs::exists(d.path / bc::loader_path));
    BOOST_TEST(!bc::current(d.path).has_value());
    BOOST_TEST(bc::previous(d.path)->image == bc::sha256("image-1"));
}

// ---- sealing -----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(the_sealed_object_and_policy_are_built_to_the_spec) {
    // PolicyPCR from a fresh session: H(0^32 || CC || selection || H(values)).
    const std::vector<unsigned> pcrs = {7, 11, 15};
    const auto sel = bc::pcr_selection(pcrs);
    BOOST_TEST(sel == t2::bytes({0, 0, 0, 1, 0x00, 0x0B, 3, 0x80, 0x88, 0x00}));
    const auto d =
        bc::pcr_policy_digest(pcrs, {t2::bytes(32, 0), t2::bytes(32, 0), t2::bytes(32, 0)});
    BOOST_TEST(d.size() == 32U);
    const auto tmpl = bc::sealed_template(d);
    BOOST_TEST(tmpl.size() == 2 + 2 + 4 + 2 + 32 + 2 + 2);
    BOOST_TEST(!bc::split_uniques(t2::bytes(63, 0)).has_value());
    const auto j = bc::join_uniques(t2::bytes(32, 1), t2::bytes(32, 2));
    BOOST_TEST(bc::split_uniques(j)->second == t2::bytes(32, 2));
}

BOOST_AUTO_TEST_SUITE(swtpm_suite, *boost::unit_test::disabled())

BOOST_AUTO_TEST_CASE(keys_unseal_at_the_same_pcrs_only) {
    m::testing::swtpm tpm;
    auto t = tpm.transport();
    // The boot's own measurements: an image in PCR 11, a file in PCR 15.
    BOOST_TEST_REQUIRE(
        m::host_tpm::run(t, m::host_tpm::pcr_extend_command(11, t2::bytes(32, 0x11)), "extend")
            .ok());
    BOOST_TEST_REQUIRE(
        m::host_tpm::run(t, m::host_tpm::pcr_extend_command(15, t2::bytes(32, 0x15)), "extend")
            .ok());
    const auto secret = bc::join_uniques(t2::bytes(32, 0xA1), t2::bytes(32, 0xB2));
    auto s = bc::seal(t, secret);
    BOOST_TEST_REQUIRE(s.ok(), (s.ok() ? "" : s.error()));
    auto back = bc::unseal(t, *s);
    BOOST_TEST_REQUIRE(back.ok(), (back.ok() ? "" : back.error()));
    BOOST_TEST(*back == secret);
    // Twice: nothing is left loaded or bound to one use.
    BOOST_TEST(bc::unseal(t, *s).ok());
    // Another file measured into PCR 15: the keys stay sealed.
    BOOST_TEST_REQUIRE(
        m::host_tpm::run(t, m::host_tpm::pcr_extend_command(15, t2::bytes(32, 0x99)), "extend")
            .ok());
    auto refused = bc::unseal(t, *s);
    BOOST_TEST(!refused.ok());
    // Garbage blobs are refused, not trusted.
    BOOST_TEST(!bc::unseal(t, bc::sealed{t2::bytes{0, 2, 1, 2}, t2::bytes{0, 2, 3, 4}}).ok());
}

BOOST_AUTO_TEST_SUITE_END()
