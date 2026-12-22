// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_node's file contract with ak-khold (.kiro/specs/khold-block-service/
// task 13; antikythera src/khold/node_process.hpp): controller keys, signed
// layouts read from the layout directory (verified, for this server and
// this file's volume, newer epochs only) and reports written to the report
// directory in name order.

#define BOOST_TEST_MODULE khold_node_files_test
#include <boost/test/unit_test.hpp>

#include <kythira/khold/node/ed25519.hpp>
#include <kythira/khold/node/file_contract.hpp>

#include "khold_test_layout.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace kn = kythira::khold::node;
namespace proto = ak::proto;
namespace fs = std::filesystem;

namespace {

auto seed(std::uint8_t b) -> kn::Ed25519Seed {
    kn::Ed25519Seed s{};
    s.fill(std::byte{b});
    return s;
}

struct TempDir {
    fs::path path;
    TempDir() {
        std::random_device rd;
        path = fs::temp_directory_path() / ("khold_node_files_" + std::to_string(rd()));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
};

auto write(const fs::path& p, const std::vector<std::byte>& bytes) -> void {
    const auto tmp = p.parent_path() / ".partial";
    {
        std::ofstream out{tmp, std::ios::binary | std::ios::trunc};
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    fs::rename(tmp, p);
}

auto layout(std::uint64_t epoch, std::uint64_t server = 1) -> proto::VolumeLayout {
    auto l = khold_test::layout(epoch, 1024, 4096, 1U << 16U, 1);
    l.server_id = server;
    return l;
}

}  // namespace

BOOST_AUTO_TEST_CASE(keys_parse_and_verify, *boost::unit_test::timeout(30)) {
    const kn::KeySigner signer{seed(7)};
    BOOST_REQUIRE(signer.valid());
    const auto pub = signer.public_key();
    std::string hex;
    for (const auto b : pub) {
        static constexpr const char* digits = "0123456789abcdef";
        hex.push_back(digits[std::to_integer<unsigned>(b) >> 4U]);
        hex.push_back(digits[std::to_integer<unsigned>(b) & 0xFU]);
    }
    BOOST_CHECK(kn::parse_key_hex("  " + hex + "\n") == pub);
    BOOST_CHECK(!kn::parse_key_hex(hex.substr(1)).has_value());
    BOOST_CHECK(!kn::parse_key_hex(std::string(64, 'z')).has_value());

    TempDir d;
    {
        std::ofstream{d.path / "k.hex"} << hex << "\n";
        std::ofstream raw{d.path / "k.raw", std::ios::binary};
        raw.write(reinterpret_cast<const char*>(pub.data()), pub.size());
    }
    BOOST_CHECK(kn::read_key_file(d.path / "k.hex") == pub);
    BOOST_CHECK(kn::read_key_file(d.path / "k.raw") == pub);
    BOOST_CHECK(!kn::read_key_file(d.path / "missing").has_value());

    kn::KeyRing ring;
    BOOST_CHECK(!ring.add(proto::no_key_id, pub));
    BOOST_REQUIRE(ring.add(1, pub));
    const auto frame = signer.sign_layout(layout(1));
    BOOST_REQUIRE(frame.has_value());
    const auto decoded = proto::decode_volume_layout(*frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_CHECK(ring.verify_layout(*frame, *decoded));
    auto tampered = *frame;
    tampered[20] ^= std::byte{1};
    BOOST_CHECK(!ring.verify_layout(tampered, *decoded));
    // Signed by another key under the same ID.
    const kn::KeySigner other{seed(9)};
    BOOST_CHECK(!ring.verify_layout(*other.sign_layout(layout(1)), *decoded));
}

// Main's Build & Test (g++-14, x64) on the bit63 runner failed the case
// below at "an older epoch is refused": the rewrite landed in the same
// timestamp tick as the one before, with the same size, so the old
// (mtime, size) stamp said nothing changed. Here the replacement keeps the
// inode and the mtime outright, which only the bytes can tell apart.
BOOST_AUTO_TEST_CASE(the_inbox_sees_a_same_tick_same_size_replacement,
                     *boost::unit_test::timeout(30)) {
    TempDir d;
    const kn::KeySigner signer{seed(3)};
    kn::KeyRing ring;
    BOOST_REQUIRE(ring.add(khold_test::key_id, signer.public_key()));
    kn::LayoutInbox inbox{d.path, 1, ring};
    const auto name = d.path / kn::layout_file_name(khold_test::volume_id);
    const auto in_place = [&](const std::vector<std::byte>& bytes) {
        const auto before = fs::last_write_time(name);
        {
            std::ofstream out{name, std::ios::binary | std::ios::trunc};
            out.write(reinterpret_cast<const char*>(bytes.data()),
                      static_cast<std::streamsize>(bytes.size()));
        }
        fs::last_write_time(name, before);
    };

    write(name, *signer.sign_layout(layout(2)));
    BOOST_REQUIRE_EQUAL(inbox.scan().size(), 1U);
    const auto newer = *signer.sign_layout(layout(3));
    BOOST_REQUIRE_EQUAL(newer.size(), signer.sign_layout(layout(2))->size());
    in_place(newer);
    auto got = inbox.scan();
    BOOST_REQUIRE_EQUAL(got.size(), 1U);
    BOOST_CHECK_EQUAL(got[0].layout.epoch, 3U);
    // Re-reading an unchanged racy file counts nothing.
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().stale, 0U);
    in_place(*signer.sign_layout(layout(1)));
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().stale, 1U);
}

BOOST_AUTO_TEST_CASE(the_inbox_takes_only_new_verified_layouts_for_this_server,
                     *boost::unit_test::timeout(30)) {
    TempDir d;
    const kn::KeySigner signer{seed(3)};
    kn::KeyRing ring;
    BOOST_REQUIRE(ring.add(khold_test::key_id, signer.public_key()));
    kn::LayoutInbox inbox{d.path, 1, ring};
    BOOST_CHECK(inbox.scan().empty());

    const auto name = d.path / kn::layout_file_name(khold_test::volume_id);
    BOOST_CHECK_EQUAL(name.filename().string(), "0000000000005601.vlay");
    write(name, *signer.sign_layout(layout(2)));
    auto got = inbox.scan();
    BOOST_REQUIRE_EQUAL(got.size(), 1U);
    BOOST_CHECK_EQUAL(got[0].layout.epoch, 2U);
    BOOST_CHECK(inbox.newest(khold_test::volume_id) != nullptr);
    // Unchanged: nothing new, nothing counted.
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().stale, 0U);

    // An older epoch is refused; a newer one taken.
    write(name, *signer.sign_layout(layout(1)));
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().stale, 1U);
    write(name, *signer.sign_layout(layout(3)));
    got = inbox.scan();
    BOOST_REQUIRE_EQUAL(got.size(), 1U);
    BOOST_CHECK_EQUAL(got[0].layout.epoch, 3U);
    BOOST_CHECK(got[0].frame == *signer.sign_layout(layout(3)));

    // For another server, under a bad signature, an unknown key, in a
    // file named for another volume, or not a frame at all: refused.
    write(name, *signer.sign_layout(layout(4, 2)));
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().wrong_server, 1U);
    auto bad = *signer.sign_layout(layout(5));
    bad.back() ^= std::byte{1};
    write(name, bad);
    BOOST_CHECK(inbox.scan().empty());
    auto unknown = layout(6);
    unknown.key_id = 9;
    write(name, *signer.sign_layout(unknown));
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().bad_signature, 2U);
    write(d.path / kn::layout_file_name(0x77), *signer.sign_layout(layout(7)));
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().wrong_volume, 1U);
    write(d.path / kn::layout_file_name(0x78), {std::byte{1}, std::byte{2}});
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().bad_frame, 1U);
    // Files that are not .vlay are not read.
    write(d.path / "notes.txt", {std::byte{1}});
    BOOST_CHECK(inbox.scan().empty());
    BOOST_CHECK_EQUAL(inbox.stats().accepted, 2U);
    BOOST_CHECK_EQUAL(inbox.newest(khold_test::volume_id)->layout.epoch, 3U);
}

BOOST_AUTO_TEST_CASE(reports_go_out_in_name_order_across_restarts, *boost::unit_test::timeout(30)) {
    TempDir d;
    const auto dir = d.path / "reports";
    {
        kn::ReportOutbox out{dir, 5};
        proto::GroupFault f;
        f.volume_id = 1;
        f.group_id = 2;
        f.epoch = 3;
        f.suspect = 5;
        f.kind = proto::GroupFaultKind::media_error;
        BOOST_REQUIRE(out.put(f));
        proto::GroupStatus s;
        s.entries.push_back({.volume_id = 1, .group_id = 2, .epoch = 3});
        BOOST_REQUIRE(out.put(s));
        BOOST_CHECK_EQUAL(out.written(), 2U);
    }
    // A write a crash cut short is cleared; numbering goes on.
    {
        std::ofstream{dir / ".tmp-00000000000000000009"} << "x";
    }
    kn::ReportOutbox again{dir, 5};
    BOOST_CHECK(!fs::exists(dir / ".tmp-00000000000000000009"));
    BOOST_REQUIRE(again.put(proto::GroupStatus{}));
    std::vector<std::string> names;
    for (const auto& e : fs::directory_iterator{dir}) {
        names.push_back(e.path().filename().string());
    }
    std::ranges::sort(names);
    BOOST_REQUIRE_EQUAL(names.size(), 3U);
    BOOST_CHECK_EQUAL(names[0], "00000000000000000001.rpt");
    BOOST_CHECK_EQUAL(names[2], "00000000000000000003.rpt");
    std::ifstream in{dir / names[0], std::ios::binary};
    const std::string raw{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    std::vector<std::byte> bytes(raw.size());
    std::ranges::transform(raw, bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
    const auto r = proto::decode_report(bytes);
    BOOST_REQUIRE(r.has_value());
    BOOST_CHECK_EQUAL(r->server_id, 5U);
    const auto* f = std::get_if<proto::GroupFault>(&r->body);
    BOOST_REQUIRE(f != nullptr);
    BOOST_CHECK(f->kind == proto::GroupFaultKind::media_error);
}
