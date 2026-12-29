// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// khold_node's side of the file contract with antikythera's ak-khold role
// (antikythera src/khold/node_process.hpp; .kiro/specs/khold-block-service/
// tasks 13 and 17), which keeps the two programs from linking each other:
//
//   LayoutInbox   reads layout_dir/<volume as 16 hex digits>.vlay, each the
//                 controller's signed VolumeLayout frame for this server
//                 (ak-khold writes it through a temporary file and a
//                 rename). Every frame is decoded strictly, its signature
//                 checked under its key_id against the node's KeyRing, and
//                 it must name this server and the file's volume; then only
//                 an epoch newer than the last one taken for that volume is
//                 handed out. Refusals are counted and the file is tried
//                 again only once it changes: its stamp (mtime, device,
//                 inode, size) differs, or, while its mtime is too recent
//                 to tell a same-tick replacement apart, its bytes do.
//   OpInbox       takes op_dir/<anything>.vop, each one controller-signed
//                 VolumeOp frame for this server (task 27f: the snapshot
//                 cut and upload ops), written the same way through a
//                 temporary name not ending in .vop and a rename. An op is
//                 an instruction, not state, so each file is read once, in
//                 name order, and deleted; a frame that decodes, verifies
//                 under the KeyRing and names this server is handed out,
//                 anything else is counted and dropped. Repeats are the
//                 server's to absorb (an op_id it has answered is answered
//                 again, not run again), so a crash between reading a file
//                 and deleting it costs nothing.
//   ReportOutbox  writes encoded proto::Report frames to report_dir, each
//                 through a temporary name not ending in .rpt and a rename
//                 to <20-digit counter>.rpt, so name order is write order;
//                 the counter starts past the newest name already there.
//                 ak-khold renumbers the reports and deletes each file it
//                 has read.
//
// Plain POSIX files (std::filesystem), single-threaded.

#include "kythira/khold/node/ed25519.hpp"

#include <kythira/khold/khold_proto.hpp>

#include <raft/file_stamp.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::khold::node {

// The name a volume's layout has in layout_dir (ak::khold::layout_file_name).
[[nodiscard]] inline auto layout_file_name(std::uint64_t volume_id) -> std::string {
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(volume_id));
    return std::string{buf} + ".vlay";
}

struct LayoutInboxStats {
    std::uint64_t accepted{0};
    std::uint64_t stale{0};          // not newer than the epoch already taken
    std::uint64_t bad_frame{0};      // did not decode
    std::uint64_t bad_signature{0};  // unknown key or a signature that fails
    std::uint64_t wrong_server{0};   // signed for another server
    std::uint64_t wrong_volume{0};   // the file's name names another volume
    std::uint64_t unreadable{0};
};

class LayoutInbox {
public:
    struct Layout {
        proto::VolumeLayout layout;
        std::vector<std::byte> frame;  // exactly as signed
    };

    LayoutInbox(std::filesystem::path dir, std::uint64_t server_id, const KeyRing& keys)
        : _dir{std::move(dir)}, _server_id{server_id}, _keys{&keys} {}

    // The layouts that are new since the last scan, oldest volume first.
    [[nodiscard]] auto scan() -> std::vector<Layout> {
        std::vector<Layout> out;
        std::error_code ec;
        std::vector<std::filesystem::path> files;
        for (const auto& e : std::filesystem::directory_iterator{_dir, ec}) {
            if (e.path().extension() == ".vlay") {
                files.push_back(e.path());
            }
        }
        std::ranges::sort(files);
        for (const auto& p : files) {
            const auto stamp = kythira::file_stamp_of(p.string());
            if (!stamp) {
                continue;  // gone between the listing and now
            }
            const auto [it, first] = _seen.try_emplace(p.filename().string());
            auto& seen = it->second;
            if (!first && seen.stamp == *stamp && !seen.racy) {
                continue;
            }
            auto bytes = read(p);
            const bool unchanged = !first && seen.stamp == *stamp && bytes == seen.bytes;
            seen.stamp = *stamp;
            seen.racy = racy(*stamp);
            if (unchanged) {
                continue;
            }
            seen.bytes = bytes;
            if (!bytes) {
                ++_stats.unreadable;
                continue;
            }
            if (auto l = take(p, std::move(*bytes))) {
                out.push_back(std::move(*l));
            }
        }
        return out;
    }

    // The newest layout taken for `volume`.
    [[nodiscard]] auto newest(std::uint64_t volume) const -> const Layout* {
        const auto it = _newest.find(volume);
        return it == _newest.end() ? nullptr : &it->second;
    }
    [[nodiscard]] auto volumes() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> v;
        for (const auto& [id, _] : _newest) {
            v.push_back(id);
        }
        return v;
    }
    [[nodiscard]] auto stats() const -> const LayoutInboxStats& { return _stats; }

private:
    // A file as last read. Where timestamps advance once per kernel tick,
    // ak-khold's next rename can land in the same tick with a frame of the
    // same size (a new epoch usually is) and the inode just freed, so the
    // stamp alone does not change. While the mtime is within racy_window of
    // the read, the file is read again each scan and its bytes compared,
    // as git does for "racily clean" index entries.
    struct Seen {
        kythira::file_stamp stamp;
        std::optional<std::vector<std::byte>> bytes;
        bool racy{false};
    };

    static constexpr std::chrono::seconds racy_window{2};

    [[nodiscard]] static auto racy(const kythira::file_stamp& s) -> bool {
        const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        return now - s.mtime_ns < std::chrono::nanoseconds{racy_window}.count();
    }

    [[nodiscard]] static auto read(const std::filesystem::path& p)
        -> std::optional<std::vector<std::byte>> {
        std::ifstream in{p, std::ios::binary};
        if (!in) {
            return std::nullopt;
        }
        const std::string raw{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
        std::vector<std::byte> frame(raw.size());
        std::ranges::transform(raw, frame.begin(),
                               [](char c) { return static_cast<std::byte>(c); });
        return frame;
    }

    [[nodiscard]] auto take(const std::filesystem::path& p, std::vector<std::byte> frame)
        -> std::optional<Layout> {
        auto l = proto::decode_volume_layout(frame);
        if (!l) {
            ++_stats.bad_frame;
            return std::nullopt;
        }
        if (!_keys->verify_layout(frame, *l)) {
            ++_stats.bad_signature;
            return std::nullopt;
        }
        if (l->server_id != _server_id) {
            ++_stats.wrong_server;
            return std::nullopt;
        }
        if (p.filename().string() != layout_file_name(l->volume_id)) {
            ++_stats.wrong_volume;
            return std::nullopt;
        }
        const auto it = _newest.find(l->volume_id);
        if (it != _newest.end() && it->second.layout.epoch >= l->epoch) {
            ++_stats.stale;
            return std::nullopt;
        }
        ++_stats.accepted;
        Layout taken{std::move(*l), std::move(frame)};
        _newest[taken.layout.volume_id] = taken;
        return taken;
    }

    std::filesystem::path _dir;
    std::uint64_t _server_id;
    const KeyRing* _keys;
    std::map<std::string, Seen> _seen;
    std::map<std::uint64_t, Layout> _newest;
    LayoutInboxStats _stats;
};

struct OpInboxStats {
    std::uint64_t accepted{0};
    std::uint64_t bad_frame{0};      // did not decode (or is not one frame long)
    std::uint64_t bad_signature{0};  // unknown key or a signature that fails
    std::uint64_t wrong_server{0};   // signed for another server
    std::uint64_t unreadable{0};
    std::uint64_t undeletable{0};  // taken, but the file could not be deleted
};

class OpInbox {
public:
    OpInbox(std::filesystem::path dir, std::uint64_t server_id, const KeyRing& keys)
        : _dir{std::move(dir)}, _server_id{server_id}, _keys{&keys} {}

    // The ops written since the last scan, in file name order.
    [[nodiscard]] auto scan() -> std::vector<proto::VolumeOp> {
        std::vector<proto::VolumeOp> out;
        std::error_code ec;
        std::vector<std::filesystem::path> files;
        for (const auto& e : std::filesystem::directory_iterator{_dir, ec}) {
            if (e.path().extension() == ".vop") {
                files.push_back(e.path());
            }
        }
        std::ranges::sort(files);
        std::map<std::string, kythira::file_stamp> kept;
        for (const auto& p : files) {
            const auto name = p.filename().string();
            const auto stamp = kythira::file_stamp_of(p.string());
            if (!stamp) {
                // Gone between the listing and now, or empty (no stamp):
                // an empty file is no frame.
                if (std::filesystem::remove(p, ec)) {
                    ++_stats.bad_frame;
                }
                continue;
            }
            // A file that could not be deleted is read again only once it
            // changes, so it is not handed out on every scan.
            if (const auto it = _stuck.find(name); it != _stuck.end() && it->second == *stamp) {
                kept.emplace(name, *stamp);
                continue;
            }
            auto op = take(p, stamp->size);
            std::filesystem::remove(p, ec);
            if (ec) {
                ++_stats.undeletable;
                kept.emplace(name, *stamp);
            }
            if (op) {
                out.push_back(std::move(*op));
            }
        }
        _stuck = std::move(kept);
        return out;
    }

    [[nodiscard]] auto stats() const -> const OpInboxStats& { return _stats; }

private:
    [[nodiscard]] auto take(const std::filesystem::path& p, std::int64_t size)
        -> std::optional<proto::VolumeOp> {
        if (size != static_cast<std::int64_t>(proto::volume_op_size)) {
            ++_stats.bad_frame;  // not read: a frame has exactly this length
            return std::nullopt;
        }
        std::ifstream in{p, std::ios::binary};
        std::vector<std::byte> frame(proto::volume_op_size);
        if (!in || !in.read(reinterpret_cast<char*>(frame.data()),
                            static_cast<std::streamsize>(frame.size()))) {
            ++_stats.unreadable;
            return std::nullopt;
        }
        auto op = proto::decode_volume_op(frame);
        if (!op) {
            ++_stats.bad_frame;
            return std::nullopt;
        }
        if (!_keys->verify_volume_op(frame, *op)) {
            ++_stats.bad_signature;
            return std::nullopt;
        }
        if (op->server_id != _server_id) {
            ++_stats.wrong_server;
            return std::nullopt;
        }
        ++_stats.accepted;
        return std::move(*op);
    }

    std::filesystem::path _dir;
    std::uint64_t _server_id;
    const KeyRing* _keys;
    std::map<std::string, kythira::file_stamp> _stuck;
    OpInboxStats _stats;
};

class ReportOutbox {
public:
    // Creates the directory if needed.
    ReportOutbox(std::filesystem::path dir, std::uint64_t server_id)
        : _dir{std::move(dir)}, _server_id{server_id} {
        std::error_code ec;
        std::filesystem::create_directories(_dir, ec);
        for (const auto& e : std::filesystem::directory_iterator{_dir, ec}) {
            const auto name = e.path().filename().string();
            if (e.path().extension() != ".rpt") {
                if (name.starts_with(".tmp-")) {
                    std::filesystem::remove(e.path(), ec);  // a write a crash cut short
                }
                continue;
            }
            std::uint64_t n = 0;
            const auto stem = e.path().stem().string();
            const auto [ptr, err] = std::from_chars(stem.data(), stem.data() + stem.size(), n);
            if (err == std::errc{} && ptr == stem.data() + stem.size()) {
                _next = std::max(_next, n + 1);
            }
        }
    }

    // Writes one report; false if it could not (it is then dropped: the
    // node reports state again on its next period).
    auto put(proto::ReportBody body) -> bool {
        proto::Report r;
        r.server_id = _server_id;
        r.report_seq = _next;
        r.body = std::move(body);
        const auto bytes = proto::encode_report(r);
        if (!bytes) {
            return false;
        }
        char name[32];
        std::snprintf(name, sizeof(name), "%020llu", static_cast<unsigned long long>(_next));
        const auto tmp = _dir / (std::string{".tmp-"} + name);
        const auto final_path = _dir / (std::string{name} + ".rpt");
        {
            std::ofstream out{tmp, std::ios::binary | std::ios::trunc};
            if (!out) {
                return false;
            }
            out.write(reinterpret_cast<const char*>(bytes->data()),
                      static_cast<std::streamsize>(bytes->size()));
            if (!out) {
                return false;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, final_path, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            return false;
        }
        ++_next;
        ++_written;
        return true;
    }

    [[nodiscard]] auto written() const -> std::uint64_t { return _written; }

private:
    std::filesystem::path _dir;
    std::uint64_t _server_id;
    std::uint64_t _next{1};
    std::uint64_t _written{0};
};

}  // namespace kythira::khold::node
