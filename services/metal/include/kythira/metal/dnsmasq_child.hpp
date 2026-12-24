// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The boot node's dnsmasq (Requirement 4.4): the configuration
// `dnsmasq_config` writes from the boot snapshot, the iPXE binary in the
// TFTP root, and dnsmasq kept running as a supervised child. dnsmasq reads
// its configuration only at start, so a change to what it serves restarts
// it; a snapshot that changes nothing dnsmasq reads (another host's entry,
// the registry position in the header) leaves it running.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/supervised_child.hpp>

#include <cstdint>
#include <string_view>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace kythira::metal {

class dnsmasq_child {
public:
    struct settings {
        /// The dnsmasq binary.
        std::filesystem::path binary = "/usr/sbin/dnsmasq";
        /// The LAN side; `tftp_root` is created and holds only the iPXE
        /// binary.
        dnsmasq_settings lan;
        /// Where the configuration is written.
        std::filesystem::path conf_file;
        /// The iPXE binary copied into the TFTP root as `lan.ipxe_file`.
        std::filesystem::path ipxe_binary;
    };

    dnsmasq_child(settings s, boot_config cfg, supervised_child::timing t = {})
        : _s(std::move(s)), _cfg(std::move(cfg)), _child("dnsmasq", arguments(_s), t) {}

    /// Why these settings cannot run dnsmasq, or nothing.
    [[nodiscard]] static auto fault(const settings& s) -> std::optional<std::string> {
        if (auto e = dnsmasq_settings_fault(s.lan)) {
            return e;
        }
        if (s.binary.empty() || !s.binary.is_absolute()) {
            return "the dnsmasq binary must be an absolute path";
        }
        if (s.conf_file.empty()) {
            return "no configuration file";
        }
        if (s.ipxe_binary.empty()) {
            return "TFTP serves the iPXE binary, and none is configured";
        }
        return std::nullopt;
    }

    /// One pass with what the boot node serves now (or nothing yet):
    /// writes and (re)starts on a change, and keeps dnsmasq running.
    auto pass(const boot_snapshot* s, std::int64_t now_ms) -> void {
        if (s != nullptr) {
            auto text = dnsmasq_config(*s, _cfg, _s.lan);
            if (body(text) != body(_written)) {
                if (auto e = write(text)) {
                    _last_error = *e;
                } else {
                    _written = std::move(text);
                    ++_writes;
                    _last_error.clear();
                    if (auto e2 = _child.restart(now_ms)) {
                        _last_error = *e2;
                    }
                }
            }
        }
        if (!_written.empty()) {
            (void)_child.poll(now_ms);
        }
    }

    auto stop() -> void { _child.stop(); }

    [[nodiscard]] auto child() const -> const supervised_child& { return _child; }
    /// How many times a new configuration was written.
    [[nodiscard]] auto writes() const -> std::uint64_t { return _writes; }
    [[nodiscard]] auto written() const -> const std::string& { return _written; }
    [[nodiscard]] auto last_error() const -> const std::string& { return _last_error; }

    /// The command line: the written configuration alone (not
    /// /etc/dnsmasq.conf), in the foreground, logging to stderr, no pid
    /// file.
    [[nodiscard]] static auto arguments(const settings& s) -> std::vector<std::string> {
        return {s.binary.string(), "--keep-in-foreground", "--log-facility=-", "--pid-file",
                "--conf-file=" + s.conf_file.string()};
    }

private:
    /// The configuration without its two header lines, which name the
    /// registry position and change on every entry.
    [[nodiscard]] static auto body(const std::string& text) -> std::string_view {
        std::string_view v(text);
        for (int i = 0; i < 2 && !v.empty() && v.front() == '#'; ++i) {
            const auto nl = v.find('\n');
            v = nl == std::string_view::npos ? std::string_view() : v.substr(nl + 1);
        }
        return v;
    }

    auto write(const std::string& text) -> std::optional<std::string> {
        std::error_code ec;
        const std::filesystem::path root(_s.lan.tftp_root);
        std::filesystem::create_directories(root, ec);
        if (ec) {
            return "cannot create the TFTP root: " + ec.message();
        }
        const auto ipxe = root / _s.lan.ipxe_file;
        std::filesystem::copy_file(_s.ipxe_binary, ipxe,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            return "cannot copy the iPXE binary into the TFTP root: " + ec.message();
        }
        if (_s.conf_file.has_parent_path()) {
            std::filesystem::create_directories(_s.conf_file.parent_path(), ec);
        }
        auto tmp = _s.conf_file;
        tmp += ".tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            out << text;
            if (!out.flush()) {
                return "cannot write " + tmp.string();
            }
        }
        std::filesystem::rename(tmp, _s.conf_file, ec);
        if (ec) {
            return "cannot replace " + _s.conf_file.string() + ": " + ec.message();
        }
        return std::nullopt;
    }

    settings _s;
    boot_config _cfg;
    supervised_child _child;
    std::string _written;
    std::uint64_t _writes = 0;
    std::string _last_error;
};

}  // namespace kythira::metal
