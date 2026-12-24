// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The wipe image's report on the wire (task 12b, Requirements 11.2 and
// 11.4): JSON the wipe image posts to its boot node's surface
// (`POST /v1/wipe`), which the boot node relays unchanged to the data
// layer (`/kythira-metal/v1/boot/wipe` on the uplink, or the registry
// itself beside it).
//
// ```
// {"HostId": 7, "Seq": 12, "Token": "<64 hex digits>", "TpmCleared": true,
//  "Drives": [{"Serial": "S1", "KeyDestroyed": true, "Method": "crypto_erase",
//              "Sanitized": true, "Detail": ""}]}
// ```
//
// The host's certificate was revoked on the way into `wiping`, so the
// report is not signed: the token from the wipe boot's provisioning file
// stands in for it. The registry checks the token (`report_wipe_command`)
// and spends it, so a report is taken once.

#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/host_checks_wire.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/wipe_report.hpp>

#include <boost/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace kythira::metal {

/// The largest wipe report the boot surface and the data layer read: 256
/// drives with their longest serials and details fit well inside it.
inline constexpr std::size_t max_wipe_body = std::size_t{256} << 10U;

/// A report and the wipe step it finishes.
struct wipe_submission {
    std::uint64_t host_id = 0;
    std::uint64_t seq = 0;
    bytes token;
    wipe_report report;

    friend auto operator==(const wipe_submission&, const wipe_submission&) -> bool = default;
};

namespace wipe_detail {

/// `text` as bytes when it is exactly `size` bytes of hex, else nothing.
[[nodiscard]] inline auto unhex(std::string_view text, std::size_t size) -> std::optional<bytes> {
    if (text.size() != size * 2) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    bytes out(size);
    for (std::size_t i = 0; i < size; ++i) {
        const int hi = nibble(text[2 * i]);
        const int lo = nibble(text[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

}  // namespace wipe_detail

[[nodiscard]] inline auto encode_wipe_json(const wipe_submission& s) -> std::string {
    namespace json = boost::json;
    json::array drives;
    for (const auto& d : s.report.drives) {
        drives.push_back(json::object{{"Serial", d.serial},
                                      {"KeyDestroyed", d.key_destroyed},
                                      {"Method", to_string(d.method)},
                                      {"Sanitized", d.sanitized},
                                      {"Detail", d.detail}});
    }
    return json::serialize(json::object{{"HostId", s.host_id},
                                        {"Seq", s.seq},
                                        {"Token", api_detail::hex(s.token)},
                                        {"TpmCleared", s.report.tpm_cleared},
                                        {"Drives", std::move(drives)}});
}

/// The report, or why it is not one (its fields, then `wipe_report_fault`).
[[nodiscard]] inline auto decode_wipe_json(std::string_view body)
    -> tpm2::decoded<wipe_submission> {
    namespace cd = checks_detail;
    using result = tpm2::decoded<wipe_submission>;
    if (body.size() > max_wipe_body) {
        return result::fail("body is larger than 256 KiB");
    }
    auto o = cd::parse(body);
    if (!o) {
        return result::fail(o.error());
    }
    detail::fields f(*o, "");
    wipe_submission s;
    s.host_id = f.u64("HostId");
    s.seq = f.u64("Seq");
    const auto token = f.string("Token");
    s.report.tpm_cleared = f.boolean("TpmCleared");
    cd::objects(f, "Drives", wipe_limits::drives, [&](detail::fields& d) {
        wiped_drive w;
        w.serial = d.string("Serial");
        w.key_destroyed = d.boolean("KeyDestroyed");
        const auto method = d.string("Method");
        w.sanitized = d.boolean("Sanitized");
        if (d.has("Detail")) {
            w.detail = d.string("Detail");
        }
        if (auto m = parse_sanitize_method(method)) {
            w.method = *m;
        } else {
            d.fault("Method", "is not none, crypto_erase, block_erase or ata_secure_erase");
        }
        s.report.drives.push_back(std::move(w));
    });
    if (auto e = f.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (s.host_id == 0) {
        return result::fail("HostId is 0");
    }
    auto t = wipe_detail::unhex(token, wipe_limits::token);
    if (!t) {
        return result::fail("Token is not 64 hex digits");
    }
    s.token = std::move(*t);
    if (auto e = wipe_report_fault(s.report)) {
        return result::fail(*e);
    }
    return s;
}

/// Takes a wipe report (`body`), relayed by `boot_node` or, beside the
/// data layer, by none, and commits it, finishing the host's wipe step
/// (`report_wipe_command`). The registry judges the token.
[[nodiscard]] inline auto accept_wipe(registry_access& registry, std::string_view body,
                                      const std::optional<std::string>& boot_node,
                                      std::int64_t now_ms) -> checks_answer {
    auto s = decode_wipe_json(body);
    if (!s) {
        return {.status = 400, .detail = s.error()};
    }
    std::optional<host_record> h;
    if (!registry.read([&](const registry_state_machine<>& sm) {
            if (const auto* p = sm.host(s->host_id)) {
                h = *p;
            }
        })) {
        return {.status = 503, .detail = "the registry is unreachable"};
    }
    if (!h) {
        return {.status = 404, .detail = "no such host"};
    }
    if (boot_node && h->boot_node != *boot_node) {
        return {.status = 403, .detail = "the host is not this boot node's"};
    }
    auto sub = std::move(s).value();
    const auto id = sub.host_id;
    const auto seq = sub.seq;
    const auto r = registry.propose(
        {.now_ms = now_ms,
         .actor = boot_node ? "wipe-image/" + std::to_string(id) + " via boot-node/" + *boot_node
                            : "wipe-image/" + std::to_string(id),
         .op = report_wipe_command{.host_id = id,
                                   .seq = seq,
                                   .token = std::move(sub.token),
                                   .report = std::move(sub.report)}});
    if (!r) {
        return {.status = 503, .detail = "the report did not commit; send it again"};
    }
    if (r->status == registry_status::forbidden) {
        return {.status = 403, .detail = r->detail};
    }
    if (!r->ok()) {
        return {.status = 409, .detail = r->detail};
    }
    checks_answer out{.status = 503, .outcome = {}, .detail = "the registry is unreachable"};
    (void)registry.read([&](const registry_state_machine<>& sm) {
        const auto* p = sm.host(id);
        if (p == nullptr) {
            return;
        }
        if (p->step.seq == seq) {
            out = {.status = 200,
                   .outcome = p->step.status == step_status::failed ? "failed" : "done",
                   .detail = p->step.detail};
        } else if (p->state == host_state::failed) {
            out = {.status = 200, .outcome = "failed", .detail = p->failure_reason};
        } else {
            out = {.status = 200, .outcome = "done", .detail = {}};
        }
    });
    return out;
}

}  // namespace kythira::metal
