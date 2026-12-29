// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_scale_harness.hpp
/// @brief The scale harness (`.kiro/specs/ec2-controller-scale/` task 1,
///        Requirement 11): many simulated helms against the controller's
///        real state machines, driven by a YAML scenario, measured into a
///        JSON result that CI compares with a stored baseline.
///
/// One `scale_world` is one cell: its servers' groups, the network group,
/// the catalog, the network publisher and its signer, and a `scale_helm`
/// per server speaking the real link (`link_session`, antikythera's record
/// and report codecs). `ec2_sim_fleet` runs one world per process and adds
/// the processes' results up, so 100,000 helms are four processes of
/// 25,000 (Requirement 11.1).
///
/// ### What is real and what is a model
///
/// Real: every command the controller commits (server group, network
/// group, catalog) through its byte codec and state machine; every frame
/// the publisher builds and signs (Ed25519 through OpenSSL, as the local
/// signer does); every record on every link, framed and parsed by
/// antikythera's codecs; placement's choice over `capacity_of` every
/// server record, as `ec2_launch.hpp` does today.
///
/// A model: a `scale_helm` keeps no hull, only what the link and the
/// network role need. It acknowledges what it receives, reports
/// `command_outcome` for every envelope, sends an inventory on each
/// connection, `nat_usage` on its interval, and notes the newest
/// `MapUpdate` version per VNI, which is how a change is seen as live
/// (Requirement 11.2). It does not verify signatures: the harness
/// measures the controller, and a verifier per helm would measure the
/// harness. Raft itself is not run; a commit is one `apply` on the
/// group's state machine, and "committed bytes" counts the command bytes
/// a log would replicate.
///
/// ### Scenarios
///
/// A scenario is a small YAML file (`parse_scenario` reads the subset
/// below: scalars, one level of mapping, lists of mappings):
///
/// ```yaml
/// name: autoscaling-vpc
/// servers: 2000
/// processes: 1
/// duration_s: 20
/// vpcs:
///   - count: 1
///     nics: 4000
/// churn:
///   launch_per_s: 20
///   terminate_per_s: 20
///   target: largest        # or: random
/// usage_interval_s: 10
/// usage_mode: raft         # or: stream (task 10)
/// events:
///   - at_s: 5
///     kind: fleet_restart  # every helm reconnects over `duration_s`
///     duration_s: 2
///   - at_s: 10
///     kind: mass_silence   # `fraction` of the helms go quiet
///     fraction: 0.1
///     duration_s: 20
/// ```
///
/// Time is simulated (`tick_ms`, default 100), so every count is a
/// function of the scenario and its seed and CI can hold it to a
/// threshold; placement latency is wall-clock, because it is the cost of
/// the choice itself.
///
/// ### Results
///
/// `scale_result` is a flat map of named numbers, written as one JSON
/// object. Names ending `_p50_ms`, `_p99_ms` or `_max_ms` merge across
/// processes by maximum, the rest by sum; rates (`_per_s`) are recomputed
/// from the merged counts. The names are the contract the baseline file
/// and `tools/scale_compare.py` share.
///
/// The first baseline is the design on main: per-server signed frames, the
/// ClientToken index and the VNI and MAC counters in the catalog, usage
/// committed with every other report, placement by scanning every server,
/// and no brake on silence (a server silent for `lost_after_s` is declared
/// lost). Later tasks change those and their numbers move against it.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_network_publisher.hpp>
#include <kythira/ec2/ec2_placement.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_silence_tracker.hpp>
#include <kythira/ec2/ec2_stream_refs.hpp>
#include <kythira/ec2/ec2_usage_metering.hpp>
#include <kythira/ec2/ec2_usage_stream.hpp>
#include <kythira/ec2/ec2_vpc_stream_frames.hpp>

#include "helm/mailbox.hpp"
#include "proto/envelope.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2::scale {

// ---- scenarios -------------------------------------------------------------

enum class event_kind : std::uint8_t {
    fleet_restart,  ///< every helm's link drops; they reconnect over the duration
    mass_silence,   ///< a fraction of the helms go quiet for the duration
};

struct scenario_event {
    std::int64_t _at_ms = 0;
    event_kind _kind = event_kind::fleet_restart;
    double _fraction = 1.0;
    std::int64_t _duration_ms = 0;
    friend auto operator==(const scenario_event&, const scenario_event&) -> bool = default;
};

/// `_count` VPCs of `_nics` interfaces each, placed before the run starts.
struct vpc_class {
    std::uint32_t _count = 1;
    std::uint32_t _nics = 1;
    friend auto operator==(const vpc_class&, const vpc_class&) -> bool = default;
};

enum class churn_target : std::uint8_t {
    random,
    largest
};

struct scenario {
    std::string _name = "unnamed";
    std::uint32_t _servers = 100;
    std::uint32_t _processes = 1;
    std::uint32_t _servers_per_rack = 40;
    std::uint32_t _racks_per_spine = 16;
    std::uint32_t _servers_per_group = 1000;  ///< servers per server group
    std::int64_t _duration_ms = 10'000;
    std::int64_t _tick_ms = 100;
    std::vector<vpc_class> _vpcs{};
    double _launch_per_s = 0;     ///< interfaces launched (placed, attached) per second
    double _terminate_per_s = 0;  ///< interfaces detached and deleted per second
    churn_target _target = churn_target::random;
    std::int64_t _usage_interval_ms = 10'000;
    std::int64_t _lost_after_ms = 15'000;
    /// Declaring a server lost asks the silence tracker first (task 11).
    bool _silence_brake = false;
    /// VPCs in stream mode (task 3): one signed delta per change, shared by
    /// the members through outbox references, in place of per-server frames.
    bool _streams = false;
    /// Usage reports on the usage stream (task 10), acknowledged after the
    /// stream write, with unchanged inventories not committed again.
    bool _usage_stream = false;
    std::vector<scenario_event> _events{};
    std::uint64_t _seed = 1;
    friend auto operator==(const scenario&, const scenario&) -> bool = default;
};

namespace detail {

[[nodiscard]] inline auto trim(std::string_view s) -> std::string_view {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

[[nodiscard]] inline auto strip_comment(std::string_view s) -> std::string_view {
    if (const auto at = s.find('#'); at != std::string_view::npos) {
        s = s.substr(0, at);
    }
    return s;
}

[[nodiscard]] inline auto to_number(std::string_view v) -> std::optional<double> {
    double out = 0;
    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), out);
    if (ec != std::errc{} || end != v.data() + v.size() || !std::isfinite(out)) {
        return std::nullopt;
    }
    return out;
}

/// One line of the subset: its indent, whether it starts a list item, and
/// its key and value (the value empty for a mapping that follows).
struct yaml_line {
    std::size_t _number = 0;
    std::size_t _indent = 0;
    bool _item = false;
    std::string_view _key{};
    std::string_view _value{};
};

[[nodiscard]] inline auto lex(std::string_view text)
    -> std::expected<std::vector<yaml_line>, std::string> {
    std::vector<yaml_line> out;
    std::size_t number = 0;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        auto raw = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++number;
        raw = strip_comment(raw);
        if (trim(raw).empty()) {
            continue;
        }
        yaml_line l{._number = number};
        while (l._indent < raw.size() && raw[l._indent] == ' ') {
            ++l._indent;
        }
        if (l._indent < raw.size() && raw[l._indent] == '\t') {
            return std::unexpected("line " + std::to_string(number) + ": tab in indentation");
        }
        auto rest = raw.substr(l._indent);
        if (rest.starts_with("- ")) {
            l._item = true;
            rest.remove_prefix(2);
            l._indent += 2;
        }
        const auto colon = rest.find(':');
        if (colon == std::string_view::npos) {
            return std::unexpected("line " + std::to_string(number) + ": expected `key: value`");
        }
        l._key = trim(rest.substr(0, colon));
        l._value = trim(rest.substr(colon + 1));
        if (l._value.size() >= 2 && (l._value.front() == '"' || l._value.front() == '\'') &&
            l._value.back() == l._value.front()) {
            l._value = l._value.substr(1, l._value.size() - 2);
        }
        out.push_back(l);
    }
    return out;
}

}  // namespace detail

/// Reads a scenario. Unknown keys are refused, so a typo is not a silent
/// default.
[[nodiscard]] inline auto parse_scenario(std::string_view text)
    -> std::expected<scenario, std::string> {
    using detail::to_number;
    auto lines = detail::lex(text);
    if (!lines) {
        return std::unexpected(lines.error());
    }
    scenario s;
    const auto bad = [](const detail::yaml_line& l, std::string what) {
        return std::unexpected("line " + std::to_string(l._number) + ": " + std::move(what));
    };
    const auto& ls = *lines;
    for (std::size_t i = 0; i < ls.size(); ++i) {
        const auto& l = ls[i];
        if (l._indent != 0 || l._item) {
            return bad(l, "unexpected indentation");
        }
        const auto num = [&](double min, double max) -> std::expected<double, std::string> {
            const auto v = to_number(l._value);
            if (!v || *v < min || *v > max) {
                return std::unexpected("line " + std::to_string(l._number) + ": `" +
                                       std::string{l._key} + "` must be a number in [" +
                                       std::to_string(min) + ", " + std::to_string(max) + "]");
            }
            return *v;
        };
        // The lines indented under this one, as (item start?, key, value).
        const auto children = [&]() {
            std::vector<detail::yaml_line> out;
            while (i + 1 < ls.size() && ls[i + 1]._indent > 0) {
                out.push_back(ls[++i]);
            }
            return out;
        };
        const auto key = l._key;
#define KYTHIRA_SCALE_NUM(field, min, max, scale_by)               \
    do {                                                           \
        auto v = num(min, max);                                    \
        if (!v) {                                                  \
            return std::unexpected(v.error());                     \
        }                                                          \
        s.field = static_cast<decltype(s.field)>(*v * (scale_by)); \
    } while (false)
        if (key == "name") {
            s._name = std::string{l._value};
        } else if (key == "servers") {
            KYTHIRA_SCALE_NUM(_servers, 1, 1e7, 1);
        } else if (key == "processes") {
            KYTHIRA_SCALE_NUM(_processes, 1, 256, 1);
        } else if (key == "servers_per_rack") {
            KYTHIRA_SCALE_NUM(_servers_per_rack, 1, 1e4, 1);
        } else if (key == "racks_per_spine") {
            KYTHIRA_SCALE_NUM(_racks_per_spine, 1, 1e4, 1);
        } else if (key == "servers_per_group") {
            KYTHIRA_SCALE_NUM(_servers_per_group, 1, 1e7, 1);
        } else if (key == "duration_s") {
            KYTHIRA_SCALE_NUM(_duration_ms, 0.001, 86'400, 1000);
        } else if (key == "tick_ms") {
            KYTHIRA_SCALE_NUM(_tick_ms, 1, 10'000, 1);
        } else if (key == "usage_interval_s") {
            KYTHIRA_SCALE_NUM(_usage_interval_ms, 0, 86'400, 1000);
        } else if (key == "lost_after_s") {
            KYTHIRA_SCALE_NUM(_lost_after_ms, 0.001, 86'400, 1000);
        } else if (key == "silence_brake") {
            if (l._value == "true" || l._value == "on") {
                s._silence_brake = true;
            } else if (l._value == "false" || l._value == "off") {
                s._silence_brake = false;
            } else {
                return bad(l, "`silence_brake` is true or false");
            }
        } else if (key == "vpc_mode") {
            if (l._value == "stream") {
                s._streams = true;
            } else if (l._value == "frames") {
                s._streams = false;
            } else {
                return bad(l, "`vpc_mode` is frames or stream");
            }
        } else if (key == "usage_mode") {
            if (l._value == "stream") {
                s._usage_stream = true;
            } else if (l._value == "raft") {
                s._usage_stream = false;
            } else {
                return bad(l, "`usage_mode` is raft or stream");
            }
        } else if (key == "seed") {
            KYTHIRA_SCALE_NUM(_seed, 0, 1e15, 1);
        } else if (key == "vpcs") {
            vpc_class cur;
            bool open = false;
            for (const auto& c : children()) {
                if (c._item) {
                    if (open) {
                        s._vpcs.push_back(cur);
                    }
                    cur = {};
                    open = true;
                }
                const auto v = to_number(c._value);
                if (!open || !v || *v < 1 || *v > 1e7) {
                    return bad(c, "a VPC class is `- count: N` and `nics: M`, both positive");
                }
                if (c._key == "count") {
                    cur._count = static_cast<std::uint32_t>(*v);
                } else if (c._key == "nics") {
                    cur._nics = static_cast<std::uint32_t>(*v);
                } else {
                    return bad(c, "unknown VPC class key `" + std::string{c._key} + "`");
                }
            }
            if (open) {
                s._vpcs.push_back(cur);
            }
        } else if (key == "churn") {
            for (const auto& c : children()) {
                if (c._item) {
                    return bad(c, "`churn` is a mapping, not a list");
                }
                if (c._key == "target") {
                    if (c._value == "random") {
                        s._target = churn_target::random;
                    } else if (c._value == "largest") {
                        s._target = churn_target::largest;
                    } else {
                        return bad(c, "`target` is `random` or `largest`");
                    }
                    continue;
                }
                const auto v = to_number(c._value);
                if (!v || *v < 0 || *v > 1e6) {
                    return bad(c, "a churn rate is a number of interfaces per second");
                }
                if (c._key == "launch_per_s") {
                    s._launch_per_s = *v;
                } else if (c._key == "terminate_per_s") {
                    s._terminate_per_s = *v;
                } else {
                    return bad(c, "unknown churn key `" + std::string{c._key} + "`");
                }
            }
        } else if (key == "events") {
            std::optional<scenario_event> cur;
            const auto flush = [&]() {
                if (cur) {
                    s._events.push_back(*cur);
                }
            };
            for (const auto& c : children()) {
                if (c._item) {
                    flush();
                    cur = scenario_event{};
                }
                if (!cur) {
                    return bad(c, "an event starts with `- `");
                }
                if (c._key == "kind") {
                    if (c._value == "fleet_restart") {
                        cur->_kind = event_kind::fleet_restart;
                    } else if (c._value == "mass_silence") {
                        cur->_kind = event_kind::mass_silence;
                    } else {
                        return bad(c, "`kind` is `fleet_restart` or `mass_silence`");
                    }
                    continue;
                }
                const auto v = to_number(c._value);
                if (!v || *v < 0) {
                    return bad(c, "`" + std::string{c._key} + "` must be a non-negative number");
                }
                if (c._key == "at_s") {
                    cur->_at_ms = static_cast<std::int64_t>(*v * 1000);
                } else if (c._key == "duration_s") {
                    cur->_duration_ms = static_cast<std::int64_t>(*v * 1000);
                } else if (c._key == "fraction") {
                    if (*v > 1) {
                        return bad(c, "`fraction` is at most 1");
                    }
                    cur->_fraction = *v;
                } else {
                    return bad(c, "unknown event key `" + std::string{c._key} + "`");
                }
            }
            flush();
        } else {
            return bad(l, "unknown key `" + std::string{key} + "`");
        }
#undef KYTHIRA_SCALE_NUM
        if (!l._value.empty() && (key == "vpcs" || key == "churn" || key == "events")) {
            return bad(l, "`" + std::string{key} + "` takes indented lines, not a value");
        }
    }
    if (s._processes > s._servers) {
        return std::unexpected("more processes than servers");
    }
    return s;
}

/// The part of `s` that process `index` of `s._processes` runs: its
/// servers, and its share of each VPC class and of the churn. Every
/// process is a cell of its own.
[[nodiscard]] inline auto slice(const scenario& s, std::uint32_t index) -> scenario {
    scenario out = s;
    const auto n = s._processes;
    out._processes = 1;
    out._servers = s._servers / n + (index < s._servers % n ? 1 : 0);
    out._vpcs.clear();
    for (const auto& c : s._vpcs) {
        const auto count = c._count / n + (index < c._count % n ? 1 : 0);
        if (count > 0) {
            out._vpcs.push_back({._count = count, ._nics = c._nics});
        }
    }
    out._launch_per_s = s._launch_per_s / n;
    out._terminate_per_s = s._terminate_per_s / n;
    out._seed = s._seed * 1'000'003ULL + index;
    return out;
}

// ---- results ---------------------------------------------------------------

/// Named numbers, as the JSON result carries them.
struct scale_result {
    std::string _scenario{};
    std::map<std::string, double> _metrics{};
    friend auto operator==(const scale_result&, const scale_result&) -> bool = default;
};

[[nodiscard]] inline auto merges_by_max(std::string_view name) -> bool {
    return name.ends_with("_p50_ms") || name.ends_with("_p99_ms") || name.ends_with("_max_ms") ||
           name == "duration_s" || name == "wall_s" || name.ends_with("_per_change");
}

/// Recomputes every `<count>_per_s` from `<count>` and `duration_s`.
inline auto recompute_rates(scale_result& r) -> void {
    const auto d = r._metrics.contains("duration_s") ? r._metrics.at("duration_s") : 0.0;
    for (auto& [name, value] : r._metrics) {
        if (!name.ends_with("_per_s")) {
            continue;
        }
        const auto base = name.substr(0, name.size() - 6);
        if (const auto it = r._metrics.find(base); it != r._metrics.end() && d > 0) {
            value = it->second / d;
        }
    }
}

/// Adds the processes' results up (Requirement 11.1).
[[nodiscard]] inline auto merge(const std::vector<scale_result>& parts) -> scale_result {
    scale_result out;
    for (const auto& p : parts) {
        out._scenario = p._scenario;
        for (const auto& [name, v] : p._metrics) {
            auto [it, fresh] = out._metrics.try_emplace(name, v);
            if (!fresh) {
                it->second = merges_by_max(name) ? std::max(it->second, v) : it->second + v;
            }
        }
    }
    recompute_rates(out);
    return out;
}

[[nodiscard]] inline auto to_json(const scale_result& r) -> std::string {
    std::string out = "{\n  \"scenario\": \"";
    for (const char c : r._scenario) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    out += "\",\n  \"metrics\": {";
    bool first = true;
    for (const auto& [name, v] : r._metrics) {
        std::array<char, 64> buf{};
        const auto [end, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), v);
        out += first ? "\n" : ",\n";
        first = false;
        out += "    \"" + name + "\": ";
        out.append(buf.data(), ec == std::errc{} ? end : buf.data());
    }
    out += "\n  }\n}\n";
    return out;
}

/// Reads what `to_json` wrote (the child processes' results): one object
/// with "scenario" and a flat "metrics" object of numbers.
[[nodiscard]] inline auto from_json(std::string_view text) -> std::optional<scale_result> {
    scale_result out;
    const auto quoted =
        [&](std::size_t from) -> std::optional<std::pair<std::string, std::size_t>> {
        const auto open = text.find('"', from);
        if (open == std::string_view::npos) {
            return std::nullopt;
        }
        const auto close = text.find('"', open + 1);
        if (close == std::string_view::npos) {
            return std::nullopt;
        }
        return std::pair{std::string{text.substr(open + 1, close - open - 1)}, close + 1};
    };
    const auto at = text.find("\"scenario\"");
    if (at == std::string_view::npos) {
        return std::nullopt;
    }
    const auto name = quoted(text.find(':', at) + 1);
    const auto body = text.find("\"metrics\"");
    if (!name || body == std::string_view::npos) {
        return std::nullopt;
    }
    out._scenario = name->first;
    auto pos = text.find('{', body);
    const auto close = text.find('}', pos);
    if (pos == std::string_view::npos || close == std::string_view::npos) {
        return std::nullopt;
    }
    for (;;) {
        const auto key = quoted(pos);
        if (!key || key->second > close) {
            break;
        }
        const auto colon = text.find(':', key->second);
        const auto end = text.find_first_of(",}", colon);
        const auto v = detail::to_number(detail::trim(text.substr(colon + 1, end - colon - 1)));
        if (!v) {
            return std::nullopt;
        }
        out._metrics[key->first] = *v;
        pos = end;
    }
    return out;
}

// ---- percentiles -----------------------------------------------------------

[[nodiscard]] inline auto percentile(std::vector<double> v, double q) -> double {
    if (v.empty()) {
        return 0;
    }
    std::ranges::sort(v);
    const auto rank = static_cast<std::size_t>(std::ceil(q * static_cast<double>(v.size())));
    return v[std::clamp<std::size_t>(rank, 1, v.size()) - 1];
}

// ---- the model helm ----------------------------------------------------------

/// helm's side of the link, without hull (see the file comment).
class scale_helm {
public:
    scale_helm(std::uint64_t server, std::uint64_t boot) : _server{server}, _boot{boot} {}

    auto connect(fleet_backend& backend, std::int64_t now_ms) -> void {
        disconnect(now_ms);
        _session = std::make_unique<link_session>(_server, backend);
        _decoder = ak::proto::RecordDecoder{};
        std::vector<std::byte> bytes;
        append(bytes, ak::proto::RecordType::hello,
               *ak::proto::encode_hello({.server_id = _server, .boot_id = _boot}));
        queue(inventory());
        for (const auto& [seq, payload] : _unacked) {
            append(bytes, ak::proto::RecordType::report, payload);
        }
        _to_send.clear();
        deliver(bytes, now_ms);
        ++_connects;
    }

    auto disconnect(std::int64_t now_ms) -> void {
        if (_session) {
            _session->closed(now_ms);
            _session.reset();
        }
    }

    [[nodiscard]] auto connected() const -> bool { return _session && _session->open(); }

    /// Sends what is queued and takes what the fleet has.
    auto pump(std::int64_t now_ms) -> void {
        if (!connected()) {
            return;
        }
        std::vector<std::byte> bytes;
        for (const auto seq : _to_send) {
            if (const auto it = _unacked.find(seq); it != _unacked.end()) {
                append(bytes, ak::proto::RecordType::report, it->second);
            }
        }
        _to_send.clear();
        if (!bytes.empty()) {
            deliver(bytes, now_ms);
        }
        if (connected()) {
            take(_session->poll(now_ms), now_ms);
        }
    }

    auto report(ak::proto::ReportBody body) -> void { queue(std::move(body)); }

    [[nodiscard]] auto pending() const -> bool { return !_to_send.empty(); }
    [[nodiscard]] auto server() const -> std::uint64_t { return _server; }
    /// The newest MapUpdate version received per VNI.
    [[nodiscard]] auto maps() const -> const std::map<std::uint32_t, std::uint64_t>& {
        return _maps;
    }
    /// The newest stream sequence applied per VNI (stream mode).
    [[nodiscard]] auto streams() const -> const std::map<std::uint32_t, std::uint64_t>& {
        return _streams;
    }
    /// The VNIs whose sequence moved since the last call: what the next
    /// StreamStatus reports.
    auto take_stream_news() -> std::set<std::uint32_t> { return std::exchange(_stream_news, {}); }
    [[nodiscard]] auto bytes_in() const -> std::uint64_t { return _bytes_in; }
    [[nodiscard]] auto records_in() const -> std::uint64_t { return _records_in; }
    [[nodiscard]] auto connects() const -> std::uint64_t { return _connects; }
    /// The report bytes helm put on the wire, usage reports alone.
    [[nodiscard]] auto usage_bytes() const -> std::uint64_t { return _usage_bytes; }
    [[nodiscard]] auto usage_reports() const -> std::uint64_t { return _usage_reports; }
    /// Reports the codec refused: a harness bug, never expected.
    [[nodiscard]] auto encode_failures() const -> std::uint64_t { return _encode_failures; }

private:
    [[nodiscard]] auto inventory() const -> ak::proto::Inventory {
        ak::proto::Inventory inv;
        inv.boot_id = _boot;
        inv.last_command_seq = _last_command_seq;
        inv.cores_total = 64;
        inv.cores_free = 64;
        inv.pages_1g_total = 256;
        inv.pages_1g_free = 256;
        for (const auto& [vni, version] : _maps) {
            inv.networks.push_back({.vni = vni, .map_version = version});
        }
        return inv;
    }

    auto queue(ak::proto::ReportBody body) -> void {
        const bool usage = std::holds_alternative<ak::proto::NatUsage>(body);
        auto bytes = ak::proto::encode_report(
            {.server_id = _server, .report_seq = _next_seq, .body = std::move(body)});
        if (!bytes) {
            ++_encode_failures;
            return;
        }
        if (usage) {
            _usage_bytes += bytes->size();
            ++_usage_reports;
        }
        _unacked[_next_seq] = std::move(*bytes);
        _to_send.push_back(_next_seq);
        ++_next_seq;
    }

    static auto append(std::vector<std::byte>& out, ak::proto::RecordType type,
                       std::span<const std::byte> payload) -> void {
        auto framed = ak::proto::encode_record(type, payload);
        out.insert(out.end(), framed->begin(), framed->end());
    }

    auto deliver(std::span<const std::byte> bytes, std::int64_t now_ms) -> void {
        if (_session) {
            take(_session->receive(bytes, now_ms), now_ms);
        }
    }

    auto take(link_session::step s, std::int64_t now_ms) -> void {
        _bytes_in += s._out.size();
        if (!s._out.empty()) {
            _decoder.feed(s._out);
            for (;;) {
                auto rec = _decoder.next();
                if (!rec || !rec->has_value()) {
                    break;
                }
                handle(**rec);
            }
        }
        if (s._close) {
            disconnect(now_ms);
        }
    }

    auto handle(const ak::proto::Record& rec) -> void {
        namespace p = ak::proto;
        ++_records_in;
        if (rec.type == p::RecordType::report_ack) {
            if (const auto ack = p::decode_report_ack(rec.payload);
                ack && ack->server_id == _server) {
                _unacked.erase(_unacked.begin(), _unacked.upper_bound(ack->report_seq));
            }
            return;
        }
        if (rec.type == p::RecordType::map_update && rec.payload.size() >= 0x20) {
            // The header's vni (0x10) and map_version (0x18), little-endian.
            std::uint32_t vni = 0;
            std::uint64_t version = 0;
            for (std::size_t i = 0; i < 4; ++i) {
                vni |= std::uint32_t{std::to_integer<std::uint8_t>(rec.payload[0x10 + i])}
                       << (8 * i);
            }
            for (std::size_t i = 0; i < 8; ++i) {
                version |= std::uint64_t{std::to_integer<std::uint8_t>(rec.payload[0x18 + i])}
                           << (8 * i);
            }
            auto& have = _maps[vni];
            have = std::max(have, version);
            return;
        }
        if (rec.type == p::RecordType::vpc_stream && rec.payload.size() >= 0x40) {
            // The header's vni (0x10), kind (0x1C), from (0x30) and to (0x38).
            const auto le = [&](std::size_t at, std::size_t n) {
                std::uint64_t v = 0;
                for (std::size_t i = 0; i < n; ++i) {
                    v |= std::uint64_t{std::to_integer<std::uint8_t>(rec.payload[at + i])}
                         << (8 * i);
                }
                return v;
            };
            const auto vni = static_cast<std::uint32_t>(le(0x10, 4));
            const bool snapshot = le(0x1C, 1) == 1;
            const auto from = le(0x30, 8);
            const auto to = le(0x38, 8);
            auto& have = _streams[vni];
            if ((snapshot && to > have) || (!snapshot && from == have + 1)) {
                have = to;
                _stream_news.insert(vni);
            }
            return;
        }
        if (rec.type == p::RecordType::envelope) {
            const auto env = p::decode_envelope(rec.payload);
            if (!env) {
                return;
            }
            const auto seq = p::slot_seq(env->slot);
            if (seq <= _last_command_seq) {
                return;
            }
            _last_command_seq = seq;
            const auto msg = ak::helm::mailbox::decode(env->slot);
            queue(p::CommandOutcome{
                .in_reply_to = seq,
                .command = msg ? static_cast<std::uint16_t>(msg->header.type) : std::uint16_t{0},
                .status = p::CommandStatus::ok,
                .payload = {}});
        }
    }

    std::uint64_t _server;
    std::uint64_t _boot;
    std::uint64_t _next_seq = 1;
    std::uint64_t _last_command_seq = 0;
    std::map<std::uint64_t, std::vector<std::byte>> _unacked{};
    std::vector<std::uint64_t> _to_send{};
    std::unique_ptr<link_session> _session;
    ak::proto::RecordDecoder _decoder;
    std::map<std::uint32_t, std::uint64_t> _maps{};
    std::map<std::uint32_t, std::uint64_t> _streams{};
    std::set<std::uint32_t> _stream_news{};
    std::uint64_t _bytes_in = 0;
    std::uint64_t _records_in = 0;
    std::uint64_t _connects = 0;
    std::uint64_t _usage_bytes = 0;
    std::uint64_t _usage_reports = 0;
    std::uint64_t _encode_failures = 0;
};

// ---- the world ---------------------------------------------------------------

/// Counts and forwards: every signature the publisher asks for.
class counting_signer final : public signer {
public:
    explicit counting_signer(signer& inner) : _inner{&inner} {}
    [[nodiscard]] auto sign(const signing_key& key, std::span<const std::byte> message)
        -> std::optional<ed25519_signature> override {
        ++_count;
        return _inner->sign(key, message);
    }
    [[nodiscard]] auto count() const -> std::uint64_t { return _count; }

private:
    signer* _inner;
    std::uint64_t _count = 0;
};

/// A fixed test key (RFC 8032 test 1): the harness signs with a local key,
/// which only tests and simulations may (ec2-compatible-api Requirement 6.1).
inline constexpr std::array<std::uint8_t, 32> k_harness_secret = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

class scale_world {
public:
    explicit scale_world(scenario s) : _s{std::move(s)}, _rng{_s._seed} {
        ed25519_secret secret{};
        std::ranges::transform(k_harness_secret, secret.begin(),
                               [](std::uint8_t b) { return static_cast<std::byte>(b); });
        (void)_local.add("harness", secret);
        const auto key = ed25519_key::from_secret(secret);
        _key = signing_key{._key_id = 1,
                           ._public = key->public_key(),
                           ._backend = key_backend::local,
                           ._ref = "harness",
                           ._state = key_state::signing};
        _counting = std::make_unique<counting_signer>(_local);
        const auto groups = (_s._servers + _s._servers_per_group - 1) / _s._servers_per_group;
        _groups.resize(groups);
        _backend = std::make_unique<server_group_backend>(
            [this](std::uint64_t server, std::vector<std::byte> c) {
                return propose_server(server, std::move(c));
            },
            [this](std::uint64_t server) -> std::optional<server_record> {
                const auto* r = group_of(server).sm.server(server);
                return r == nullptr ? std::nullopt : std::optional{*r};
            });
        network_publish_context ctx;
        ctx._propose = [this](std::uint64_t server, std::vector<std::byte> c) {
            _dirty.insert(server);
            return propose_server(server, std::move(c));
        };
        ctx._read = [this](std::uint64_t server) -> std::optional<server_record> {
            const auto* r = group_of(server).sm.server(server);
            return r == nullptr ? std::nullopt : std::optional{*r};
        };
        ctx._signing_key = [this] { return std::optional{_key}; };
        ctx._signer = _counting.get();
        _publisher = std::make_unique<network_publisher>(std::move(ctx));
        _source = std::make_unique<group_frame_source>(
            [this](const std::function<void(const vpc_stream_group&)>& f) { f(_ng); });
        _store = std::make_unique<frame_store>(*_source);
        fleet_backend* reports = _backend.get();
        if (_s._usage_stream) {
            // The module's own log in a scratch directory. No fsync: the
            // harness measures the controller, not this machine's disk.
            _usage_log = std::make_unique<usage_log>(
                _usage_dir._path, usage_log_config{._partitions = 16, ._fsync = false});
            _usage = std::make_unique<usage_fleet_backend>(
                *_backend,
                [this](std::uint64_t server, std::vector<std::byte> c) {
                    return propose_server(server, std::move(c));
                },
                [this](std::uint64_t server) -> std::optional<server_record> {
                    const auto* r = group_of(server).sm.server(server);
                    return r == nullptr ? std::nullopt : std::optional{*r};
                },
                _usage_log.get());
            reports = _usage.get();
        }
        // The harness's helms have no bulk channel: every frame inline.
        _resolver = std::make_unique<stream_ref_backend>(*reports, *_source, _store.get());
        _writer = std::make_unique<stream_reference_writer>(
            [this](std::uint64_t server) { return (server - 1) / _s._servers_per_group; },
            [this](std::uint64_t, const std::vector<server_command>& batch) {
                // One append per server group: a batch's commands share
                // one entry's overhead (counted as their bytes).
                for (const auto& c : batch) {
                    const auto server = std::get<store_frame_command>(c)._server_id;
                    (void)run_server(server, c);
                    _dirty.insert(server);
                    ++_stream_references;
                }
                return true;
            });
    }

    [[nodiscard]] auto net() const -> const network_state_machine& { return _ng.network(); }

    /// Runs the scenario: setup (not measured), then the timed part.
    auto run() -> scale_result {
        const auto wall_start = std::chrono::steady_clock::now();
        setup();
        reset_counters();
        _run_start = _now;
        const auto end = _now + _s._duration_ms;
        while (_now < end) {
            _now += _s._tick_ms;
            tick();
        }
        // Let the last changes land: pump without new work until every
        // change is live or a few seconds pass.
        for (int i = 0; i < 50 && !_live_pending.empty(); ++i) {
            _now += _s._tick_ms;
            stream_pump();
            pump_dirty();
            check_live();
        }
        scale_result r;
        r._scenario = _s._name;
        auto& m = r._metrics;
        const double secs = static_cast<double>(_s._duration_ms) / 1000.0;
        m["duration_s"] = secs;
        m["servers"] = _s._servers;
        m["signatures"] = static_cast<double>(_counting->count() - _base_signatures);
        m["signatures_per_s"] = 0;
        m["signatures_max_per_change"] = static_cast<double>(_max_signatures_change);
        m["committed_bytes"] = static_cast<double>(_bytes_server + _bytes_network + _bytes_catalog);
        m["committed_bytes_per_s"] = 0;
        m["committed_commands"] = static_cast<double>(_commands);
        m["server_group_bytes"] = static_cast<double>(_bytes_server);
        m["network_group_bytes"] = static_cast<double>(_bytes_network);
        m["catalog_bytes"] = static_cast<double>(_bytes_catalog);
        m["catalog_writes"] = static_cast<double>(_catalog_writes);
        m["catalog_writes_per_s"] = 0;
        m["frame_store_bytes"] = static_cast<double>(_store->bytes_held());
        m["stream_cuts"] = static_cast<double>(_stream_cuts);
        m["stream_snapshots"] = static_cast<double>(_stream_snapshots);
        m["stream_skips"] = static_cast<double>(_stream_skips);
        m["stream_references"] = static_cast<double>(_stream_references);
        m["link_bytes_to_helms"] = static_cast<double>(link_bytes() - _base_link_bytes);
        m["placements"] = static_cast<double>(_placement_ms.size());
        m["placements_per_s"] = 0;
        m["placement_p50_ms"] = percentile(_placement_ms, 0.50);
        m["placement_p99_ms"] = percentile(_placement_ms, 0.99);
        m["placements_insufficient"] = static_cast<double>(_insufficient);
        m["terminations"] = static_cast<double>(_terminations);
        m["changes"] = static_cast<double>(_changes);
        m["live_everywhere_p50_ms"] = percentile(_live_ms, 0.50);
        m["live_everywhere_p99_ms"] = percentile(_live_ms, 0.99);
        m["live_everywhere_max_ms"] = _live_ms.empty() ? 0 : *std::ranges::max_element(_live_ms);
        m["changes_not_live"] = static_cast<double>(_live_pending.size());
        m["usage_reports"] = static_cast<double>(usage_reports() - _base_usage_reports);
        m["usage_reports_per_s"] = 0;
        // Raft mode commits every usage report with the other reports;
        // stream mode commits only their sequence numbers.
        m["usage_committed_bytes"] =
            _usage ? 0 : static_cast<double>(usage_bytes() - _base_usage_bytes);
        m["usage_stream_records"] =
            _usage ? static_cast<double>(_usage->counters()._to_stream.load()) : 0;
        m["inventories_kept"] =
            _usage ? static_cast<double>(_usage->counters()._inventories_kept.load()) : 0;
        m["reconnects"] = static_cast<double>(connects() - _base_connects);
        m["silence_actions"] = static_cast<double>(_silence_actions);
        m["silence_refused"] = static_cast<double>(_silence_refused);
        m["mass_silence_entered"] = static_cast<double>(_mass_silence_entered);
        std::uint64_t refused = 0;
        for (const auto& [id, h] : _helms) {
            refused += h.encode_failures();
        }
        m["helm_encode_failures"] = static_cast<double>(refused);
        m["wall_s"] =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - wall_start).count();
        recompute_rates(r);
        return r;
    }

private:
    struct group {
        server_group_state_machine sm;
        std::uint64_t index = 0;
    };

    struct nic {
        std::uint64_t _id = 0;
        std::uint64_t _attachment = 0;
        std::uint64_t _server = 0;
        std::string _reservation{};
    };

    struct vpc {
        std::uint64_t _id = 0;
        std::uint32_t _vni = 0;
        std::uint64_t _subnet = 0;
        std::vector<nic> _nics{};
    };

    struct live_wait {
        std::uint64_t _vpc = 0;
        std::uint32_t _vni = 0;
        std::uint64_t _version = 0;
        std::int64_t _since_ms = 0;
        std::set<std::uint64_t> _waiting{};
    };

    static constexpr std::string_view k_account = "111122223333";

    auto group_of(std::uint64_t server) -> group& {
        return _groups.at((server - 1) / _s._servers_per_group);
    }

    auto propose_server(std::uint64_t server, std::vector<std::byte> c)
        -> std::optional<std::vector<std::byte>> {
        auto& g = group_of(server);
        _bytes_server += c.size();
        ++_commands;
        return g.sm.apply(c, ++g.index);
    }

    auto run_server(std::uint64_t server, const server_command& c) -> server_group_result {
        auto r = propose_server(server, encode_command(c));
        return decode_server_result(*r);
    }

    auto run_network(const network_command& c) -> network_result {
        auto bytes = encode_command(c);
        _bytes_network += bytes.size();
        ++_commands;
        return decode_network_result(_ng.apply(bytes, ++_net_index));
    }

    auto run_catalog(const catalog_command& c) -> catalog_result {
        auto bytes = encode_command(c);
        _bytes_catalog += bytes.size();
        ++_commands;
        ++_catalog_writes;
        return decode_result(_catalog.apply(bytes, ++_catalog_index));
    }

    /// An ID of `kind` from the front end's block, taking a new block of
    /// 1,024 from the catalog when it runs out (as the front ends do).
    auto take_id(id_kind kind) -> std::uint64_t {
        auto& block = _blocks[kind];
        if (auto id = block.take()) {
            return *id;
        }
        const auto r = run_catalog(allocate_ids_command{._kind = kind, ._count = 1024});
        block = {._next = r._first, ._end = r._end};
        return *block.take();
    }

    [[nodiscard]] static auto vtep_of(std::uint64_t server) -> ipv6_address {
        ipv6_address a{};
        a.at(0) = 0xfd;
        for (std::size_t i = 0; i < 8; ++i) {
            a.at(15 - i) = static_cast<std::uint8_t>(server >> (8 * i));
        }
        return a;
    }

    auto setup() -> void {
        for (std::uint64_t s = 1; s <= _s._servers; ++s) {
            const auto rack = static_cast<std::uint32_t>((s - 1) / _s._servers_per_rack);
            (void)run_server(
                s, register_server_command{._server_id = s,
                                           ._domain = {._cell = 1,
                                                       ._spine = rack / _s._racks_per_spine + 1,
                                                       ._rack = rack + 1},
                                           ._nic_slot = 1,
                                           ._nic_functions = 64});
            _helms.emplace(s, scale_helm{s, 0x1000 + s});
        }
        for (auto& [s, h] : _helms) {
            h.connect(*_resolver, _now);
        }
        _tracker.set_cell_size(1, _s._servers, _now);
        for (const auto& c : _s._vpcs) {
            for (std::uint32_t i = 0; i < c._count; ++i) {
                create_vpc();
                auto& v = _vpcs.back();
                std::set<std::uint64_t> touched;
                for (std::uint32_t n = 0; n < c._nics; ++n) {
                    if (const auto server = launch(v, false)) {
                        touched.insert(*server);
                    }
                }
                if (!_s._streams) {
                    (void)_publisher->publish_vpc(net(), v._vni, touched);
                }
            }
        }
        // Setup's VPCs are cut at once (not after a window), so every
        // member holds them before the timed part starts.
        for (const auto& v : _vpcs) {
            _cutter.barrier(v._id);
        }
        stream_pump();
        pump_dirty();
    }

    auto reset_counters() -> void {
        _base_signatures = _counting->count();
        _base_link_bytes = link_bytes();
        _base_usage_reports = usage_reports();
        _base_usage_bytes = usage_bytes();
        _base_connects = connects();
        _bytes_server = _bytes_network = _bytes_catalog = 0;
        _commands = _catalog_writes = 0;
        _placement_ms.clear();
        _live_ms.clear();
        _live_pending.clear();
        _changes = _insufficient = _terminations = 0;
        _max_signatures_change = 0;
        _stream_cuts = _stream_snapshots = _stream_skips = _stream_references = 0;
    }

    auto create_vpc() -> void {
        const auto vni = run_catalog(allocate_vni_command{})._first;
        vpc v{._id = take_id(id_kind::vpc), ._vni = static_cast<std::uint32_t>(vni)};
        create_vpc_command c;
        c._account = std::string{k_account};
        c._vpc_id = v._id;
        c._vni = v._vni;
        c._block_association_id = take_id(id_kind::vpc_cidr_association);
        c._cidr = {0x0a000000, 16};
        c._main_table_id = take_id(id_kind::route_table);
        c._main_association_id = take_id(id_kind::route_table_association);
        (void)run_network(c);
        v._subnet = take_id(id_kind::subnet);
        (void)run_network(create_subnet_command{
            std::string{k_account}, v._subnet, v._id, "zone-1", {0x0a000000, 16}});
        if (_s._streams) {
            (void)run_stream(set_stream_mode_command{._vpc_id = v._id, ._on = true});
        }
        _vpc_by_vni[v._vni] = v._id;
        _vpcs.push_back(std::move(v));
    }

    auto run_stream(const stream_command& c) -> stream_result {
        auto bytes = encode_command(c);
        _bytes_network += bytes.size();
        ++_commands;
        return decode_stream_result(_ng.apply(bytes, ++_net_index));
    }

    /// Stream mode's leader work for one tick: cut, sign and snapshot
    /// (one signature per VPC change), then one reference per member
    /// for each VPC whose stream moved.
    auto stream_pump() -> void {
        if (!_s._streams) {
            return;
        }
        const auto before = _counting->count();
        const auto step = _cutter.step(
            _ng,
            [this](std::vector<std::byte> c) {
                _bytes_network += c.size();
                ++_commands;
                return _ng.apply(c, ++_net_index);
            },
            *_counting, _key, _now);
        _stream_cuts += step._cuts;
        _stream_snapshots += step._snapshots;
        _stream_skips += step._skips;
        if (step._cuts > 0) {
            const auto per = (_counting->count() - before + step._cuts - 1) / step._cuts;
            _max_signatures_change = std::max(_max_signatures_change, per);
        }
        for (const auto& [id, st] : _ng.streams()) {
            auto& noted = _published_seq[id];
            if (st._sequence <= noted) {
                continue;
            }
            noted = st._sequence;
            _seq_version[id].emplace_back(st._sequence, st._cut_map_version);
            const auto* rec = net().find_vpc(id);
            if (rec != nullptr) {
                const auto members = net().members(*rec);
                _writer->note(st, members);
            }
        }
        (void)_writer->flush();
    }

    /// Places one interface in `v`: placement over every server (timed),
    /// the reservation, the interface and its attachment. Returns the
    /// server, or nullopt when nothing fits.
    auto launch(vpc& v, bool timed) -> std::optional<std::uint64_t> {
        const auto t0 = std::chrono::steady_clock::now();
        // Timed launches scan every server record, as placement on main
        // does. Setup keeps the candidates between launches and refreshes
        // only the one it used, so building a large world does not take
        // the scan's time per interface.
        std::vector<placement_candidate> scanned;
        if (timed || _setup_candidates.empty()) {
            scanned.reserve(_s._servers);
            for (const auto& g : _groups) {
                for (const auto& [id, rec] : g.sm.servers()) {
                    scanned.push_back(capacity_of(rec));
                }
            }
            if (!timed) {
                _setup_candidates = scanned;
            }
        }
        auto& candidates = timed ? scanned : _setup_candidates;
        const auto choice = choose({._account = std::string{k_account}, ._vcpus = 1, ._nics = 1},
                                   candidates, _footprint, spread_level::host);
        if (choice._servers.empty()) {
            ++_insufficient;
            return std::nullopt;
        }
        const auto server = choice._servers.front();
        const auto vm = take_id(id_kind::instance);
        const auto reservation = "r-" + std::to_string(vm);
        const auto r = run_server(server, reserve_command{._server_id = server,
                                                          ._id = reservation,
                                                          ._account = std::string{k_account},
                                                          ._vm_id = vm,
                                                          ._vcpus = 1,
                                                          ._nics = 1});
        if (timed) {
            _placement_ms.push_back(
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0)
                    .count());
        }
        if (r._status != server_group_status::ok) {
            ++_insufficient;
            return std::nullopt;
        }
        _footprint.add(choice._paths.front());
        if (!timed) {
            const auto at =
                std::ranges::find(_setup_candidates, server, &placement_candidate::_server);
            *at = capacity_of(*group_of(server).sm.server(server));
        }
        nic n{._id = take_id(id_kind::network_interface),
              ._server = server,
              ._reservation = reservation};
        create_interface_command ci;
        ci._account = std::string{k_account};
        ci._interface_id = n._id;
        ci._subnet_id = v._subnet;
        // The network group picks the VPC's next MAC (task 6): no catalog
        // write per interface.
        ci._mac = 0;
        (void)run_network(ci);
        attach_interface_command a;
        a._account = std::string{k_account};
        a._interface_id = n._id;
        n._attachment = a._attachment._attachment_id =
            take_id(id_kind::network_interface_attachment);
        a._attachment._instance_id = vm;
        a._attachment._server_id = server;
        a._attachment._vtep = vtep_of(server);
        (void)run_network(a);
        v._nics.push_back(n);
        return server;
    }

    /// Detaches and deletes one interface of `v`. Returns its server.
    auto terminate(vpc& v) -> std::optional<std::uint64_t> {
        if (v._nics.empty()) {
            return std::nullopt;
        }
        std::uniform_int_distribution<std::size_t> pick(0, v._nics.size() - 1);
        const auto at = pick(_rng);
        const auto n = v._nics[at];
        v._nics[at] = v._nics.back();
        v._nics.pop_back();
        (void)run_network(detach_interface_command{std::string{k_account}, n._attachment});
        (void)run_network(delete_interface_command{std::string{k_account}, n._id});
        (void)run_server(n._server,
                         release_command{._server_id = n._server, ._id = n._reservation});
        ++_terminations;
        return n._server;
    }

    auto pick_vpc() -> vpc* {
        if (_vpcs.empty()) {
            return nullptr;
        }
        if (_s._target == churn_target::largest) {
            return &*std::ranges::max_element(_vpcs, {},
                                              [](const vpc& v) { return v._nics.size(); });
        }
        std::uniform_int_distribution<std::size_t> pick(0, _vpcs.size() - 1);
        return &_vpcs[pick(_rng)];
    }

    /// One VPC change: publish it to its members and the server it touched,
    /// and wait for every member to hold the new map.
    auto publish_change(vpc& v, std::uint64_t touched) -> void {
        const auto before = _counting->count();
        const auto* rec = net().find_vpc(v._id);
        std::set<std::uint64_t> servers{touched};
        if (rec != nullptr) {
            const auto members = net().members(*rec);
            servers.insert(members.begin(), members.end());
        }
        if (!_s._streams) {
            (void)_publisher->publish_vpc(net(), v._vni, servers);
            _max_signatures_change = std::max(_max_signatures_change, _counting->count() - before);
        } else if (rec != nullptr && !std::ranges::binary_search(net().members(*rec), touched)) {
            // The server left the VPC: its reference goes, as the
            // publisher drops a leaving server's frames.
            (void)run_server(touched,
                             drop_frames_command{._server_id = touched,
                                                 ._prefix = "n/" + std::to_string(v._vni) + "/"});
        }
        ++_changes;
        if (rec == nullptr) {
            return;
        }
        live_wait w{
            ._vpc = v._id, ._vni = v._vni, ._version = rec->_map_version, ._since_ms = _now};
        for (const auto m : net().members(*rec)) {
            w._waiting.insert(m);
        }
        if (!w._waiting.empty()) {
            _live_pending.push_back(std::move(w));
        }
    }

    auto tick() -> void {
        events();
        // What the rates owe by now, less what was done: no drift from
        // adding fractions tick by tick.
        const auto due = [&](double rate) {
            return static_cast<std::uint64_t>(
                std::floor(rate * static_cast<double>(_now - _run_start) / 1000.0 + 1e-9));
        };
        for (; _launched < due(_s._launch_per_s); ++_launched) {
            if (auto* v = pick_vpc()) {
                if (const auto server = launch(*v, true)) {
                    publish_change(*v, *server);
                }
            }
        }
        for (; _terminated < due(_s._terminate_per_s); ++_terminated) {
            if (auto* v = pick_vpc()) {
                if (const auto server = terminate(*v)) {
                    publish_change(*v, *server);
                }
            }
        }
        usage();
        reconnects();
        stream_pump();
        pump_dirty();
        check_live();
        silence();
    }

    auto events() -> void {
        for (const auto& e : _s._events) {
            const auto rel = _now - _run_start;
            if (rel - _s._tick_ms >= e._at_ms || rel < e._at_ms) {
                continue;  // fires on the tick that crosses `_at_ms`
            }
            std::vector<std::uint64_t> chosen;
            for (const auto& [s, h] : _helms) {
                chosen.push_back(s);
            }
            if (e._kind == event_kind::mass_silence) {
                std::ranges::shuffle(chosen, _rng);
                chosen.resize(static_cast<std::size_t>(
                    std::llround(e._fraction * static_cast<double>(chosen.size()))));
            }
            const auto span = std::max<std::int64_t>(e._duration_ms, _s._tick_ms);
            std::uniform_int_distribution<std::int64_t> when(0, span - 1);
            for (const auto s : chosen) {
                _helms.at(s).disconnect(_now);
                const auto back = e._kind == event_kind::fleet_restart ? _now + when(_rng)
                                                                       : _now + e._duration_ms;
                _down_until[s] = back;
            }
        }
    }

    auto reconnects() -> void {
        for (auto it = _down_until.begin(); it != _down_until.end();) {
            if (it->second > _now) {
                ++it;
                continue;
            }
            auto& h = _helms.at(it->first);
            h.connect(*_resolver, _now);
            _dirty.insert(it->first);
            it = _down_until.erase(it);
        }
    }

    auto usage() -> void {
        if (_s._usage_interval_ms <= 0) {
            return;
        }
        const auto interval = _s._usage_interval_ms;
        for (auto& [s, h] : _helms) {
            // Staggered by server, as real hosts' timers are.
            // A timer fires when its phase falls in (now - tick, now].
            const auto phase = static_cast<std::int64_t>(s * 7919) % interval;
            if ((((_now - phase) % interval) + interval) % interval >= _s._tick_ms) {
                continue;
            }
            ak::proto::NatUsage u{.slot = 0, .epoch = 1, .entries = {}};
            u.entries.push_back({.gateway_id = 1,
                                 .vni = 4096,
                                 .blocks_held = 1,
                                 .pressure = false,
                                 .flows_in_use = 100 + static_cast<std::uint32_t>(_now / 1000),
                                 .busiest_ports = 10,
                                 .drop_nat_ports = 0,
                                 .drop_nat_protocol = 0});
            h.report(std::move(u));
            _dirty.insert(s);
        }
    }

    auto pump_dirty() -> void {
        for (const auto s : std::exchange(_dirty, {})) {
            auto& h = _helms.at(s);
            h.pump(_now);
            // What a member applied goes back as StreamStatus, and from the
            // server group to the network group as stream_applied.
            const auto news = h.take_stream_news();
            if (news.empty()) {
                continue;
            }
            ak::proto::StreamStatus st;
            for (const auto vni : news) {
                const auto seq = h.streams().at(vni);
                st.vnis.push_back({.vni = vni, .incarnation = 1, .sequence = seq});
                if (const auto it = _vpc_by_vni.find(vni); it != _vpc_by_vni.end()) {
                    (void)run_stream(stream_applied_command{
                        ._vpc_id = it->second, ._server_id = s, ._sequence = seq});
                }
            }
            h.report(std::move(st));
            _dirty.insert(s);
        }
    }

    auto check_live() -> void {
        for (auto it = _live_pending.begin(); it != _live_pending.end();) {
            // A server that left the VPC since has nothing left to apply.
            std::set<std::uint64_t> members;
            if (const auto* rec = net().find_vpc(it->_vpc)) {
                const auto m = net().members(*rec);
                members.insert(m.begin(), m.end());
            }
            std::erase_if(it->_waiting, [&](std::uint64_t s) {
                if (!members.contains(s)) {
                    return true;
                }
                if (_s._streams) {
                    // The first sequence carrying the change's map version.
                    const auto& seqs = _seq_version[it->_vpc];
                    const auto at = std::ranges::find_if(
                        seqs, [&](const auto& sv) { return sv.second >= it->_version; });
                    if (at == seqs.end()) {
                        return false;
                    }
                    const auto& streams = _helms.at(s).streams();
                    const auto have = streams.find(it->_vni);
                    return have != streams.end() && have->second >= at->first;
                }
                const auto& maps = _helms.at(s).maps();
                const auto m = maps.find(it->_vni);
                return m != maps.end() && m->second >= it->_version;
            });
            if (it->_waiting.empty()) {
                _live_ms.push_back(static_cast<double>(_now - it->_since_ms));
                it = _live_pending.erase(it);
            } else {
                ++it;
            }
        }
    }

    /// Without the brake (the controller as wired on main) a server silent
    /// past `lost_after_ms` is declared lost, whatever else is silent. With
    /// `silence_brake` the fleet's view of each link feeds the cell's
    /// silence tracker and declaring a server lost asks it for a token.
    auto silence() -> void {
        if ((_now / _s._tick_ms) % 10 != 0) {
            return;  // checked once a second of simulated time
        }
        for (auto& g : _groups) {
            std::vector<std::uint64_t> lost;
            for (const auto& [id, rec] : g.sm.servers()) {
                if (_s._silence_brake && rec._status == server_status::up) {
                    if (!rec._connected) {
                        _tracker.silent(1, id, rec._last_seen_ms);
                    } else {
                        _tracker.heard(1, id, _now);
                    }
                }
                if (rec._status == server_status::up && !rec._connected &&
                    _now - rec._last_seen_ms > _s._lost_after_ms) {
                    lost.push_back(id);
                }
            }
            for (const auto id : lost) {
                if (_s._silence_brake && _tracker.request(1, id, silence_action::declare_lost,
                                                          _now) != silence_answer::granted) {
                    continue;
                }
                (void)run_server(id, declare_lost_command{._server_id = id, ._now_ms = _now});
                ++_silence_actions;
            }
        }
        if (_s._silence_brake) {
            const auto st = _tracker.describe(1, _now);
            _mass_silence_entered = st._entered;
            _silence_refused = st._refused;
        }
    }

    [[nodiscard]] auto link_bytes() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [s, h] : _helms) {
            n += h.bytes_in();
        }
        return n;
    }
    [[nodiscard]] auto usage_reports() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [s, h] : _helms) {
            n += h.usage_reports();
        }
        return n;
    }
    [[nodiscard]] auto usage_bytes() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [s, h] : _helms) {
            n += h.usage_bytes();
        }
        return n;
    }
    [[nodiscard]] auto connects() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [s, h] : _helms) {
            n += h.connects();
        }
        return n;
    }

    scenario _s;
    std::mt19937_64 _rng;
    std::int64_t _now = 0;
    std::int64_t _run_start = 0;
    local_signer _local;
    signing_key _key{};
    std::unique_ptr<counting_signer> _counting;
    std::vector<group> _groups;
    std::unique_ptr<server_group_backend> _backend;
    /// A scratch directory removed with the world.
    struct scratch_dir {
        std::filesystem::path _path;
        scratch_dir() {
            static std::atomic<int> n{0};
            _path = std::filesystem::temp_directory_path() /
                    ("ec2_scale_usage_" + std::to_string(::getpid()) + "_" + std::to_string(++n));
        }
        scratch_dir(const scratch_dir&) = delete;
        auto operator=(const scratch_dir&) -> scratch_dir& = delete;
        scratch_dir(scratch_dir&&) = delete;
        auto operator=(scratch_dir&&) -> scratch_dir& = delete;
        ~scratch_dir() {
            std::error_code ec;
            std::filesystem::remove_all(_path, ec);
        }
    };
    scratch_dir _usage_dir;
    std::unique_ptr<usage_log> _usage_log;
    std::unique_ptr<usage_fleet_backend> _usage;
    std::unique_ptr<network_publisher> _publisher;
    vpc_stream_group _ng;
    std::unique_ptr<group_frame_source> _source;
    std::unique_ptr<frame_store> _store;
    std::unique_ptr<stream_ref_backend> _resolver;
    vpc_stream_cutter _cutter{};
    std::unique_ptr<stream_reference_writer> _writer;
    std::map<std::uint64_t, std::uint64_t> _published_seq{};  // vpc -> sequence noted
    /// Per VPC, each sequence and the map version it carries.
    std::map<std::uint64_t, std::vector<std::pair<std::uint64_t, std::uint64_t>>> _seq_version{};
    std::map<std::uint32_t, std::uint64_t> _vpc_by_vni{};
    std::uint64_t _stream_cuts = 0;
    std::uint64_t _stream_snapshots = 0;
    std::uint64_t _stream_skips = 0;
    std::uint64_t _stream_references = 0;
    std::uint64_t _net_index = 0;
    catalog_state_machine _catalog;
    std::uint64_t _catalog_index = 0;
    std::map<id_kind, id_block> _blocks{};
    footprint _footprint{};
    std::vector<placement_candidate> _setup_candidates{};
    std::map<std::uint64_t, scale_helm> _helms{};
    std::set<std::uint64_t> _dirty{};
    std::map<std::uint64_t, std::int64_t> _down_until{};
    std::vector<vpc> _vpcs{};
    std::vector<live_wait> _live_pending{};
    std::uint64_t _launched = 0;
    std::uint64_t _terminated = 0;
    // counters
    std::uint64_t _base_signatures = 0;
    std::uint64_t _base_link_bytes = 0;
    std::uint64_t _base_usage_reports = 0;
    std::uint64_t _base_usage_bytes = 0;
    std::uint64_t _base_connects = 0;
    std::uint64_t _bytes_server = 0;
    std::uint64_t _bytes_network = 0;
    std::uint64_t _bytes_catalog = 0;
    std::uint64_t _commands = 0;
    std::uint64_t _catalog_writes = 0;
    std::uint64_t _changes = 0;
    std::uint64_t _insufficient = 0;
    std::uint64_t _terminations = 0;
    std::uint64_t _silence_actions = 0;
    std::uint64_t _silence_refused = 0;
    std::uint64_t _mass_silence_entered = 0;
    // The brake starts warm: the harness's tracker has watched the cell
    // since before the run (a new leader's warming is the tracker's test).
    silence_tracker _tracker{silence_config{}, -silence_config{}._window_ms};
    std::uint64_t _max_signatures_change = 0;
    std::vector<double> _placement_ms{};
    std::vector<double> _live_ms{};
};

/// Runs one process's part of a scenario.
[[nodiscard]] inline auto run_scenario(const scenario& s) -> scale_result {
    return scale_world{s}.run();
}

}  // namespace kythira::ec2::scale
