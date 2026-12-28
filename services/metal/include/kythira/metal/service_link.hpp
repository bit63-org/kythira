// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file service_link.hpp
/// @brief Joining hosts to the services that own them, and draining them
///        (.kiro/specs/metal-host-lifecycle/ task 11, Requirements 8.1-8.5
///        and 10.1-10.7, design "Drains ask the owning service").
///
/// Metal never moves data. It hands a host to the services that own it,
/// tells them when its state or failure domains change, and on a drain it
/// asks and polls:
///
/// | Host | Owning services |
/// |---|---|
/// | `khold` | khold |
/// | `s3_storage` | S3 |
/// | `vm_host` | EC2, plus khold and S3 for each service VM in its layout |
///
/// Every owning service offers the same three calls (`host_service`), each
/// idempotent, so the leader can repeat them on every pass and a new
/// leader can start over:
///
/// - `join` (the `join` step in `ready`): take the host on. A service
///   adds the node to its placement only once a later `refresh` says
///   `in_service` (Requirement 8.3), and for a service VM only once that VM
///   has enrolled as well (8.5, the service's own check).
/// - `refresh`: the host's state, rack, spine, power domain or layout
///   changed. `cordoned` and later mean "place nothing new here" (8.2,
///   8.3); the failure domains are what EC2's server record and khold's
///   and S3's placement groups carry (1.7, 17.6), and the service follows
///   an operator's change. Sent once per change, and once for every host
///   after a leader change.
/// - `drain` (the `drain` step in `draining`): empty the host. The first
///   call asks, later ones poll; each answers `done`, `pending` with
///   progress, or `refused` when finishing would leave a volume, Raft group
///   or object below its replica count with no target (10.5). A forced
///   drain is never refused: it answers `done` with what it left degraded.
///   EC2 gets the deadline of its scheduled events (10.2): the drain step's
///   start plus the goal's window, 24 hours by default.
/// - `absence` (the `drain` step of a layout change, task 19): may the
///   host be absent for one reboot with what it holds kept? This is
///   Requirement 12.3's check, asked of each service VM the change keeps
///   (17.7): `done` when every group or object keeps its quorum without
///   the node, `refused` when it would not, `pending` while a repair
///   elsewhere has to finish first. EC2 answers it on a mixed host by
///   publishing a `system-reboot` scheduled event for the host's
///   instances with the request's deadline, and `done` once they may be
///   rebooted; on a dedicated host it has nothing to do.
///
/// `service_agent` runs these on the registry leader and finishes the
/// `join` and `drain` steps: done when every owning service says done,
/// failed (with the service's reason) when one refuses. A storage vm_host
/// with a layout is drained as a vm_host and as each service VM's service
/// at once (10.7), so the step waits for all of them. A layout change's
/// drain (goal `relayout`) drains only the service VMs the change takes
/// drives from or removes, and asks every other owning service `absence`.
/// An image upgrade (goal `reprovision`, role kept, task 13) drains EC2
/// and asks khold and S3 `absence`; a role change drains every owner.
/// When a layout or role change takes the host from a service, that
/// service is told the host is `retired` for it at the next refresh.
///
/// **The wire.** A service that is not in this process is reached with
/// one JSON request per call, `POST /kythira-metal/v1/host` over mutual
/// TLS (metal's node certificate on one side, the service's on the
/// other), answered with a JSON status (`encode_link_request`,
/// `decode_link_answer`). `serve_link_request` is the other side: a
/// service mounts it on its internal listener over its own `host_service`.
/// Every decoder is strict: a field nobody reads is refused.

#include <kythira/metal/enrollment_json.hpp>
#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/registry.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// A service that owns hosts.
enum class owning_service : std::uint8_t {
    ec2 = 1,
    khold,
    s3_storage,
};

[[nodiscard]] constexpr auto to_string(owning_service s) noexcept -> std::string_view {
    switch (s) {
        case owning_service::ec2:
            return "ec2";
        case owning_service::khold:
            return "khold";
        case owning_service::s3_storage:
            return "s3_storage";
    }
    return "unknown";
}

[[nodiscard]] constexpr auto parse_owning_service(std::string_view s) noexcept
    -> std::optional<owning_service> {
    for (const auto o : {owning_service::ec2, owning_service::khold, owning_service::s3_storage}) {
        if (to_string(o) == s) {
            return o;
        }
    }
    return std::nullopt;
}

/// Who owns `h` (Requirements 8.1, 8.5, 10.7), in a fixed order.
[[nodiscard]] inline auto owning_services(const host_record& h) -> std::vector<owning_service> {
    switch (h.role) {
        case host_role::khold:
            return {owning_service::khold};
        case host_role::s3_storage:
            return {owning_service::s3_storage};
        case host_role::vm_host: {
            std::vector<owning_service> out{owning_service::ec2};
            if (h.layout.find(service_kind::khold) != nullptr) {
                out.push_back(owning_service::khold);
            }
            if (h.layout.find(service_kind::s3_storage) != nullptr) {
                out.push_back(owning_service::s3_storage);
            }
            return out;
        }
    }
    return {};
}

/// What a service is told about a host.
struct service_host_view {
    std::uint64_t host_id = 0;
    host_class cls = host_class::storage;
    host_role role = host_role::khold;
    host_kind kind = host_kind::linux_host;
    host_state state = host_state::registered;
    /// Its failure domains (Requirement 1.7, 17.6); empty where not named.
    std::string rack;
    std::string spine;
    std::string power_domain;
    /// The service VMs its layout runs, and whether it takes tenants beside
    /// them (17.8: a host with service VMs is dedicated unless mixed).
    std::vector<service_kind> service_vms;
    bool mixed = false;
    /// The host certificate's serial, which a service VM's certificate
    /// names alongside (17.5).
    std::string certificate_serial;
    /// What the host's enrollment proved, and whether the operator lets
    /// `hosted_software` work run on it (task 21): a placement that
    /// requires `trust: tpm` takes only `tpm` hosts (Requirement 6.9).
    trust trust_level = trust::none;
    bool allow_hosted_software = false;

    /// Whether work may land here (Requirement 6.9): with `requires_tpm`
    /// (an instance type, tenant or volume class asking `trust: tpm`) only
    /// on a `tpm` host; without, also on a `hosted_tpm` host, and on a
    /// `hosted_software` one only where the operator allowed it.
    [[nodiscard]] auto eligible(bool requires_tpm) const -> bool {
        switch (trust_level) {
            case trust::tpm:
                return true;
            case trust::hosted_tpm:
                return !requires_tpm;
            case trust::hosted_software:
                return !requires_tpm && allow_hosted_software;
            case trust::window:
                // A window host runs khold or S3 only (6.2), never tenants.
                return !requires_tpm;
            case trust::none:
                return false;
        }
        return false;
    }

    /// EC2 sees no tenant capacity on a host with service VMs unless it is
    /// mixed (Requirement 17.8).
    [[nodiscard]] auto dedicated() const -> bool { return !service_vms.empty() && !mixed; }

    friend auto operator==(const service_host_view&, const service_host_view&) -> bool = default;
};

[[nodiscard]] inline auto service_view(const host_record& h, const rack_record* rack)
    -> service_host_view {
    service_host_view v{.host_id = h.host_id,
                        .cls = h.cls,
                        .role = h.role,
                        .kind = h.kind,
                        .state = h.state,
                        .rack = h.rack,
                        .spine = rack != nullptr ? rack->spine : std::string(),
                        .power_domain = rack != nullptr ? rack->power_domain : std::string(),
                        .service_vms = {},
                        .mixed = h.layout.mixed,
                        .certificate_serial = h.certificate_serial,
                        .trust_level = h.trust_level,
                        .allow_hosted_software = h.allow_hosted_software};
    for (const auto& vm : h.layout.vms) {
        v.service_vms.push_back(vm.service);
    }
    return v;
}

/// Who owned the host a view describes.
[[nodiscard]] inline auto owning_services(const service_host_view& v)
    -> std::vector<owning_service> {
    host_record h;
    h.role = v.role;
    for (const auto k : v.service_vms) {
        h.layout.vms.push_back(
            {.service = k, .drives = {}, .cpus = {}, .memory_mib = 0, .net = {}});
    }
    return owning_services(h);
}

/// A drain's terms (Requirement 10.2, 10.5).
struct drain_request {
    bool force = false;
    /// Registry time by which EC2 stops what still runs (scheduled events).
    std::int64_t deadline_ms = 0;

    friend auto operator==(const drain_request&, const drain_request&) -> bool = default;
};

enum class link_status : std::uint8_t {
    done = 1,
    /// Under way (a drain moving, a join waiting on the service); ask again.
    pending,
    /// Not without data loss (Requirement 10.5) or not at all (a join the
    /// service will not take); `detail` says why.
    refused,
};

[[nodiscard]] constexpr auto to_string(link_status s) noexcept -> std::string_view {
    switch (s) {
        case link_status::done:
            return "done";
        case link_status::pending:
            return "pending";
        case link_status::refused:
            return "refused";
    }
    return "unknown";
}

struct link_answer {
    link_status status = link_status::pending;
    std::string detail;
    /// A forced drain's casualties: volumes, groups or objects left below
    /// their replica count (Requirement 10.5).
    std::vector<std::string> degraded;

    friend auto operator==(const link_answer&, const link_answer&) -> bool = default;
};

/// One owning service, as metal reaches it. Every call is idempotent.
class host_service {
public:
    host_service() = default;
    host_service(const host_service&) = delete;
    auto operator=(const host_service&) -> host_service& = delete;
    host_service(host_service&&) = delete;
    auto operator=(host_service&&) -> host_service& = delete;
    virtual ~host_service() = default;

    [[nodiscard]] virtual auto join(const service_host_view& host) -> link_answer = 0;
    [[nodiscard]] virtual auto refresh(const service_host_view& host) -> link_answer = 0;
    [[nodiscard]] virtual auto drain(const service_host_view& host, const drain_request& request)
        -> link_answer = 0;
    /// Requirement 12.3 for one reboot (task 19); `request.force` is never
    /// set, and `deadline_ms` is EC2's scheduled event's.
    [[nodiscard]] virtual auto absence(const service_host_view& host, const drain_request& request)
        -> link_answer = 0;
};

/// The owning service that runs a service VM of `kind`.
[[nodiscard]] constexpr auto owner_of(service_kind kind) noexcept -> owning_service {
    return kind == service_kind::khold ? owning_service::khold : owning_service::s3_storage;
}

// ---- the leader's agent ------------------------------------------------------------

struct service_agent_config {
    /// The actor its reports name in host history.
    std::string actor = "services";
};

/// Runs joins, refreshes and drains against the owning services on the
/// registry leader, and finishes the `join` and `drain` steps.
class service_agent {
public:
    /// The link to a service, or null when this node has none for it (the
    /// step then waits, and its deadline fails it).
    using service_lookup = std::function<host_service*(owning_service)>;

    service_agent(registry_access& registry, service_lookup services, service_agent_config cfg = {})
        : _registry(registry), _services(std::move(services)), _cfg(std::move(cfg)) {}

    /// One pass at `now_ms`; the number of service calls made.
    auto tick(std::int64_t now_ms) -> std::size_t {
        struct item {
            host_record host;
            service_host_view view;
        };
        std::vector<item> hosts;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    hosts.push_back({h, service_view(h, sm.rack(h.rack))});
                }
            })) {
            return 0;
        }
        std::size_t calls = 0;
        for (const auto& [h, view] : hosts) {
            const bool current =
                h.step.seq != 0 && h.step.state_entered == h.state_entered &&
                h.step.state == h.state &&
                (h.step.status == step_status::pending || h.step.status == step_status::running);
            if (current && h.step.kind == step_kind::join) {
                calls += join(h, view, now_ms);
            } else if (current && h.step.kind == step_kind::drain) {
                calls += drain(h, view, now_ms);
            }
            calls += refresh(h, view);
        }
        return calls;
    }

    /// Forget what was sent (a leader change does this by starting a new
    /// agent).
    auto reset() -> void { _sent.clear(); }

private:
    /// Hosts a service knows: handed over, and not yet a tombstone it was
    /// never told about.
    [[nodiscard]] static auto known_to_services(host_state s) -> bool {
        using enum host_state;
        return s == in_service || s == cordoned || s == draining || s == drained || s == wiping ||
               s == lost || s == retired;
    }

    auto refresh(const host_record& h, const service_host_view& view) -> std::size_t {
        const auto it = _sent.find(h.host_id);
        if (!known_to_services(h.state) || (h.state == host_state::retired && it == _sent.end())) {
            return 0;
        }
        if (it != _sent.end() && it->second == view) {
            return 0;
        }
        std::size_t calls = 0;
        bool all = true;
        for (const auto s : owning_services(h)) {
            auto* link = _services(s);
            if (link == nullptr) {
                all = false;
                continue;
            }
            ++calls;
            all = link->refresh(view).status == link_status::done && all;
        }
        // A service that owned the host as last told and owns it no more
        // (a layout change dropped its service VM, or a role change moved
        // the host to another service) hears that it is gone for it.
        if (it != _sent.end()) {
            const auto now_owners = owning_services(h);
            for (const auto s : owning_services(it->second)) {
                if (std::ranges::find(now_owners, s) != now_owners.end()) {
                    continue;
                }
                auto* link = _services(s);
                if (link == nullptr) {
                    all = false;
                    continue;
                }
                ++calls;
                auto gone = view;
                gone.state = host_state::retired;
                all = link->refresh(gone).status == link_status::done && all;
            }
        }
        if (all) {
            _sent.insert_or_assign(h.host_id, view);
        }
        return calls;
    }

    auto join(const host_record& h, const service_host_view& view, std::int64_t now_ms)
        -> std::size_t {
        std::size_t calls = 0;
        bool all = true;
        for (const auto s : owning_services(h)) {
            auto* link = _services(s);
            if (link == nullptr) {
                all = false;
                continue;
            }
            ++calls;
            const auto a = link->join(view);
            if (a.status == link_status::refused) {
                report(h, now_ms, false,
                       std::string(to_string(s)) + " refused the host: " + a.detail);
                return calls;
            }
            all = a.status == link_status::done && all;
        }
        if (all) {
            report(h, now_ms, true, {});
        }
        return calls;
    }

    auto drain(const host_record& h, const service_host_view& view, std::int64_t now_ms)
        -> std::size_t {
        const drain_request req{
            .force = h.drain_force,
            .deadline_ms = h.step.begun_ms +
                           (h.drain_window_ms != 0 ? h.drain_window_ms : default_drain_window_ms)};
        std::size_t calls = 0;
        bool all = true;
        std::string degraded;
        // Every service is asked on every pass, all at once (Requirement
        // 10.7): one refusal fails the step only after the others were
        // asked too, so a retry finds them under way.
        std::optional<std::string> refusal;
        // A layout change drains only what it takes drives from; the rest
        // must tolerate one reboot (Requirements 17.7, 12.3). So does an
        // image upgrade that keeps the role, except that EC2 drains (12.1,
        // 12.3); a role change drains everything (12.2, 12.4).
        const bool relayout = h.goal == host_goal::relayout;
        const bool upgrade = h.goal == host_goal::reprovision && !h.pending_role;
        const bool keeps = relayout || upgrade;
        const auto changed = changed_services(h.layout, h.next_layout());
        for (const auto s : owning_services(h)) {
            auto* link = _services(s);
            if (link == nullptr) {
                all = false;
                continue;
            }
            ++calls;
            const bool drains =
                !keeps || (upgrade && s == owning_service::ec2) ||
                std::ranges::any_of(changed, [&](auto k) { return owner_of(k) == s; });
            const auto a =
                drains ? link->drain(view, req)
                       : link->absence(view, {.force = false, .deadline_ms = req.deadline_ms});
            if (a.status == link_status::refused && !drains) {
                if (!refusal) {
                    refusal = std::string(to_string(s)) +
                              " cannot do without the host for a reboot: " + a.detail;
                }
                continue;
            }
            if (a.status == link_status::refused && !req.force) {
                if (!refusal) {
                    refusal = std::string(to_string(s)) + " refused the drain: " + a.detail;
                }
                continue;
            }
            all = a.status == link_status::done && all;
            for (const auto& d : a.degraded) {
                degraded += (degraded.empty() ? "" : ", ") + std::string(to_string(s)) + ":" + d;
            }
        }
        if (refusal) {
            report(h, now_ms, false,
                   *refusal + (keeps ? std::string(" (retry once it can, or DrainHost first)")
                                     : std::string(" (DrainHost with Force drains anyway)")));
        } else if (all) {
            report(h, now_ms, true,
                   degraded.empty() ? std::string() : "forced; left degraded: " + degraded);
        }
        return calls;
    }

    auto report(const host_record& h, std::int64_t now_ms, bool ok, std::string detail) -> void {
        if (detail.size() > registry_limits::reason) {
            detail.resize(registry_limits::reason - 3);
            detail += "...";
        }
        (void)_registry.propose(
            {.now_ms = now_ms,
             .actor = _cfg.actor,
             .op = report_step_command{
                 .host_id = h.host_id, .seq = h.step.seq, .ok = ok, .detail = std::move(detail)}});
    }

    registry_access& _registry;
    service_lookup _services;
    service_agent_config _cfg;
    std::map<std::uint64_t, service_host_view> _sent;
};

// ---- sanitizing released drives (task 19) -----------------------------------------

/// What runs hull's sanitize mode for a host's released drives
/// (hull-host-agent Requirement 11.6): the signed `service_vm` mailbox
/// command, sent through helm (task 16). Idempotent: the first call starts
/// it, later ones poll. `done` when every drive reported a finished
/// sanitize, `refused` (with the drives that failed) when one did not.
class drive_sanitizer {
public:
    drive_sanitizer() = default;
    drive_sanitizer(const drive_sanitizer&) = delete;
    auto operator=(const drive_sanitizer&) -> drive_sanitizer& = delete;
    drive_sanitizer(drive_sanitizer&&) = delete;
    auto operator=(drive_sanitizer&&) -> drive_sanitizer& = delete;
    virtual ~drive_sanitizer() = default;

    [[nodiscard]] virtual auto sanitize(const host_record& host,
                                        const std::vector<std::string>& drives) -> link_answer = 0;
};

/// Finishes `sanitize` steps on the registry leader.
class sanitize_agent {
public:
    /// The sanitizer for a host, or null when this node has none (the
    /// step then waits, and its deadline fails it).
    using sanitizer_lookup = std::function<drive_sanitizer*(const host_record&)>;

    sanitize_agent(registry_access& registry, sanitizer_lookup sanitizers,
                   std::string actor = "sanitize")
        : _registry(registry), _sanitizers(std::move(sanitizers)), _actor(std::move(actor)) {}

    /// One pass at `now_ms`; the number of sanitizer calls made.
    auto tick(std::int64_t now_ms) -> std::size_t {
        std::vector<host_record> hosts;
        if (!_registry.read([&](const registry_state_machine<>& sm) {
                for (const auto& [id, h] : sm.hosts()) {
                    if (h.step.seq != 0 && h.step.state_entered == h.state_entered &&
                        h.step.kind == step_kind::sanitize &&
                        (h.step.status == step_status::pending ||
                         h.step.status == step_status::running)) {
                        hosts.push_back(h);
                    }
                }
            })) {
            return 0;
        }
        std::size_t calls = 0;
        for (const auto& h : hosts) {
            const auto drives = h.pending_layout ? released_drives(h.layout, *h.pending_layout)
                                                 : std::vector<std::string>{};
            if (drives.empty()) {
                report(h, now_ms, true, "nothing to sanitize");
                continue;
            }
            auto* s = _sanitizers(h);
            if (s == nullptr) {
                continue;
            }
            ++calls;
            const auto a = s->sanitize(h, drives);
            if (a.status == link_status::done) {
                report(h, now_ms, true, std::to_string(drives.size()) + " drives sanitized");
            } else if (a.status == link_status::refused) {
                report(h, now_ms, false, "sanitize failed: " + a.detail);
            }
        }
        return calls;
    }

private:
    auto report(const host_record& h, std::int64_t now_ms, bool ok, std::string detail) -> void {
        if (detail.size() > registry_limits::reason) {
            detail.resize(registry_limits::reason - 3);
            detail += "...";
        }
        (void)_registry.propose(
            {.now_ms = now_ms,
             .actor = _actor,
             .op = report_step_command{
                 .host_id = h.host_id, .seq = h.step.seq, .ok = ok, .detail = std::move(detail)}});
    }

    registry_access& _registry;
    sanitizer_lookup _sanitizers;
    std::string _actor;
};

// ---- the wire ----------------------------------------------------------------------

inline constexpr std::string_view link_path = "/kythira-metal/v1/host";
inline constexpr std::string_view link_content_type = "application/json";

enum class link_call : std::uint8_t {
    join = 1,
    refresh,
    drain,
    absence,
};

[[nodiscard]] constexpr auto to_string(link_call c) noexcept -> std::string_view {
    switch (c) {
        case link_call::join:
            return "join";
        case link_call::refresh:
            return "refresh";
        case link_call::drain:
            return "drain";
        case link_call::absence:
            return "absence";
    }
    return "unknown";
}

struct link_request {
    link_call call = link_call::join;
    /// The service the call is for, so one listener can serve several.
    owning_service service = owning_service::ec2;
    service_host_view host;
    drain_request drain;  ///< `drain` and `absence` only

    friend auto operator==(const link_request&, const link_request&) -> bool = default;
};

namespace link_detail {

namespace json = boost::json;

inline constexpr std::array<host_class, 2> classes = {host_class::storage, host_class::diskless};
inline constexpr std::array<host_role, 3> roles = {host_role::khold, host_role::s3_storage,
                                                   host_role::vm_host};
inline constexpr std::array<host_kind, 2> kinds = {host_kind::linux_host, host_kind::antikythera};

template<typename E, std::size_t N>
[[nodiscard]] auto parse(std::string_view s, const std::array<E, N>& values) -> std::optional<E> {
    for (const auto v : values) {
        if (to_string(v) == s) {
            return v;
        }
    }
    return std::nullopt;
}

[[nodiscard]] inline auto host_json(const service_host_view& v) -> json::object {
    json::array vms;
    for (const auto s : v.service_vms) {
        vms.emplace_back(to_string(s));
    }
    return {{"HostId", v.host_id},
            {"Class", to_string(v.cls)},
            {"Role", to_string(v.role)},
            {"Kind", to_string(v.kind)},
            {"State", to_string(v.state)},
            {"Rack", v.rack},
            {"Spine", v.spine},
            {"PowerDomain", v.power_domain},
            {"ServiceVms", std::move(vms)},
            {"Mixed", v.mixed},
            {"CertificateSerial", v.certificate_serial},
            {"Trust", to_string(v.trust_level)},
            {"AllowHostedSoftware", v.allow_hosted_software}};
}

[[nodiscard]] inline auto read_host(detail::fields& in, service_host_view& out) -> std::string {
    const auto* o = in.object("Host");
    if (o == nullptr) {
        return in.finish();
    }
    detail::fields f(*o, "Host.");
    out.host_id = f.u64("HostId");
    const auto cls = parse(f.string("Class"), classes);
    const auto role = parse(f.string("Role"), roles);
    const auto kind = parse(f.string("Kind"), kinds);
    const auto state = parse(f.string("State"), all_host_states());
    out.rack = f.string("Rack");
    out.spine = f.string("Spine");
    out.power_domain = f.string("PowerDomain");
    if (const auto* vms = f.array("ServiceVms")) {
        if (vms->size() > layout_limits::vms) {
            return "Host.ServiceVms has more than one VM per service";
        }
        for (const auto& v : *vms) {
            const auto s = v.is_string() ? parse_service_kind(v.as_string()) : std::nullopt;
            if (!s) {
                return "Host.ServiceVms holds something other than khold or s3_storage";
            }
            out.service_vms.push_back(*s);
        }
    }
    out.mixed = f.boolean("Mixed");
    out.certificate_serial = f.string("CertificateSerial");
    // Task 21: absent from a request a node before it sent.
    const auto trust_name = f.string("Trust", false);
    out.allow_hosted_software = f.boolean("AllowHostedSoftware", false);
    if (auto e = f.finish(); !e.empty()) {
        return e;
    }
    if (!trust_name.empty()) {
        bool known = false;
        for (const auto t :
             {trust::none, trust::tpm, trust::window, trust::hosted_tpm, trust::hosted_software}) {
            if (trust_name == to_string(t)) {
                out.trust_level = t;
                known = true;
            }
        }
        if (!known) {
            return "Host.Trust is not a trust level";
        }
    }
    if (!cls || !role || !kind || !state) {
        return "Host names an unknown class, role, kind or state";
    }
    if (out.host_id == 0) {
        return "Host.HostId must be positive";
    }
    out.cls = *cls;
    out.role = *role;
    out.kind = *kind;
    out.state = *state;
    return {};
}

}  // namespace link_detail

[[nodiscard]] inline auto encode_link_request(const link_request& r) -> std::string {
    boost::json::object o{{"Call", to_string(r.call)},
                          {"Service", to_string(r.service)},
                          {"Host", link_detail::host_json(r.host)}};
    if (r.call == link_call::drain || r.call == link_call::absence) {
        o["Drain"] =
            boost::json::object{{"Force", r.drain.force}, {"DeadlineMs", r.drain.deadline_ms}};
    }
    return boost::json::serialize(o);
}

[[nodiscard]] inline auto decode_link_request(std::string_view body)
    -> tpm2::decoded<link_request> {
    using result = tpm2::decoded<link_request>;
    auto parsed = detail::parse_object(body);
    if (!parsed) {
        return result::fail(parsed.error());
    }
    detail::fields in(parsed.value(), "");
    link_request out;
    const auto call = in.string("Call");
    const auto service = parse_owning_service(in.string("Service"));
    if (auto e = link_detail::read_host(in, out.host); !e.empty()) {
        return result::fail(e);
    }
    if (call == "join") {
        out.call = link_call::join;
    } else if (call == "refresh") {
        out.call = link_call::refresh;
    } else if (call == "drain" || call == "absence") {
        out.call = call == "drain" ? link_call::drain : link_call::absence;
        if (const auto* d = in.object("Drain")) {
            detail::fields f(*d, "Drain.");
            out.drain.force = f.boolean("Force");
            const auto deadline = f.u64("DeadlineMs");
            if (auto e = f.finish(); !e.empty()) {
                return result::fail(e);
            }
            if (deadline > static_cast<std::uint64_t>(INT64_MAX)) {
                return result::fail("Drain.DeadlineMs is out of range");
            }
            out.drain.deadline_ms = static_cast<std::int64_t>(deadline);
        }
    } else if (in.finish().empty()) {
        return result::fail("Call is not join, refresh, drain or absence");
    }
    if (auto e = in.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (!service) {
        return result::fail("Service is not ec2, khold or s3_storage");
    }
    out.service = *service;
    return out;
}

[[nodiscard]] inline auto encode_link_answer(const link_answer& a) -> std::string {
    boost::json::array degraded;
    for (const auto& d : a.degraded) {
        degraded.emplace_back(d);
    }
    return boost::json::serialize(boost::json::object{
        {"Status", to_string(a.status)}, {"Detail", a.detail}, {"Degraded", std::move(degraded)}});
}

/// At most this many degraded items in one answer.
inline constexpr std::size_t max_degraded = 1024;

[[nodiscard]] inline auto decode_link_answer(std::string_view body) -> tpm2::decoded<link_answer> {
    using result = tpm2::decoded<link_answer>;
    auto parsed = detail::parse_object(body);
    if (!parsed) {
        return result::fail(parsed.error());
    }
    detail::fields in(parsed.value(), "");
    link_answer out;
    const auto status = in.string("Status");
    out.detail = in.string("Detail", false);
    if (in.has("Degraded")) {
        if (const auto* a = in.array("Degraded")) {
            if (a->size() > max_degraded) {
                return result::fail("Degraded lists more than 1024 items");
            }
            for (const auto& d : *a) {
                if (!d.is_string()) {
                    return result::fail("Degraded holds a non-string");
                }
                out.degraded.emplace_back(d.as_string());
            }
        }
    }
    if (auto e = in.finish(); !e.empty()) {
        return result::fail(e);
    }
    if (status == "done") {
        out.status = link_status::done;
    } else if (status == "pending") {
        out.status = link_status::pending;
    } else if (status == "refused") {
        out.status = link_status::refused;
    } else {
        return result::fail("Status is not done, pending or refused");
    }
    return out;
}

/// One POST of `body` to `link_path`: the HTTP status and body, or nothing
/// when the exchange failed.
using link_transport =
    std::function<std::optional<std::pair<unsigned, std::string>>(std::string body)>;

/// A service reached over the wire. A failed exchange, an error status or
/// an answer that does not decode is `pending` with the reason: the agent
/// asks again on its next pass, and the step's deadline (join) or the
/// operator (drain) decides when to stop waiting.
class remote_host_service final : public host_service {
public:
    remote_host_service(owning_service service, link_transport transport)
        : _service(service), _transport(std::move(transport)) {}

    [[nodiscard]] auto join(const service_host_view& host) -> link_answer override {
        return call({.call = link_call::join, .service = _service, .host = host, .drain = {}});
    }
    [[nodiscard]] auto refresh(const service_host_view& host) -> link_answer override {
        return call({.call = link_call::refresh, .service = _service, .host = host, .drain = {}});
    }
    [[nodiscard]] auto drain(const service_host_view& host, const drain_request& request)
        -> link_answer override {
        return call(
            {.call = link_call::drain, .service = _service, .host = host, .drain = request});
    }
    [[nodiscard]] auto absence(const service_host_view& host, const drain_request& request)
        -> link_answer override {
        return call(
            {.call = link_call::absence, .service = _service, .host = host, .drain = request});
    }

private:
    auto call(const link_request& r) -> link_answer {
        const auto res = _transport(encode_link_request(r));
        if (!res) {
            return {.status = link_status::pending,
                    .detail = std::string(to_string(_service)) + " unreachable",
                    .degraded = {}};
        }
        if (res->first != 200) {
            return {.status = link_status::pending,
                    .detail = std::string(to_string(_service)) + " answered HTTP " +
                              std::to_string(res->first),
                    .degraded = {}};
        }
        auto a = decode_link_answer(res->second);
        if (!a) {
            return {.status = link_status::pending,
                    .detail = std::string(to_string(_service)) +
                              " answered something that does not decode: " + a.error(),
                    .degraded = {}};
        }
        return std::move(a).value();
    }

    owning_service _service;
    link_transport _transport;
};

/// The service's side: decode one request, run it on the service's own
/// `host_service` for that service (null: not served here), and answer.
/// Returns the HTTP status and body.
[[nodiscard]] inline auto serve_link_request(
    std::string_view body, const std::function<host_service*(owning_service)>& services)
    -> std::pair<unsigned, std::string> {
    auto r = decode_link_request(body);
    if (!r) {
        return {400, boost::json::serialize(boost::json::object{{"message", r.error()}})};
    }
    auto* s = services(r->service);
    if (s == nullptr) {
        return {404, boost::json::serialize(
                         boost::json::object{{"message", "this listener does not serve " +
                                                             std::string(to_string(r->service))}})};
    }
    link_answer a;
    switch (r->call) {
        case link_call::join:
            a = s->join(r->host);
            break;
        case link_call::refresh:
            a = s->refresh(r->host);
            break;
        case link_call::drain:
            a = s->drain(r->host, r->drain);
            break;
        case link_call::absence:
            a = s->absence(r->host, r->drain);
            break;
    }
    return {200, encode_link_answer(a)};
}

}  // namespace kythira::metal
