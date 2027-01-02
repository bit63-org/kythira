// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_sim_fleet.hpp
/// @brief The simulated backend: fake helms that speak the real link with
///        antikythera's codecs, over a model of hull
///        (`.kiro/specs/ec2-compatible-api/` task 5, Requirement 17.2).
///
/// A `sim_helm` does what helm does on the link:
///
/// - on every connection it sends `hello` (server_id, boot_id), then every
///   report it has not seen acknowledged and a fresh `inventory`, in
///   sequence order (a report older than one already committed would be
///   dropped as a duplicate, so the order matters);
/// - it forgets reports only when a `report_ack` covers them;
/// - it runs `envelope`s against its hull model the way hull does: the slot
///   must decode, name this server, be signed by a known controller key
///   over bytes `[0x00, 0xC0)`, and carry a sequence above the last one
///   accepted; then CREATE_VM, DESTROY_VM, CREATE_NETWORK, DELETE_NETWORK,
///   CREATE_VOLUME and DELETE_VOLUME change the model, and every command
///   gets a `command_outcome` report;
/// - it keeps every other record it receives (role certificates, frames)
///   for the test to inspect.
///
/// The test owns time and every fault (Requirement 17.2): `fail_next`
/// makes hull refuse the next command of a type with a given status,
/// `drop_next_reports` loses reports on the wire (helm still holds them and
/// replays them on the next connection), `partition` cuts the link and
/// `heal` restores it with the same boot, `reboot` starts a new helm boot
/// (its unacknowledged reports are lost, as on real hardware), and `lose`
/// takes the server away for good.
///
/// Each connection is a `link_session` on the fleet backend the test gives
/// it, created as the listener would after verifying a certificate that
/// names this server; `connect_as` lets a test present another server's
/// certificate to check the hello rule.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_fleet.hpp>

#include "helm/mailbox.hpp"
#include "proto/boot_image.hpp"
#include "proto/envelope.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/link.hpp"
#include "proto/power_policy.hpp"
#include "proto/report.hpp"
#include "proto/service_vm_layout.hpp"

#include <cstdint>
#include <deque>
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

namespace kythira::ec2 {

/// The model of one server's hull.
struct sim_hull {
    std::uint16_t _cores_total = 64;
    std::uint32_t _pages_1g_total = 256;
    std::map<std::uint64_t, ak::proto::InventoryVm> _vms{};
    std::map<std::uint64_t, ak::proto::InventoryVolume> _volumes;  ///< local volumes
    std::map<std::uint32_t, std::uint64_t> _networks;              ///< vni -> map_version
    std::map<std::uint32_t, std::uint64_t> _devices{};  ///< (slot << 16 | function) -> VM
    std::uint64_t _last_command_seq = 0;
    std::vector<std::uint64_t> _executed;  ///< sequence numbers run, in order
    /// host_power orders helm applied (metal task 16b), in order.
    std::vector<ak::proto::HostPowerAction> _power{};
    /// A storage host's service VMs by service (hull-host-agent task 12),
    /// and each one's drive serials, which a sanitize reports.
    std::map<std::uint8_t, ak::helm::mailbox::ServiceVmRunState> _service_vms{};
    std::map<std::uint8_t, std::vector<std::string>> _service_vm_drives{};

    [[nodiscard]] auto cores_used() const -> std::uint32_t {
        std::uint32_t n = 0;
        for (const auto& [id, vm] : _vms) {
            n += vm.vcpus;
        }
        return n;
    }
};

class sim_helm {
public:
    sim_helm(std::uint64_t server_id, std::map<std::uint16_t, ed25519_public> controller_keys,
             std::uint64_t seed = 1)
        : _server{server_id}, _keys{std::move(controller_keys)}, _rng{seed ^ server_id} {
        _boot = next_boot();
    }

    // ---- link --------------------------------------------------------------

    /// Connects through `backend` as a fleet node would, after verifying a
    /// certificate naming this server.
    auto connect(fleet_backend& backend, std::int64_t now_ms) -> void {
        connect_as(_server, backend, now_ms);
    }

    /// Connects presenting a certificate that names `cert_server`.
    auto connect_as(std::uint64_t cert_server, fleet_backend& backend, std::int64_t now_ms)
        -> void {
        if (_lost) {
            return;
        }
        disconnect(now_ms);
        _session = std::make_unique<link_session>(cert_server, backend);
        _decoder = ak::proto::RecordDecoder{};
        _close_reason.clear();
        std::vector<std::byte> bytes;
        append(bytes, ak::proto::RecordType::hello,
               *ak::proto::encode_hello({.server_id = _server, .boot_id = _boot}));
        // Everything not acknowledged, then a fresh inventory, in sequence
        // order.
        queue(inventory_body());
        for (const auto& [seq, payload] : _unacked) {
            if (_drop_next > 0) {
                --_drop_next;
                continue;
            }
            append(bytes, ak::proto::RecordType::report, payload);
        }
        deliver(bytes, now_ms);
    }

    auto disconnect(std::int64_t now_ms) -> void {
        if (_session) {
            _session->closed(now_ms);
            _session.reset();
        }
    }

    [[nodiscard]] auto connected() const -> bool { return _session && _session->open(); }
    [[nodiscard]] auto close_reason() const -> const std::string& { return _close_reason; }

    /// Fetches what the fleet has for this server and sends any reports
    /// queued since the last call.
    auto pump(std::int64_t now_ms) -> void {
        if (!connected()) {
            return;
        }
        std::vector<std::byte> bytes;
        for (const auto seq : _to_send) {
            const auto it = _unacked.find(seq);
            if (it == _unacked.end()) {
                continue;
            }
            if (_drop_next > 0) {
                --_drop_next;
                continue;
            }
            append(bytes, ak::proto::RecordType::report, it->second);
        }
        _to_send.clear();
        if (!bytes.empty()) {
            deliver(bytes, now_ms);
        }
        if (connected()) {
            take(_session->poll(now_ms), now_ms);
        }
    }

    // ---- reports -----------------------------------------------------------

    /// Queues a report helm would send; it goes out on the next pump.
    auto report(ak::proto::ReportBody body) -> std::uint64_t { return queue(std::move(body)); }

    [[nodiscard]] auto unacked() const -> std::size_t { return _unacked.size(); }
    [[nodiscard]] auto acked() const -> std::uint64_t { return _acked; }
    [[nodiscard]] auto boot_id() const -> std::uint64_t { return _boot; }
    [[nodiscard]] auto server_id() const -> std::uint64_t { return _server; }

    // ---- faults ------------------------------------------------------------

    /// hull refuses the next command of `type` with `status`, after
    /// letting `skip` of them through.
    auto fail_next(ak::helm::mailbox::Type type, ak::proto::CommandStatus status,
                   std::uint32_t skip = 0) -> void {
        _fail_next[type] = {status, skip};
    }
    auto drop_next_reports(std::size_t n) -> void { _drop_next = n; }
    /// The operator reconfigures the controller keys hull accepts
    /// (rotation, Requirement 6.2).
    auto set_controller_keys(std::map<std::uint16_t, ed25519_public> keys) -> void {
        _keys = std::move(keys);
    }
    auto partition(std::int64_t now_ms) -> void { disconnect(now_ms); }
    auto heal(fleet_backend& backend, std::int64_t now_ms) -> void { connect(backend, now_ms); }
    /// A new helm boot: report sequence restarts, unacknowledged reports
    /// are gone. hull keeps running, so its model stays.
    auto reboot(std::int64_t now_ms) -> void {
        disconnect(now_ms);
        _boot = next_boot();
        _next_seq = 1;
        _unacked.clear();
        _to_send.clear();
        _acked = 0;
    }
    auto lose(std::int64_t now_ms) -> void {
        disconnect(now_ms);
        _lost = true;
    }

    // ---- inspection --------------------------------------------------------

    [[nodiscard]] auto hull() -> sim_hull& { return _hull; }
    [[nodiscard]] auto hull() const -> const sim_hull& { return _hull; }
    [[nodiscard]] auto received() const -> const std::vector<ak::proto::Record>& {
        return _received;
    }
    /// The power policy helm keeps (az-cold-start task 2c), if one came:
    /// like antikythera's `PowerPolicyKeeper`, only a verified policy of a
    /// newer version replaces it, and helm answers nothing.
    [[nodiscard]] auto power_policy() const -> const std::optional<ak::proto::PowerPolicy>& {
        return _power_policy;
    }
    /// The service VM layout helm keeps (antikythera
    /// `ServiceVmLayoutKeeper`): only a verified record of a newer
    /// generation replaces it.
    [[nodiscard]] auto service_vm_layout() const
        -> const std::optional<ak::proto::ServiceVmLayout>& {
        return _layout;
    }
    /// The host's hull assignment helm keeps (antikythera `HostBooter`):
    /// only a verified record of a newer assignment version replaces it.
    [[nodiscard]] auto boot_image() const -> const std::optional<ak::proto::BootImage>& {
        return _boot_image;
    }
    [[nodiscard]] auto outcomes() const -> const std::vector<ak::proto::CommandOutcome>& {
        return _outcomes;
    }

private:
    auto next_boot() -> std::uint64_t {
        std::uint64_t b = 0;
        while (b == 0) {
            b = _rng();
        }
        return b;
    }

    auto inventory_body() const -> ak::proto::Inventory {
        ak::proto::Inventory inv;
        inv.boot_id = _boot;
        inv.last_command_seq = _hull._last_command_seq;
        inv.cores_total = _hull._cores_total;
        const auto used = _hull.cores_used();
        inv.cores_free =
            static_cast<std::uint16_t>(used >= _hull._cores_total ? 0 : _hull._cores_total - used);
        inv.pages_1g_total = _hull._pages_1g_total;
        inv.pages_1g_free = _hull._pages_1g_total;
        for (const auto& [id, vm] : _hull._vms) {
            inv.vms.push_back(vm);
        }
        for (const auto& [id, v] : _hull._volumes) {
            inv.volumes.push_back(v);
        }
        for (const auto& [vni, version] : _hull._networks) {
            inv.networks.push_back({.vni = vni, .map_version = version});
        }
        return inv;
    }

    auto queue(ak::proto::ReportBody body) -> std::uint64_t {
        const auto seq = _next_seq;
        auto bytes = ak::proto::encode_report(
            {.server_id = _server, .report_seq = seq, .body = std::move(body)});
        if (!bytes) {
            return 0;
        }
        ++_next_seq;
        _unacked[seq] = std::move(*bytes);
        _to_send.push_back(seq);
        return seq;
    }

    static auto append(std::vector<std::byte>& out, ak::proto::RecordType type,
                       std::span<const std::byte> payload) -> void {
        auto framed = ak::proto::encode_record(type, payload);
        out.insert(out.end(), framed->begin(), framed->end());
    }

    auto deliver(std::span<const std::byte> bytes, std::int64_t now_ms) -> void {
        if (!_session) {
            return;
        }
        // The hello path sent the inventory with the replay: drop it from
        // the pending list so pump does not send it twice.
        _to_send.clear();
        take(_session->receive(bytes, now_ms), now_ms);
    }

    auto take(link_session::step s, std::int64_t now_ms) -> void {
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
            _close_reason = s._reason;
            disconnect(now_ms);
        }
    }

    auto handle(const ak::proto::Record& rec) -> void {
        namespace p = ak::proto;
        if (rec.type == p::RecordType::report_ack) {
            const auto ack = p::decode_report_ack(rec.payload);
            if (ack && ack->server_id == _server) {
                _acked = std::max(_acked, ack->report_seq);
                _unacked.erase(_unacked.begin(), _unacked.upper_bound(ack->report_seq));
            }
            return;
        }
        _received.push_back(rec);
        if (rec.type == p::RecordType::envelope) {
            run_envelope(rec.payload);
        } else if (rec.type == p::RecordType::host_power) {
            run_host_power(rec.payload);
        } else if (rec.type == p::RecordType::power_policy) {
            keep_power_policy(rec.payload);
        } else if (rec.type == p::RecordType::service_vm_layout) {
            keep_layout(rec.payload);
        } else if (rec.type == p::RecordType::boot_image) {
            keep_boot_image(rec.payload);
        }
    }

    [[nodiscard]] auto verified(ak::proto::KeyId key_id, std::span<const std::byte> signed_bytes,
                                const ak::proto::Ed25519Signature& signature) const -> bool {
        const auto key = _keys.find(key_id);
        return key != _keys.end() && ed25519_verify(key->second, signed_bytes, signature);
    }

    auto keep_layout(std::span<const std::byte> payload) -> void {
        namespace p = ak::proto;
        const auto layout = p::decode_service_vm_layout(payload);
        if (!layout || layout->server_id != _server ||
            (_layout && layout->generation <= _layout->generation) ||
            !verified(layout->key_id, p::service_vm_layout_signed_bytes(payload),
                      layout->signature)) {
            return;
        }
        _layout = *layout;
    }

    auto keep_boot_image(std::span<const std::byte> payload) -> void {
        namespace p = ak::proto;
        const auto b = p::decode_boot_image(payload);
        if (!b || b->server_id != _server || b->image.kind != p::HostImageKind::hull ||
            (_boot_image && b->assignment_version <= _boot_image->assignment_version) ||
            !verified(b->key_id, p::boot_image_signed_bytes(payload), b->signature)) {
            return;
        }
        _boot_image = *b;
    }

    auto keep_power_policy(std::span<const std::byte> payload) -> void {
        namespace p = ak::proto;
        const auto policy = p::decode_power_policy(payload);
        if (!policy || policy->server_id != _server ||
            (_power_policy && policy->policy_version <= _power_policy->policy_version)) {
            return;
        }
        const auto key = _keys.find(policy->key_id);
        if (key == _keys.end() ||
            !ed25519_verify(key->second, p::power_policy_signed_bytes(payload),
                            policy->signature)) {
            return;
        }
        _power_policy = *policy;
    }

    /// helm's own host_power handling (antikythera `apply_host_power`): it
    /// verifies the frame, claims its sequence number from the same space
    /// as the mailbox's, and reports the outcome under the record's command.
    auto run_host_power(std::span<const std::byte> payload) -> void {
        namespace p = ak::proto;
        constexpr auto command = p::link_record_command(p::RecordType::host_power);
        const auto order = p::decode_host_power(payload);
        if (!order) {
            return;  // helm drops what it cannot decode
        }
        if (order->server_id != _server) {
            outcome(order->seq, command, p::CommandStatus::wrong_server);
            return;
        }
        const auto key = _keys.find(order->key_id);
        if (key == _keys.end() ||
            !ed25519_verify(key->second, p::host_lifecycle_signed_bytes(payload),
                            order->signature)) {
            outcome(order->seq, command, p::CommandStatus::bad_signature);
            return;
        }
        if (order->seq <= _hull._last_command_seq) {
            outcome(order->seq, command, p::CommandStatus::stale_sequence);
            return;
        }
        _hull._last_command_seq = order->seq;
        _hull._executed.push_back(order->seq);
        if (order->action != p::HostPowerAction::on && !_hull._vms.empty() && !order->force) {
            outcome(order->seq, command, p::CommandStatus::conflict);
            return;
        }
        _hull._power.push_back(order->action);
        outcome(order->seq, command, p::CommandStatus::ok);
    }

    auto run_envelope(std::span<const std::byte> payload) -> void {
        namespace p = ak::proto;
        namespace mb = ak::helm::mailbox;
        const auto env = p::decode_envelope(payload);
        if (!env) {
            return;  // helm drops what it cannot decode; nothing reaches hull
        }
        const auto msg = mb::decode(env->slot);
        const auto seq = p::slot_seq(env->slot);
        if (!msg) {
            outcome(seq, 0, p::CommandStatus::malformed);
            return;
        }
        const auto type = static_cast<std::uint16_t>(msg->header.type);
        if (msg->header.server_id != _server) {
            outcome(seq, type, p::CommandStatus::wrong_server);
            return;
        }
        const auto key = _keys.find(msg->header.key_id);
        const auto signed_bytes = std::span<const std::byte>{env->slot}.first(mb::signature_offset);
        if (key == _keys.end() || !ed25519_verify(key->second, signed_bytes, msg->signature)) {
            outcome(seq, type, p::CommandStatus::bad_signature);
            return;
        }
        if (seq <= _hull._last_command_seq) {
            outcome(seq, type, p::CommandStatus::stale_sequence);
            return;
        }
        _hull._last_command_seq = seq;
        _hull._executed.push_back(seq);
        if (const auto f = _fail_next.find(msg->header.type); f != _fail_next.end()) {
            if (f->second.second > 0) {
                --f->second.second;
            } else {
                const auto status = f->second.first;
                _fail_next.erase(f);
                outcome(seq, type, status);
                return;
            }
        }
        const auto body = mb::decode_body(*msg);
        if (!body) {
            outcome(seq, type, p::CommandStatus::malformed);
            return;
        }
        outcome(seq, type, execute(*body));
    }

    auto execute(const ak::helm::mailbox::Body& body) -> ak::proto::CommandStatus {
        namespace p = ak::proto;
        namespace mb = ak::helm::mailbox;
        if (const auto* c = std::get_if<mb::CreateVm>(&body)) {
            if (_hull._vms.contains(c->vm_id)) {
                return p::CommandStatus::conflict;
            }
            if (_hull.cores_used() + c->vcpus > _hull._cores_total) {
                return p::CommandStatus::insufficient_resources;
            }
            _hull._vms[c->vm_id] = {
                .vm_id = c->vm_id, .vcpus = c->vcpus, .memory_mib = c->memory_mib};
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::DestroyVm>(&body)) {
            if (_hull._vms.erase(c->vm_id) == 0) {
                return p::CommandStatus::unknown_vm;
            }
            std::erase_if(_hull._devices, [c](const auto& kv) { return kv.second == c->vm_id; });
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::AttachDevice>(&body)) {
            if (!_hull._vms.contains(c->vm_id)) {
                return p::CommandStatus::unknown_vm;
            }
            const auto key = (std::uint32_t{c->device.slot} << 16U) | c->device.function;
            if (!_hull._devices.try_emplace(key, c->vm_id).second) {
                return p::CommandStatus::conflict;
            }
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::DetachDevice>(&body)) {
            const auto key = (std::uint32_t{c->device.slot} << 16U) | c->device.function;
            const auto it = _hull._devices.find(key);
            if (it == _hull._devices.end() || it->second != c->vm_id) {
                return p::CommandStatus::unknown_device;
            }
            _hull._devices.erase(it);
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::AttachVolume>(&body)) {
            // A volume plugs into a storage function of a running VM (a
            // local volume it made, or a network volume the backend has
            // attached to this server).
            if (!_hull._vms.contains(c->vm_id)) {
                return p::CommandStatus::unknown_vm;
            }
            const auto key = (std::uint32_t{c->device.slot} << 16U) | c->device.function;
            if (!_hull._devices.try_emplace(key, c->vm_id).second) {
                return p::CommandStatus::conflict;
            }
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::DetachVolume>(&body)) {
            const auto key = (std::uint32_t{c->device.slot} << 16U) | c->device.function;
            const auto it = _hull._devices.find(key);
            if (it == _hull._devices.end() || it->second != c->vm_id) {
                return p::CommandStatus::unknown_device;
            }
            _hull._devices.erase(it);
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::CreateNetwork>(&body)) {
            _hull._networks.try_emplace(c->vni, 0);
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::DeleteNetwork>(&body)) {
            _hull._networks.erase(c->vni);
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::CreateVolume>(&body)) {
            if (_hull._volumes.contains(c->volume_id)) {
                return p::CommandStatus::conflict;
            }
            _hull._volumes[c->volume_id] = {
                .volume_id = c->volume_id, .owner_vm = c->owner_vm, .size_gib = c->size_gib};
            return p::CommandStatus::ok;
        }
        if (const auto* c = std::get_if<mb::DeleteVolume>(&body)) {
            return _hull._volumes.erase(c->volume_id) > 0 ? p::CommandStatus::ok
                                                          : p::CommandStatus::unknown_volume;
        }
        if (const auto* c = std::get_if<mb::ServiceVmCommand>(&body)) {
            return service_vm(*c);
        }
        return p::CommandStatus::ok;  // the model accepts what it does not track
    }

    /// hull's SERVICE_VM handler: the state after the command, a
    /// service_vm_state report on each change, and one drive_sanitized
    /// report per drive for a sanitize (which then leaves the VM stopped).
    auto service_vm(const ak::helm::mailbox::ServiceVmCommand& c) -> ak::proto::CommandStatus {
        namespace p = ak::proto;
        namespace mb = ak::helm::mailbox;
        const auto it = _hull._service_vms.find(c.service);
        if (it == _hull._service_vms.end()) {
            return p::CommandStatus::unknown_device;
        }
        auto& state = it->second;
        const auto before = state;
        switch (c.op) {
            case mb::ServiceVmOp::status:
                break;
            case mb::ServiceVmOp::stop:
                state = mb::ServiceVmRunState::stopped;
                break;
            case mb::ServiceVmOp::start:
                state = mb::ServiceVmRunState::running;
                break;
            case mb::ServiceVmOp::sanitize:
                for (const auto& serial : _hull._service_vm_drives[c.service]) {
                    queue(p::DriveSanitizedReport{.service = static_cast<p::ServiceKind>(c.service),
                                                  .result = p::ServiceVmSanitize::ok,
                                                  .action = 4,
                                                  .serial = p::identity_text(serial)});
                }
                state = mb::ServiceVmRunState::stopped;
                break;
        }
        if (state != before) {
            p::ServiceVmStateReport r{
                .service = static_cast<p::ServiceKind>(c.service),
                .state = static_cast<p::ServiceVmState>(state),
                .drives = static_cast<std::uint8_t>(_hull._service_vm_drives[c.service].size())};
            constexpr std::string_view network = "port";  // the VM's network: a port of its own
            std::ranges::copy(network, r.network.begin());
            queue(r);
        }
        return p::CommandStatus::ok;
    }

    auto outcome(std::uint64_t seq, std::uint16_t command, ak::proto::CommandStatus status)
        -> void {
        ak::proto::CommandOutcome o{
            .in_reply_to = seq, .command = command, .status = status, .payload = {}};
        _outcomes.push_back(o);
        queue(std::move(o));
    }

    std::uint64_t _server;
    std::map<std::uint16_t, ed25519_public> _keys{};
    std::mt19937_64 _rng;
    std::uint64_t _boot = 0;
    std::uint64_t _next_seq = 1;
    std::uint64_t _acked = 0;
    std::map<std::uint64_t, std::vector<std::byte>> _unacked{};
    std::vector<std::uint64_t> _to_send{};
    std::size_t _drop_next = 0;
    bool _lost = false;
    std::map<ak::helm::mailbox::Type, std::pair<ak::proto::CommandStatus, std::uint32_t>>
        _fail_next{};
    std::unique_ptr<link_session> _session;
    ak::proto::RecordDecoder _decoder;
    std::string _close_reason{};
    sim_hull _hull;
    std::vector<ak::proto::Record> _received{};
    std::optional<ak::proto::PowerPolicy> _power_policy{};
    std::optional<ak::proto::ServiceVmLayout> _layout{};
    std::optional<ak::proto::BootImage> _boot_image{};
    std::vector<ak::proto::CommandOutcome> _outcomes{};
};

}  // namespace kythira::ec2
