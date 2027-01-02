// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_instances.hpp
/// @brief The instance records and their group's state machine
///        (`.kiro/specs/ec2-compatible-api/` task 13, Requirements 7.5,
///        7.7 and 7.8; design "Partitioning": the instance group holds
///        instances and their workflows).
///
/// ### One record per instance
///
/// What EC2 shows of an instance and the controller must remember: the
/// account, the reservation it was launched in, its type and the cores and
/// memory that type gave it at launch, the image, the zone, subnet and
/// VPC, the key pair's name, user data, its network interfaces and block
/// devices, the server it runs on, its attributes, tags and times. The
/// network interfaces' addresses live in the network group
/// (ec2_network_group.hpp) and are read from there on every describe, so
/// they cannot disagree.
///
/// ### Phases, committed by the workflows
///
/// The phase is EC2's instance state, committed by the workflow that
/// changes it (Requirement 7.5: states follow committed workflow steps):
///
/// | Phase | Set by |
/// |---|---|
/// | `pending` | `RunInstances` (the records), `StartInstances` |
/// | `running` | the launch or start workflow's last step |
/// | `stopping` | `StopInstances`, or a guest shutdown seen in `vm_exited` |
/// | `stopped` | the stop workflow's last step; a start that compensated |
/// | `shutting-down` | `TerminateInstances` |
/// | `terminated` | the terminate workflow's last step; a launch that compensated |
///
/// A transition names the phases it may start from, so a late or
/// repeated one (a retried proposal, a worker on a new leader running
/// the same step) changes nothing once another has moved the instance on.
/// Each carries EC2's state reason (`Server.InternalError`,
/// `Client.UserInitiatedShutdown` ...) and the transition reason text
/// `DescribeInstances` shows in `reason`.
///
/// A terminated instance is shown for an hour, as on EC2, then purged.
///
/// ### IDs
///
/// Instances take `i-` IDs from the catalog. The reservation ID is the
/// first instance ID of its call under the `r-` prefix: instance IDs are
/// never reused, so neither is a reservation's, and the catalog needs no
/// counter for them.
///
/// Builds on every toolchain.

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_tags.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include "proto/ec2_id.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// EC2's instance states, with their codes as the low byte of
/// `instanceState.code` (the high byte is EC2's internal use, always 0).
enum class instance_phase : std::uint8_t {
    pending = 0,
    running = 16,
    shutting_down = 32,
    terminated = 48,
    stopping = 64,
    stopped = 80,
};

[[nodiscard]] constexpr auto phase_name(instance_phase p) -> std::string_view {
    switch (p) {
        case instance_phase::pending:
            return "pending";
        case instance_phase::running:
            return "running";
        case instance_phase::shutting_down:
            return "shutting-down";
        case instance_phase::terminated:
            return "terminated";
        case instance_phase::stopping:
            return "stopping";
        case instance_phase::stopped:
            return "stopped";
    }
    return "pending";
}

[[nodiscard]] constexpr auto phase_code(instance_phase p) -> std::uint32_t {
    return static_cast<std::uint32_t>(p);
}

[[nodiscard]] constexpr auto known_phase(std::uint8_t v) -> bool {
    return v == 0 || v == 16 || v == 32 || v == 48 || v == 64 || v == 80;
}

/// A set of phases, for a transition's allowed starting points.
using phase_set = std::uint8_t;

[[nodiscard]] constexpr auto phase_bit(instance_phase p) -> phase_set {
    return static_cast<phase_set>(1U << (static_cast<unsigned>(p) / 16U));
}

template<class... P> [[nodiscard]] constexpr auto phases(P... p) -> phase_set {
    return static_cast<phase_set>((phase_bit(p) | ... | 0U));
}

[[nodiscard]] constexpr auto in(phase_set s, instance_phase p) -> bool {
    return (s & phase_bit(p)) != 0;
}

/// `InstanceInitiatedShutdownBehavior`.
enum class shutdown_behavior : std::uint8_t {
    stop = 0,
    terminate = 1,
};

/// One of the instance's network interfaces. The interface's own record
/// (addresses, MAC, groups) is the network group's.
struct instance_nic {
    std::uint64_t _interface_id = 0;
    std::uint64_t _attachment_id = 0;
    std::uint32_t _device_index = 0;
    bool _delete_on_termination = true;
    friend auto operator==(const instance_nic&, const instance_nic&) -> bool = default;
};

/// What backs a block device.
enum class device_backing : std::uint8_t {
    /// A network volume (EBS), in the volume group.
    ebs = 1,
    /// A local volume on the instance's server (`ephemeralN`, or an
    /// instance-store root). It pins the instance to that server.
    local = 2,
};

/// A network volume's attachment as EC2 shows it (`attachmentSet`).
enum class device_state : std::uint8_t {
    attached = 0,
    attaching = 1,
    detaching = 2,
};

struct instance_device {
    std::string _name{};  ///< `/dev/xvda`, `/dev/sdb`
    device_backing _backing = device_backing::ebs;
    std::uint64_t _volume_id = 0;
    std::uint32_t _size_gib = 0;
    bool _delete_on_termination = true;
    std::int64_t _attached_ms = 0;
    /// Network volumes: the attachment's ID in the volume backend (the
    /// key and generation follow it) and where the attach stands.
    std::uint64_t _attachment_id = 0;
    device_state _state = device_state::attached;
    friend auto operator==(const instance_device&, const instance_device&) -> bool = default;
};

struct instance_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::uint64_t _reservation = 0;  ///< the first instance ID of its call
    std::uint32_t _launch_index = 0;
    // shape
    std::string _type{};
    std::uint32_t _vcpus = 0;
    std::uint32_t _memory_mib = 0;
    std::uint32_t _pages_1g = 0;
    std::string _architecture = "x86_64";
    // origin
    std::uint64_t _image = 0;
    std::string _key_name{};
    std::string _user_data{};  ///< base64, as sent
    std::string _client_token{};
    // place
    std::string _zone{};
    std::uint64_t _vpc = 0;
    std::uint64_t _subnet = 0;
    std::uint64_t _server = 0;  ///< where it runs or last ran (0: never placed)
    std::vector<instance_nic> _nics{};
    std::vector<instance_device> _devices{};
    std::string _root_device{};  ///< the root device's `_name`
    // state
    instance_phase _phase = instance_phase::pending;
    std::string _state_reason{};    ///< EC2's state reason code, empty for none
    std::string _transition{};      ///< `reason`: "User initiated (2027-01-01 00:00:00 GMT)"
    std::string _workflow{};        ///< the workflow moving it, empty when none
    std::uint32_t _generation = 0;  ///< launches and starts so far
    // attributes
    bool _disable_api_termination = false;
    bool _disable_api_stop = false;
    shutdown_behavior _shutdown = shutdown_behavior::stop;
    // times
    std::int64_t _launch_ms = 0;      ///< the newest launch or start
    std::int64_t _changed_ms = 0;     ///< the newest transition
    std::int64_t _terminated_ms = 0;  ///< 0: not terminated
    tag_map _tags{};
    friend auto operator==(const instance_record&, const instance_record&) -> bool = default;

    [[nodiscard]] auto root() const -> const instance_device* {
        for (const auto& d : _devices) {
            if (d._name == _root_device) {
                return &d;
            }
        }
        return nullptr;
    }
    /// The server a local volume pins it to, or 0.
    [[nodiscard]] auto pinned_server() const -> std::uint64_t {
        const bool local = std::ranges::any_of(
            _devices, [](const instance_device& d) { return d._backing == device_backing::local; });
        return local ? _server : 0;
    }
};

/// The reservation ID of an instance's call, in EC2's form.
[[nodiscard]] inline auto reservation_id_text(std::uint64_t reservation) -> std::string {
    return ak::proto::ec2_id("r-", reservation);
}

inline constexpr std::int64_t k_terminated_shown_ms = 60LL * 60 * 1000;
inline constexpr std::size_t k_max_instance_nics = 16;
inline constexpr std::size_t k_max_instance_devices = 40;

// ---- commands -----------------------------------------------------------------

/// The instances of one `RunInstances` call, all new, all `pending`.
struct put_instances_command {
    std::vector<instance_record> _records{};
};

/// Moves one instance to `_to` if it is in one of `_from`.
struct transition_instance_command {
    std::string _account{};
    std::uint64_t _id = 0;
    phase_set _from = 0;
    instance_phase _to = instance_phase::pending;
    std::string _state_reason{};
    std::string _transition{};
    std::string _workflow{};       ///< the workflow now moving it (empty: none)
    std::uint64_t _server = 0;     ///< non-zero: where it now runs
    bool _new_generation = false;  ///< a start: one more launch
    std::int64_t _now_ms = 0;
};

enum class instance_attribute : std::uint8_t {
    instance_type = 1,
    user_data = 2,
    disable_api_termination = 3,
    disable_api_stop = 4,
    shutdown_behavior = 5,
};
inline constexpr std::uint8_t k_max_instance_attribute = 5;

struct modify_instance_command {
    std::string _account{};
    std::uint64_t _id = 0;
    instance_attribute _attribute = instance_attribute::disable_api_termination;
    bool _flag = false;        ///< the two Disable* attributes
    std::string _text{};       ///< the type name, the user data
    std::uint32_t _vcpus = 0;  ///< the new type's
    std::uint32_t _memory_mib = 0;
    std::uint32_t _pages_1g = 0;
    shutdown_behavior _shutdown = shutdown_behavior::stop;
};

/// Drops instances terminated more than an hour before `_now_ms`.
struct purge_instances_command {
    std::int64_t _now_ms = 0;
};
/// Adds or replaces (by name) one of a live instance's devices, or
/// removes it (AttachVolume, DetachVolume and their workflows). Another
/// volume already under the name is `conflict`; removing a name the
/// instance does not have is ok (a retried step).
struct set_device_command {
    std::string _account{};
    std::uint64_t _id = 0;
    instance_device _device{};
    bool _remove = false;
};

using instance_command =
    std::variant<put_instances_command, transition_instance_command, modify_instance_command,
                 purge_instances_command, set_device_command>;

enum class instance_status : std::uint8_t {
    ok = 0,
    invalid = 1,
    not_found = 2,
    /// put: an ID already taken by another record; an identical record
    /// (a retried proposal) is `duplicate`, which callers take as ok.
    conflict = 3,
    duplicate = 4,
    /// transition or modify: the instance is not in a phase that allows it.
    wrong_phase = 5,
};
inline constexpr std::uint8_t k_max_instance_status = 5;

// ---- codec --------------------------------------------------------------------

namespace instance_codec {

inline constexpr std::uint8_t k_record_version = 1;

inline auto put_device(codec::writer& w, const instance_device& d) -> void {
    w.str(d._name)
        .u8(static_cast<std::uint8_t>(d._backing))
        .u64(d._volume_id)
        .u32(d._size_gib)
        .boolean(d._delete_on_termination)
        .i64(d._attached_ms)
        .u64(d._attachment_id)
        .u8(static_cast<std::uint8_t>(d._state));
}

inline auto get_device(codec::reader& r) -> instance_device {
    instance_device d;
    d._name = r.str();
    d._backing = r.enumeration<device_backing>(2);
    if (d._backing != device_backing::ebs && d._backing != device_backing::local) {
        throw ec2_codec_error("ec2 codec: unknown device backing");
    }
    d._volume_id = r.u64();
    d._size_gib = r.u32();
    d._delete_on_termination = r.boolean();
    d._attached_ms = r.i64();
    d._attachment_id = r.u64();
    d._state = r.enumeration<device_state>(static_cast<std::uint8_t>(device_state::detaching));
    return d;
}

inline auto put(codec::writer& w, const instance_record& v) -> void {
    w.u8(k_record_version)
        .u64(v._id)
        .str(v._account)
        .u64(v._reservation)
        .u32(v._launch_index)
        .str(v._type)
        .u32(v._vcpus)
        .u32(v._memory_mib)
        .u32(v._pages_1g)
        .str(v._architecture)
        .u64(v._image)
        .str(v._key_name)
        .str(v._user_data)
        .str(v._client_token)
        .str(v._zone)
        .u64(v._vpc)
        .u64(v._subnet)
        .u64(v._server);
    w.u32(static_cast<std::uint32_t>(v._nics.size()));
    for (const auto& n : v._nics) {
        w.u64(n._interface_id)
            .u64(n._attachment_id)
            .u32(n._device_index)
            .boolean(n._delete_on_termination);
    }
    w.u32(static_cast<std::uint32_t>(v._devices.size()));
    for (const auto& d : v._devices) {
        put_device(w, d);
    }
    w.str(v._root_device)
        .u8(static_cast<std::uint8_t>(v._phase))
        .str(v._state_reason)
        .str(v._transition)
        .str(v._workflow)
        .u32(v._generation)
        .boolean(v._disable_api_termination)
        .boolean(v._disable_api_stop)
        .u8(static_cast<std::uint8_t>(v._shutdown))
        .i64(v._launch_ms)
        .i64(v._changed_ms)
        .i64(v._terminated_ms)
        .strings(v._tags);
}

inline auto phase(codec::reader& r) -> instance_phase {
    const auto v = r.u8();
    if (!known_phase(v)) {
        throw ec2_codec_error("ec2 codec: unknown instance phase");
    }
    return static_cast<instance_phase>(v);
}

inline auto get_record(codec::reader& r) -> instance_record {
    if (r.u8() != k_record_version) {
        throw ec2_codec_error("ec2 codec: unknown instance record version");
    }
    instance_record v;
    v._id = r.u64();
    v._account = r.str();
    v._reservation = r.u64();
    v._launch_index = r.u32();
    v._type = r.str();
    v._vcpus = r.u32();
    v._memory_mib = r.u32();
    v._pages_1g = r.u32();
    v._architecture = r.str();
    v._image = r.u64();
    v._key_name = r.str();
    v._user_data = r.str();
    v._client_token = r.str();
    v._zone = r.str();
    v._vpc = r.u64();
    v._subnet = r.u64();
    v._server = r.u64();
    for (auto n = r.count(21); n > 0; --n) {
        instance_nic nic;
        nic._interface_id = r.u64();
        nic._attachment_id = r.u64();
        nic._device_index = r.u32();
        nic._delete_on_termination = r.boolean();
        v._nics.push_back(nic);
    }
    for (auto n = r.count(35); n > 0; --n) {
        v._devices.push_back(get_device(r));
    }
    v._root_device = r.str();
    v._phase = phase(r);
    v._state_reason = r.str();
    v._transition = r.str();
    v._workflow = r.str();
    v._generation = r.u32();
    v._disable_api_termination = r.boolean();
    v._disable_api_stop = r.boolean();
    v._shutdown = r.enumeration<shutdown_behavior>(1);
    v._launch_ms = r.i64();
    v._changed_ms = r.i64();
    v._terminated_ms = r.i64();
    v._tags = r.strings();
    return v;
}

}  // namespace instance_codec

inline constexpr std::uint8_t k_instance_command_version = 1;

[[nodiscard]] inline auto encode_command(const instance_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_instance_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, put_instances_command>) {
                w.u32(static_cast<std::uint32_t>(v._records.size()));
                for (const auto& rec : v._records) {
                    instance_codec::put(w, rec);
                }
            } else if constexpr (std::is_same_v<T, transition_instance_command>) {
                w.str(v._account)
                    .u64(v._id)
                    .u8(v._from)
                    .u8(static_cast<std::uint8_t>(v._to))
                    .str(v._state_reason)
                    .str(v._transition)
                    .str(v._workflow)
                    .u64(v._server)
                    .boolean(v._new_generation)
                    .i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, modify_instance_command>) {
                w.str(v._account)
                    .u64(v._id)
                    .u8(static_cast<std::uint8_t>(v._attribute))
                    .boolean(v._flag)
                    .str(v._text)
                    .u32(v._vcpus)
                    .u32(v._memory_mib)
                    .u32(v._pages_1g)
                    .u8(static_cast<std::uint8_t>(v._shutdown));
            } else if constexpr (std::is_same_v<T, set_device_command>) {
                w.str(v._account).u64(v._id).boolean(v._remove);
                instance_codec::put_device(w, v._device);
            } else {
                w.i64(v._now_ms);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_instance_command(std::span<const std::byte> bytes)
    -> instance_command {
    codec::reader r(bytes);
    if (r.u8() != k_instance_command_version) {
        throw ec2_codec_error("ec2 codec: unknown instance command version");
    }
    const auto tag = r.u8();
    instance_command out;
    switch (tag) {
        case 0: {
            put_instances_command c;
            for (auto n = r.count(64); n > 0; --n) {
                c._records.push_back(instance_codec::get_record(r));
            }
            out = std::move(c);
            break;
        }
        case 1: {
            transition_instance_command c;
            c._account = r.str();
            c._id = r.u64();
            c._from = r.u8();
            c._to = instance_codec::phase(r);
            c._state_reason = r.str();
            c._transition = r.str();
            c._workflow = r.str();
            c._server = r.u64();
            c._new_generation = r.boolean();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 2: {
            modify_instance_command c;
            c._account = r.str();
            c._id = r.u64();
            const auto a = r.u8();
            if (a < 1 || a > k_max_instance_attribute) {
                throw ec2_codec_error("ec2 codec: unknown instance attribute");
            }
            c._attribute = static_cast<instance_attribute>(a);
            c._flag = r.boolean();
            c._text = r.str();
            c._vcpus = r.u32();
            c._memory_mib = r.u32();
            c._pages_1g = r.u32();
            c._shutdown = r.enumeration<shutdown_behavior>(1);
            out = std::move(c);
            break;
        }
        case 3:
            out = purge_instances_command{r.i64()};
            break;
        case 4: {
            set_device_command c;
            c._account = r.str();
            c._id = r.u64();
            c._remove = r.boolean();
            c._device = instance_codec::get_device(r);
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown instance command");
    }
    r.expect_end("instance command");
    return out;
}

// ---- the state machine -----------------------------------------------------------

/// The instance records of one instance group. `apply` answers one byte,
/// the `instance_status`.
class instance_state_machine {
public:
    static constexpr std::uint8_t k_snapshot_version = 1;

    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        auto st = instance_status::invalid;
        try {
            const auto c = decode_instance_command(command);
            st = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error&) {
            st = instance_status::invalid;
        }
        return {std::byte{static_cast<std::uint8_t>(st)}};
    }

    [[nodiscard]] static auto decode_result(std::span<const std::byte> bytes) -> instance_status {
        if (bytes.size() != 1 || std::to_integer<std::uint8_t>(bytes[0]) > k_max_instance_status) {
            return instance_status::invalid;
        }
        return static_cast<instance_status>(std::to_integer<std::uint8_t>(bytes[0]));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u32(static_cast<std::uint32_t>(_instances.size()));
        for (const auto& [_, v] : _instances) {
            instance_codec::put(w, v);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown instance snapshot version");
        }
        std::map<std::uint64_t, instance_record> out;
        for (auto n = r.count(64); n > 0; --n) {
            auto v = instance_codec::get_record(r);
            if (v._id == 0 || !out.emplace(v._id, v).second) {
                throw ec2_codec_error("ec2 codec: bad instance ID in snapshot");
            }
        }
        r.expect_end("instance snapshot");
        _instances = std::move(out);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }

    [[nodiscard]] auto instances() const -> const std::map<std::uint64_t, instance_record>& {
        return _instances;
    }

    [[nodiscard]] auto find(std::uint64_t id) const -> const instance_record* {
        const auto it = _instances.find(id);
        return it == _instances.end() ? nullptr : &it->second;
    }

    /// The caller's instance `id`, if it is theirs.
    [[nodiscard]] auto find(std::string_view account, std::uint64_t id) const
        -> const instance_record* {
        const auto* v = find(id);
        return v != nullptr && v->_account == account ? v : nullptr;
    }

private:
    std::map<std::uint64_t, instance_record> _instances;
    std::uint64_t _last_applied = 0;

    [[nodiscard]] static auto valid(const instance_record& v) -> bool {
        if (v._id == 0 || v._account.empty() || v._reservation == 0 || v._type.empty() ||
            v._vcpus == 0 || v._memory_mib == 0 || v._nics.size() > k_max_instance_nics ||
            v._devices.size() > k_max_instance_devices || v._phase != instance_phase::pending ||
            v._tags.size() > k_max_tags_per_resource) {
            return false;
        }
        // Device names and indexes are unique, and the root is a device.
        for (std::size_t i = 0; i < v._devices.size(); ++i) {
            for (std::size_t j = i + 1; j < v._devices.size(); ++j) {
                if (v._devices[i]._name == v._devices[j]._name) {
                    return false;
                }
            }
        }
        for (std::size_t i = 0; i < v._nics.size(); ++i) {
            for (std::size_t j = i + 1; j < v._nics.size(); ++j) {
                if (v._nics[i]._device_index == v._nics[j]._device_index ||
                    v._nics[i]._interface_id == v._nics[j]._interface_id) {
                    return false;
                }
            }
        }
        return v._root_device.empty() || v.root() != nullptr;
    }

    auto apply_one(const put_instances_command& c) -> instance_status {
        if (c._records.empty()) {
            return instance_status::invalid;
        }
        bool all_same = true;
        for (const auto& v : c._records) {
            if (!valid(v)) {
                return instance_status::invalid;
            }
            const auto* have = find(v._id);
            if (have != nullptr && *have != v) {
                return instance_status::conflict;
            }
            all_same = all_same && have != nullptr;
        }
        if (all_same) {
            return instance_status::duplicate;
        }
        for (const auto& v : c._records) {
            _instances.emplace(v._id, v);
        }
        return instance_status::ok;
    }

    auto apply_one(const transition_instance_command& c) -> instance_status {
        const auto it = _instances.find(c._id);
        if (it == _instances.end() || it->second._account != c._account) {
            return instance_status::not_found;
        }
        auto& v = it->second;
        if (v._phase == c._to && v._workflow == c._workflow) {
            return instance_status::duplicate;  // the same move, proposed again
        }
        if (!in(c._from, v._phase)) {
            return instance_status::wrong_phase;
        }
        v._phase = c._to;
        v._state_reason = c._state_reason;
        if (!c._transition.empty() || c._to == instance_phase::running) {
            v._transition = c._transition;
        }
        v._workflow = c._workflow;
        if (c._server != 0) {
            v._server = c._server;
        }
        if (c._new_generation) {
            ++v._generation;
            v._launch_ms = c._now_ms;
        }
        v._changed_ms = c._now_ms;
        if (c._to == instance_phase::terminated) {
            v._terminated_ms = c._now_ms;
        }
        return instance_status::ok;
    }

    auto apply_one(const set_device_command& c) -> instance_status {
        const auto it = _instances.find(c._id);
        if (it == _instances.end() || it->second._account != c._account) {
            return instance_status::not_found;
        }
        auto& v = it->second;
        auto& ds = v._devices;
        const auto at = std::ranges::find(ds, c._device._name, &instance_device::_name);
        if (c._remove) {
            if (at != ds.end() && at->_volume_id == c._device._volume_id) {
                ds.erase(at);
            }
            return instance_status::ok;
        }
        if (v._phase == instance_phase::terminated || c._device._name.empty() ||
            c._device._volume_id == 0) {
            return v._phase == instance_phase::terminated ? instance_status::wrong_phase
                                                          : instance_status::invalid;
        }
        if (at != ds.end()) {
            if (at->_volume_id != c._device._volume_id) {
                return instance_status::conflict;
            }
            *at = c._device;
            return instance_status::ok;
        }
        if (std::ranges::any_of(ds, [&](const instance_device& d) {
                return d._volume_id == c._device._volume_id;
            })) {
            return instance_status::conflict;  // one volume, one device name
        }
        if (ds.size() >= k_max_instance_devices) {
            return instance_status::invalid;
        }
        ds.push_back(c._device);
        return instance_status::ok;
    }

    auto apply_one(const modify_instance_command& c) -> instance_status {
        const auto it = _instances.find(c._id);
        if (it == _instances.end() || it->second._account != c._account) {
            return instance_status::not_found;
        }
        auto& v = it->second;
        if (v._phase == instance_phase::terminated || v._phase == instance_phase::shutting_down) {
            return instance_status::wrong_phase;
        }
        switch (c._attribute) {
            case instance_attribute::instance_type:
                if (v._phase != instance_phase::stopped || c._text.empty() || c._vcpus == 0 ||
                    c._memory_mib == 0) {
                    return v._phase != instance_phase::stopped ? instance_status::wrong_phase
                                                               : instance_status::invalid;
                }
                v._type = c._text;
                v._vcpus = c._vcpus;
                v._memory_mib = c._memory_mib;
                v._pages_1g = c._pages_1g;
                break;
            case instance_attribute::user_data:
                if (v._phase != instance_phase::stopped) {
                    return instance_status::wrong_phase;
                }
                v._user_data = c._text;
                break;
            case instance_attribute::disable_api_termination:
                v._disable_api_termination = c._flag;
                break;
            case instance_attribute::disable_api_stop:
                v._disable_api_stop = c._flag;
                break;
            case instance_attribute::shutdown_behavior:
                v._shutdown = c._shutdown;
                break;
        }
        return instance_status::ok;
    }

    auto apply_one(const purge_instances_command& c) -> instance_status {
        std::erase_if(_instances, [&](const auto& e) {
            return e.second._phase == instance_phase::terminated &&
                   e.second._terminated_ms + k_terminated_shown_ms <= c._now_ms;
        });
        return instance_status::ok;
    }
};

// ---- stores -----------------------------------------------------------------

/// What the instance operations need from the instance groups. A call that
/// cannot be committed in time answers nullopt, which the service turns
/// into a retryable InternalError.
class instance_store {
public:
    instance_store() = default;
    instance_store(const instance_store&) = delete;
    instance_store(instance_store&&) = delete;
    auto operator=(const instance_store&) -> instance_store& = delete;
    auto operator=(instance_store&&) -> instance_store& = delete;
    virtual ~instance_store() = default;

    virtual auto submit(const instance_command& c) -> std::optional<instance_status> = 0;
    /// Runs `f` over a consistent view of every instance group.
    virtual auto read(const std::function<void(const instance_state_machine&)>& f) const
        -> void = 0;
    /// Proposes an encoded workflow command to the instance group that
    /// holds the workflow's instance (design "Partitioning": an instance's
    /// workflows live in its group); the state machine's answer.
    virtual auto propose_workflow(std::vector<std::byte> command)
        -> std::optional<std::vector<std::byte>> = 0;
    /// Runs `f` over the instance groups' workflows.
    virtual auto read_workflows(const std::function<void(const workflow_state_machine&)>& f) const
        -> void = 0;
};

/// The in-process store: one state machine behind a mutex, through the
/// byte encodings a Raft group would apply.
class local_instance_store final : public instance_store {
public:
    auto submit(const instance_command& c) -> std::optional<instance_status> override {
        const std::scoped_lock lock(_mutex);
        return instance_state_machine::decode_result(_sm.apply(encode_command(c), ++_index));
    }
    auto read(const std::function<void(const instance_state_machine&)>& f) const -> void override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
    }
    auto propose_workflow(std::vector<std::byte> command)
        -> std::optional<std::vector<std::byte>> override {
        const std::scoped_lock lock(_mutex);
        return _workflows.apply(command, ++_workflow_index);
    }
    auto read_workflows(const std::function<void(const workflow_state_machine&)>& f) const
        -> void override {
        const std::scoped_lock lock(_mutex);
        f(_workflows);
    }
    /// The workflow group, for a worker in the same process (unlocked:
    /// the worker reads between its own proposals).
    [[nodiscard]] auto workflows() const -> const workflow_state_machine* { return &_workflows; }

private:
    mutable std::mutex _mutex;
    instance_state_machine _sm;
    std::uint64_t _index = 0;
    workflow_state_machine _workflows;
    std::uint64_t _workflow_index = 0;
};

}  // namespace kythira::ec2
