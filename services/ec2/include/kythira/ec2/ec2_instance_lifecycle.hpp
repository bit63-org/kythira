// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_instance_lifecycle.hpp
/// @brief RunInstances, StartInstances, StopInstances and
///        TerminateInstances over the launch and lifecycle workflows
///        (`.kiro/specs/ec2-compatible-api/` task 13, Requirements 7.1-7.4
///        and 14.1).
///
/// ### RunInstances
///
/// In the call, in this order:
///
/// 1. Validate everything (the image, the type, counts, the subnet, the
///    tags, the refused features), so nothing is made for a call that
///    will fail.
/// 2. Place: placement (ec2_placement.hpp) over the zone's servers as the
///    fleet reports them, with the account's footprint; fewer than
///    `MinCount` answers `InsufficientInstanceCapacity` and makes nothing
///    (Requirement 7.2).
/// 3. Allocate the instances', interfaces', attachments' and local
///    volumes' IDs, and create each primary interface in the network
///    group; a failure deletes the interfaces already made and answers
///    the network group's error.
/// 4. Commit the instance records, `pending`, each naming its launch
///    workflow and server.
/// 5. Attach each interface to its instance in the network group, and
///    start one launch workflow per instance (ec2_launch.hpp), which
///    reserves, creates the root volume and the VM, attaches them, and
///    moves the record to `running`, or compensates and leaves it
///    `terminated` with EC2's state reason (Requirement 7.1).
///
/// A crash between 4 and 5 leaves records whose workflow was never
/// started; `resume` (the leader's sweep) starts every workflow a record
/// names but the group lacks, rebuilding its parameters from the record
/// and the network group, so the instance moves on as if nothing
/// happened. A crash in 3 leaves available interfaces no instance names.
///
/// An image whose root is an image manifest launches on a local image
/// volume (`CREATE_VOLUME` with the image's store and name) under a
/// throwaway overlay, which pins the instance to its server. An image
/// rooted in an EBS snapshot launches on a network volume restored from
/// it, and `BlockDeviceMapping` `Ebs` entries add network volumes: the
/// call creates them (all or none, through the volume service, before
/// the interfaces) and the launch workflow attaches them. Security groups
/// answer UnsupportedOperation until they reach instances.
///
/// ### Stop, start, terminate
///
/// Each moves the record first (`stopping`, `pending`, `shutting-down`,
/// naming its workflow), then starts the workflow, so a describe right
/// after the call shows the new state and a lost workflow proposal is
/// recovered by `resume`. An instance already where the call would move
/// it answers its current state, as EC2 does. `DisableApiTermination` and
/// `DisableApiStop` refuse with OperationNotPermitted. A start goes back
/// to the server its local volumes are on (Requirement 7.4).
///
/// A terminated instance's interfaces are detached in the network group
/// and those with `DeleteOnTermination` deleted, by `resume`, so a
/// launch that compensated cleans up the same way as a termination.
///
/// ### Exits and lost servers
///
/// `observe` reads a server record for the leader's sweep: a `vm_exited`
/// report stops the instance (or terminates it, for a guest power-off
/// with `InstanceInitiatedShutdownBehavior = terminate`) as EC2 does for
/// the exit reason (Requirement 7.6), and a server declared lost
/// terminates the instances on it with `Server.InternalError`.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_client_token.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_instance_service.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_launch.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_placement.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_tags.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>
#include <kythira/ec2/ec2_workflows.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include "proto/report.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What a launch reads of an image.
struct launch_image {
    std::uint64_t _id = 0;
    std::string _owner{};
    std::string _architecture = "x86_64";
    std::string _root_device = "/dev/xvda";
    enum class root_kind : std::uint8_t {
        manifest = 1,  ///< an image manifest in an object store: a local image volume
        snapshot = 2,  ///< an EBS snapshot: a network volume (not yet)
    };
    root_kind _root = root_kind::manifest;
    std::uint16_t _store = 0;              ///< manifest: the store's number on the host
    ak::helm::mailbox::ImageName _name{};  ///< manifest: SHA-256 of the manifest
    std::uint32_t _size_gib = 8;           ///< the root's size
    std::uint64_t _snapshot = 0;           ///< snapshot roots
    bool _available = true;
};

/// The images a launch may use.
class image_lookup {
public:
    image_lookup() = default;
    image_lookup(const image_lookup&) = delete;
    image_lookup(image_lookup&&) = delete;
    auto operator=(const image_lookup&) -> image_lookup& = delete;
    auto operator=(image_lookup&&) -> image_lookup& = delete;
    virtual ~image_lookup() = default;

    /// Image `id`, if `account` may launch it.
    [[nodiscard]] virtual auto find(std::string_view account, std::uint64_t id) const
        -> std::optional<launch_image> = 0;
};

/// Placement's inputs, as the fleet layer has them.
class instance_fleet {
public:
    instance_fleet() = default;
    instance_fleet(const instance_fleet&) = delete;
    instance_fleet(instance_fleet&&) = delete;
    auto operator=(const instance_fleet&) -> instance_fleet& = delete;
    auto operator=(instance_fleet&&) -> instance_fleet& = delete;
    virtual ~instance_fleet() = default;

    /// What each server in `zone` can take now.
    [[nodiscard]] virtual auto candidates(std::string_view zone) const
        -> std::vector<placement_candidate> = 0;
    /// The account's live instances per failure domain.
    [[nodiscard]] virtual auto seen(std::string_view /*account*/) const -> footprint { return {}; }
    [[nodiscard]] virtual auto spread() const -> spread_level { return spread_level::cell; }
    /// The server's VTEP, for the interface attachment.
    [[nodiscard]] virtual auto vtep(std::uint64_t /*server*/) const -> ipv6_address { return {}; }
};

/// What AttachVolume reads of a network volume.
struct attachable_volume {
    std::uint64_t _id = 0;
    std::string _zone{};
    std::uint32_t _size_gib = 0;
    bool _multi_attach = false;
};

/// The volumes an instance may attach (the volume service's records).
class volume_lookup {
public:
    volume_lookup() = default;
    volume_lookup(const volume_lookup&) = delete;
    volume_lookup(volume_lookup&&) = delete;
    auto operator=(const volume_lookup&) -> volume_lookup& = delete;
    auto operator=(volume_lookup&&) -> volume_lookup& = delete;
    virtual ~volume_lookup() = default;

    /// Volume `id` of `account`, if it exists, is not deleted and did not
    /// fail.
    [[nodiscard]] virtual auto find(std::string_view account, std::uint64_t id) const
        -> std::optional<attachable_volume> = 0;
    /// A volume for a launch, from CreateVolume's parameters in `p`
    /// (`volume_service::create_for_instance`).
    virtual auto create(const call_context& ctx, const aws_ec2::params& p)
        -> aws_ec2::result<attachable_volume> = 0;
    /// Deletes a volume a launch made or a termination takes with it;
    /// true once gone (`volume_service::delete_for_instance`).
    virtual auto remove(std::string_view account, std::uint64_t id) -> bool = 0;
};

/// One instance's attachment of a volume, for DescribeVolumes.
struct instance_volume_attachment {
    std::uint64_t _instance = 0;
    instance_device _device{};
};

struct lifecycle_config {
    std::string _default_type = "k1.small";
    std::int64_t _token_retention_ms = 24LL * 60 * 60 * 1000;
    std::uint32_t _max_count = 1000;  ///< instances one call may launch
};

namespace lifecycle_detail {

using instance_detail::invalid;
using instance_detail::not_found;
using instance_detail::unavailable;
using instance_detail::unsupported;

[[nodiscard]] inline auto now_ms() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// EC2's transition reason text: "User initiated (2027-01-01 10:00:00 GMT)".
[[nodiscard]] inline auto user_initiated(std::int64_t ms) -> std::string {
    const std::time_t t = ms / 1000;
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::array<char, 32> buf{};
    (void)std::strftime(buf.data(), buf.size(), "%Y-%m-%d %H:%M:%S GMT", &tm);
    return "User initiated (" + std::string(buf.data()) + ")";
}

[[nodiscard]] inline auto mac_bytes(std::uint64_t mac) -> std::array<std::byte, 6> {
    std::array<std::byte, 6> out{};
    for (std::size_t i = 0; i < 6; ++i) {
        out.at(i) = static_cast<std::byte>((mac >> (8U * (5U - i))) & 0xFFU);
    }
    return out;
}

}  // namespace lifecycle_detail

class instance_lifecycle_service {
public:
    instance_lifecycle_service(instance_store& instances, network_store& network, vpc_service& vpcs,
                               const instance_service& describe, const instance_fleet& fleet,
                               const image_lookup& images, instance_type_catalog types,
                               region_config region, lifecycle_config config = {})
        : _instances(instances),
          _network(network),
          _vpcs(vpcs),
          _describe(describe),
          _fleet(fleet),
          _images(images),
          _types(std::move(types)),
          _region(std::move(region)),
          _config(std::move(config)) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("RunInstances",
              bind(&instance_lifecycle_service::prepare_run, &instance_lifecycle_service::run));
        fe.on("StartInstances",
              bind(&instance_lifecycle_service::prepare_many, &instance_lifecycle_service::start));
        fe.on("StopInstances",
              bind(&instance_lifecycle_service::prepare_many, &instance_lifecycle_service::stop));
        fe.on("TerminateInstances", bind(&instance_lifecycle_service::prepare_many,
                                         &instance_lifecycle_service::terminate));
        fe.on("AttachVolume", bind(&instance_lifecycle_service::prepare_volume,
                                   &instance_lifecycle_service::attach_volume));
        fe.on("DetachVolume", bind(&instance_lifecycle_service::prepare_volume,
                                   &instance_lifecycle_service::detach_volume));
    }

    /// The network volumes AttachVolume may use; without them it is
    /// refused as unsupported.
    auto set_volumes(volume_lookup* volumes) -> void { _volumes = volumes; }

    /// Every live instance's attachment of volume `volume` (DescribeVolumes'
    /// `attachmentSet`); a terminated instance holds none.
    [[nodiscard]] auto attachments_of(std::string_view account, std::uint64_t volume) const
        -> std::vector<instance_volume_attachment> {
        std::vector<instance_volume_attachment> out;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto& [id, v] : sm.instances()) {
                if (v._account != account || v._phase == instance_phase::terminated) {
                    continue;
                }
                for (const auto& d : v._devices) {
                    if (d._backing == device_backing::ebs && d._volume_id == volume) {
                        out.push_back({v._id, d});
                    }
                }
            }
        });
        return out;
    }

    /// The leader's sweep. Starts every workflow a record names that the
    /// group lacks (a crash between the record's move and its workflow's
    /// start), and detaches, then deletes when `DeleteOnTermination` says
    /// so, the interfaces of terminated instances.
    auto resume() -> void {
        std::vector<instance_record> moving;
        std::vector<instance_record> ended;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto& [id, v] : sm.instances()) {
                if (v._phase == instance_phase::terminated) {
                    ended.push_back(v);
                } else if (!v._workflow.empty()) {
                    moving.push_back(v);
                }
            }
        });
        for (const auto& v : moving) {
            bool known = false;
            _instances.read_workflows([&](const workflow_state_machine& wf) {
                known = wf.workflow(v._workflow) != nullptr;
            });
            if (!known) {
                if (const auto cmd = workflow_of(v)) {
                    (void)_instances.propose_workflow(encode_command(*cmd));
                }
            }
        }
        for (const auto& v : ended) {
            release_interfaces(v);
            release_volumes(v);
        }
    }

    /// What a server's committed state says about its instances
    /// (Requirement 7.6 and server loss), for the leader's sweep to call
    /// with each server record:
    ///
    /// - a server declared lost: every instance on it that no workflow is
    ///   moving goes to `shutting-down` and a terminate workflow (reason
    ///   `Server.InternalError`). Its instance-store volumes went with the
    ///   server, so it could never start again; the workflow's commands
    ///   count as done on a lost server and it releases the reservation.
    /// - `vm_exited` reports: a running instance whose VM hull did not
    ///   stop goes to `stopping` (or `shutting-down` when its
    ///   `InstanceInitiatedShutdownBehavior` is `terminate` and the guest
    ///   powered off) and a lifecycle workflow named after the report
    ///   (`exit/<instance>/<boot>/<seq>`). The name is how a report seen
    ///   again (reports stay until the next inventory) is told apart from
    ///   a new one: a report whose workflow exists is done.
    auto observe(const server_record& s) -> void {
        if (s._status == server_status::lost) {
            lost(s._server_id);
            return;
        }
        for (const auto& bytes : s._reports) {
            const auto rep = ak::proto::decode_report(bytes);
            if (!rep) {
                continue;
            }
            if (const auto* e = std::get_if<ak::proto::VmExitedReport>(&rep->body)) {
                exited(s._server_id, s._boot_id, rep->report_seq, *e);
            }
        }
    }

    /// The workflow `v._workflow` names, built from the record and the
    /// network group; nullopt for a name it does not know.
    [[nodiscard]] auto workflow_of(const instance_record& v) const
        -> std::optional<start_workflow_command> {
        const auto& id = v._workflow;
        if (id.starts_with("launch/") || id.starts_with("start/")) {
            const auto p = launch_params_of(v, id.starts_with("start/"));
            return start_workflow_command{._id = id,
                                          ._kind = std::string(k_launch_kind),
                                          ._params = encode_launch_params(p),
                                          ._steps = launch_steps(p)};
        }
        // A termination the caller asked for, a lost server's, or a guest
        // exit that moved the record to shutting-down.
        const bool term = id.starts_with("terminate/") || id.starts_with("lost/") ||
                          (id.starts_with("exit/") && v._phase == instance_phase::shutting_down);
        if (term || id.starts_with("stop/") || id.starts_with("exit/")) {
            lifecycle_params p;
            p._account = v._account;
            p._instance = v._id;
            p._server = v._server;
            p._placement = placement_workflow_id(v._id, v._generation);
            for (const auto& d : v._devices) {
                if (d._backing == device_backing::local) {
                    p._locals.push_back(d._volume_id);
                }
            }
            p._terminate = term;
            p._reason = v._state_reason.empty() ? "Client.UserInitiatedShutdown" : v._state_reason;
            // Every network volume, whatever its attach's state: retiring
            // an attachment the backend never made is done at once.
            for (const auto& d : v._devices) {
                if (d._backing == device_backing::ebs) {
                    p._ebs.push_back({d._volume_id, d._attachment_id, d._delete_on_termination});
                }
            }
            return start_workflow_command{
                ._id = id,
                ._kind = std::string(term ? k_terminate_kind : k_stop_kind),
                ._params = encode_lifecycle_params(p),
                ._steps = lifecycle_steps(p)};
        }
        return std::nullopt;
    }

private:
    instance_store& _instances;
    network_store& _network;
    vpc_service& _vpcs;
    const instance_service& _describe;
    const instance_fleet& _fleet;
    const image_lookup& _images;
    instance_type_catalog _types;
    region_config _region;
    lifecycle_config _config;
    volume_lookup* _volumes = nullptr;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    // ---- shared -------------------------------------------------------------------

    /// A launch's or start's parameters from the record: the server, the
    /// shape, every interface's VNI and MAC, and the local volumes (made
    /// by a launch, attached again by a start).
    [[nodiscard]] auto launch_params_of(const instance_record& v, bool start) const
        -> launch_params {
        launch_params p;
        p._account = v._account;
        p._vm_id = v._id;
        p._server = v._server;
        p._vcpus = v._vcpus;
        p._memory_mib = v._memory_mib;
        p._pages_1g = v._pages_1g;
        p._instance = true;
        p._start = start;
        _network.read([&](const network_state_machine& sm) {
            auto nics = v._nics;
            std::ranges::sort(nics, {}, &instance_nic::_device_index);
            for (const auto& n : nics) {
                const auto* r = sm.find_interface(n._interface_id);
                const auto* vpc = r == nullptr ? nullptr : sm.find_vpc(r->_vpc_id);
                if (r == nullptr || vpc == nullptr) {
                    continue;
                }
                p._nics.push_back(launch_nic{._vni = vpc->_vni,
                                             ._nic_id = n._interface_id,
                                             ._mac = lifecycle_detail::mac_bytes(r->_mac)});
            }
        });
        for (const auto& d : v._devices) {
            if (d._backing != device_backing::local) {
                continue;
            }
            launch_local l{._volume_id = d._volume_id, ._size_gib = d._size_gib, ._create = !start};
            if (d._name == v._root_device) {
                if (const auto img = _images.find(v._account, v._image);
                    img && img->_root == launch_image::root_kind::manifest) {
                    l._image_store = img->_store;
                    l._image_name = img->_name;
                }
            }
            p._locals.push_back(l);
        }
        {
            // A launch attaches its network volumes, and a start attaches
            // again every one whose attach had finished (one still
            // attaching when the instance stopped had its workflow undone).
            for (const auto& d : v._devices) {
                if (d._backing == device_backing::ebs && d._state == device_state::attached) {
                    p._ebs.push_back({d._volume_id, d._attachment_id, d._delete_on_termination});
                }
            }
        }
        return p;
    }

    [[nodiscard]] auto records(const call_context& ctx, const std::vector<std::uint64_t>& ids) const
        -> aws_ec2::result<std::vector<instance_record>> {
        std::vector<instance_record> out;
        std::optional<aws_ec2::error> err;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto id : ids) {
                const auto* v = sm.find(ctx._principal.account, id);
                if (v == nullptr) {
                    err = lifecycle_detail::not_found(render_id(id_kind::instance, id));
                    return;
                }
                out.push_back(*v);
            }
        });
        if (err) {
            return *err;
        }
        return out;
    }

    auto ids(id_kind k, std::uint64_t n) -> aws_ec2::result<std::vector<std::uint64_t>> {
        std::vector<std::uint64_t> out;
        if (n == 0) {
            return out;
        }
        const auto r = _network.catalog(allocate_ids_command{k, n});
        if (!r) {
            return lifecycle_detail::unavailable();
        }
        if (r->_status != catalog_status::ok || r->_end - r->_first < n) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of identifiers.");
        }
        for (auto i = r->_first; i < r->_first + n; ++i) {
            out.push_back(i);
        }
        return out;
    }

    /// A terminated instance's network volumes marked
    /// `DeleteOnTermination` (a launch that compensated, or a termination
    /// whose workflow could not delete them); removal waits while the
    /// backend still holds the attachment.
    auto release_volumes(const instance_record& v) -> void {
        if (_volumes == nullptr) {
            return;
        }
        for (const auto& d : v._devices) {
            if (d._backing == device_backing::ebs && d._delete_on_termination &&
                _volumes->find(v._account, d._volume_id)) {
                (void)_volumes->remove(v._account, d._volume_id);
            }
        }
    }

    auto release_interfaces(const instance_record& v) -> void {
        for (const auto& n : v._nics) {
            bool attached_here = false;
            bool exists = false;
            _network.read([&](const network_state_machine& sm) {
                if (const auto* r = sm.find_interface(n._interface_id)) {
                    exists = true;
                    attached_here = r->_attachment && r->_attachment->_instance_id == v._id;
                }
            });
            if (attached_here) {
                (void)_network.submit(detach_interface_command{v._account, n._attachment_id});
            }
            if (exists && n._delete_on_termination) {
                bool free = false;
                _network.read([&](const network_state_machine& sm) {
                    const auto* r = sm.find_interface(n._interface_id);
                    free = r != nullptr && !r->_attachment;
                });
                if (free) {
                    (void)_network.submit(delete_interface_command{v._account, n._interface_id});
                }
            }
        }
    }

    // ---- server reports and loss ------------------------------------------------------

    [[nodiscard]] auto workflow_exists(const std::string& id) const -> bool {
        bool known = false;
        _instances.read_workflows(
            [&](const workflow_state_machine& wf) { known = wf.workflow(id) != nullptr; });
        return known;
    }

    [[nodiscard]] auto moving(const instance_record& v) const -> bool {
        if (v._workflow.empty()) {
            return false;
        }
        bool open = false;
        _instances.read_workflows([&](const workflow_state_machine& wf) {
            const auto* w = wf.workflow(v._workflow);
            open = w != nullptr && !w->finished();
        });
        return open;
    }

    /// Moves `v` and starts the workflow the move names.
    auto move_and_start(const instance_record& v, phase_set from, instance_phase to,
                        std::string workflow, std::string reason) -> void {
        transition_instance_command t;
        t._account = v._account;
        t._id = v._id;
        t._from = from;
        t._to = to;
        t._workflow = std::move(workflow);
        t._state_reason = std::move(reason);
        t._now_ms = lifecycle_detail::now_ms();
        const auto r = _instances.submit(t);
        if (!r || *r != instance_status::ok) {
            return;  // moved on meanwhile, or the next sweep tries again
        }
        auto moved = v;
        moved._phase = to;
        moved._workflow = t._workflow;
        moved._state_reason = t._state_reason;
        if (const auto cmd = workflow_of(moved)) {
            (void)_instances.propose_workflow(encode_command(*cmd));
        }
    }

    auto lost(std::uint64_t server) -> void {
        std::vector<instance_record> on;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto& [id, v] : sm.instances()) {
                if (v._server == server && v._phase != instance_phase::terminated) {
                    on.push_back(v);
                }
            }
        });
        for (const auto& v : on) {
            if (moving(v) || v._phase == instance_phase::shutting_down) {
                continue;  // its own workflow ends it (a lost server fails launches)
            }
            move_and_start(v,
                           phases(instance_phase::pending, instance_phase::running,
                                  instance_phase::stopping, instance_phase::stopped),
                           instance_phase::shutting_down, "lost/" + std::to_string(v._id),
                           std::string(k_reason_internal));
        }
    }

    auto exited(std::uint64_t server, std::uint64_t boot, std::uint64_t seq,
                const ak::proto::VmExitedReport& e) -> void {
        const auto name = "exit/" + std::to_string(e.vm_id) + "/" + std::to_string(boot) + "/" +
                          std::to_string(seq);
        if (workflow_exists(name)) {
            return;
        }
        std::optional<instance_record> v;
        _instances.read([&](const instance_state_machine& sm) {
            if (const auto* r = sm.find(e.vm_id); r != nullptr && r->_server == server) {
                v = *r;
            }
        });
        // Only a running instance no workflow is moving: an exit during a
        // launch fails the launch's own steps, and one during a stop or a
        // termination is what that workflow is doing anyway.
        if (!v || v->_phase != instance_phase::running || moving(*v)) {
            return;
        }
        const bool guest = e.reason == ak::proto::ExitReason::guest_shutdown;
        const bool terminate = guest && v->_shutdown == shutdown_behavior::terminate;
        move_and_start(*v, phases(instance_phase::running),
                       terminate ? instance_phase::shutting_down : instance_phase::stopping, name,
                       guest ? "Client.InstanceInitiatedShutdown" : std::string(k_reason_internal));
    }

    // ---- RunInstances ---------------------------------------------------------------

    struct run_input {
        launch_image _image{};
        instance_type _type{};
        std::uint32_t _min = 1;
        std::uint32_t _max = 1;
        std::uint64_t _subnet = 0;
        std::uint64_t _vpc = 0;
        std::string _zone{};
        std::vector<std::uint32_t> _ipv4{};
        std::uint32_t _secondary = 0;
        std::string _description{};
        bool _nic_delete_on_termination = true;
        std::string _key_name{};
        std::string _user_data{};
        bool _disable_api_termination = false;
        bool _disable_api_stop = false;
        shutdown_behavior _shutdown = shutdown_behavior::stop;
        tag_map _instance_tags{};
        tag_map _interface_tags{};
        /// Network volumes each instance gets: the root of a snapshot
        /// image, then the block device mappings' `Ebs` entries, each as
        /// CreateVolume's parameters (the zone added per launch).
        struct ebs_mapping {
            std::string _device{};
            aws_ec2::params::map_type _create{};
            bool _delete_on_termination = true;
        };
        std::vector<ebs_mapping> _ebs{};
        tag_map _volume_tags{};
        [[nodiscard]] auto local_root() const -> bool {
            return _image._root == launch_image::root_kind::manifest;
        }
    };

    /// Parameters RunInstances refuses: features with no backing yet
    /// (Requirement 14.1), each with why.
    [[nodiscard]] static auto refused(const aws_ec2::params& p) -> std::optional<aws_ec2::error> {
        struct refusal {
            std::string_view _prefix;
            std::string_view _why;
        };
        static const std::vector<refusal> table = {
            {"InstanceMarketOptions", "Spot Instances are not supported."},
            {"Placement.GroupName", "Placement groups are not supported."},
            {"Placement.GroupId", "Placement groups are not supported."},
            {"Placement.HostId", "Dedicated hosts are not supported."},
            {"Placement.HostResourceGroupArn", "Dedicated hosts are not supported."},
            {"Placement.Affinity", "Dedicated hosts are not supported."},
            {"Placement.PartitionNumber", "Placement groups are not supported."},
            {"CapacityReservationSpecification", "Capacity reservations are not supported."},
            {"ElasticGpuSpecification", "Elastic GPUs are not supported."},
            {"ElasticInferenceAccelerator", "Elastic Inference is not supported."},
            {"LaunchTemplate", "Launch templates are not supported yet."},
            {"LicenseSpecification", "License configurations are not supported."},
            {"HibernationOptions", "Hibernation is not supported."},
            {"EnclaveOptions", "Nitro Enclaves are not supported."},
            {"IamInstanceProfile", "Instance profiles arrive with instance metadata."},
            {"MetadataOptions", "Metadata options arrive with instance metadata."},
            {"SecurityGroupId", "Security groups on instances are not supported yet."},
            {"SecurityGroup", "Security groups on instances are not supported yet."},
            {"Ipv6Address", "IPv6 addresses on launch are not supported yet."},
            {"KernelId", "Kernels are not supported."},
            {"RamdiskId", "RAM disks are not supported."},
            {"ElasticGpu", "Elastic GPUs are not supported."},
            {"CpuOptions", "CPU options are not supported."},
            {"CreditSpecification", "Burstable credits are not supported."},
            {"MaintenanceOptions", "Maintenance options are not supported."},
            {"PrivateDnsNameOptions", "Private DNS name options are not supported."},
            {"NetworkPerformanceOptions", "Network performance options are not supported."},
            {"Operator", "Managed instances are not supported."},
        };
        for (const auto& r : table) {
            const std::string prefix(r._prefix);
            if (p.get(prefix) || !p.sub(prefix).empty()) {
                return lifecycle_detail::unsupported(std::string(r._why));
            }
        }
        if (const auto t = p.get("Placement.Tenancy"); t && *t != "default") {
            return lifecycle_detail::unsupported("Only default tenancy is supported.");
        }
        if (const auto m = p.get("Monitoring.Enabled"); m && *m == "true") {
            return lifecycle_detail::unsupported("Detailed monitoring is not supported.");
        }
        if (const auto e = p.get("EbsOptimized"); e && *e == "true") {
            return lifecycle_detail::unsupported("EBS-optimized instances need network volumes.");
        }
        return std::nullopt;
    }

    [[nodiscard]] auto run_inputs(const call_context& ctx, const aws_ec2::params& p)
        -> aws_ec2::result<run_input> {
        if (auto e = refused(p)) {
            return *e;
        }
        run_input in;
        const auto image_text = vpc_detail::required(p, "ImageId");
        if (!image_text) {
            return image_text.err();
        }
        const auto image_id = parse_id(id_kind::image, *image_text);
        if (!image_id) {
            return aws_ec2::make_error("InvalidAMIID.Malformed",
                                       "Invalid id: \"" + *image_text + "\"");
        }
        const auto img = _images.find(ctx._principal.account, *image_id);
        if (!img || !img->_available) {
            return aws_ec2::make_error("InvalidAMIID.NotFound",
                                       "The image id '[" + *image_text + "]' does not exist");
        }
        in._image = *img;
        const auto type_name =
            std::string(p.get("InstanceType").value_or(std::string_view(_config._default_type)));
        const auto type = _types.find(type_name);
        if (!type) {
            return lifecycle_detail::invalid("The instance type '" + type_name +
                                             "' does not exist");
        }
        if (type->_arch != img->_architecture) {
            return lifecycle_detail::invalid("The architecture '" + type->_arch +
                                             "' of the specified instance type does not "
                                             "match the architecture '" +
                                             img->_architecture + "' of the specified AMI.");
        }
        in._type = *type;
        const auto lo = p.integer("MinCount", 1, _config._max_count);
        const auto hi = p.integer("MaxCount", 1, _config._max_count);
        for (const auto* e : {&lo, &hi}) {
            if (!*e) {
                return e->err();
            }
        }
        if (!*lo || !*hi) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       std::string("The request must contain the parameter ") +
                                           (!*lo ? "MinCount" : "MaxCount"));
        }
        in._min = static_cast<std::uint32_t>(**lo);
        in._max = static_cast<std::uint32_t>(**hi);
        if (in._min > in._max) {
            return lifecycle_detail::invalid("MinCount cannot be greater than MaxCount.");
        }
        // The primary interface: from NetworkInterface.1 or the top-level
        // fields. An existing interface (NetworkInterfaceId) cannot go to
        // more than one instance and is not supported yet.
        const auto nics = p.structs("NetworkInterface");
        if (!nics) {
            return nics.err();
        }
        if (nics->size() > 1) {
            return lifecycle_detail::unsupported(
                "Only one network interface per instance is supported at launch.");
        }
        std::optional<aws_ec2::params> nic;
        if (!nics->empty()) {
            nic = nics->front();
            if (nic->get("NetworkInterfaceId")) {
                return lifecycle_detail::unsupported(
                    "Launching with an existing network interface is not supported yet.");
            }
            if (const auto di = nic->get("DeviceIndex"); di && *di != "0") {
                return lifecycle_detail::invalid(
                    "The first network interface needs DeviceIndex 0.");
            }
            if (nic->get("Groups") || !nic->sub("Groups").empty() ||
                nic->get("AssociatePublicIpAddress") || nic->get("Ipv6AddressCount") ||
                !nic->sub("Ipv6Addresses").empty()) {
                return lifecycle_detail::unsupported(
                    "Security groups, public addresses and IPv6 addresses on a launched "
                    "interface are not supported yet.");
            }
            if (p.get("SubnetId") || p.get("PrivateIpAddress")) {
                return aws_ec2::make_error(
                    aws_ec2::codes::invalid_parameter_combination,
                    "Network interfaces and an instance-level subnet ID or private IP address "
                    "cannot be specified on the same request.");
            }
            const auto dot = nic->boolean("DeleteOnTermination");
            if (!dot) {
                return dot.err();
            }
            in._nic_delete_on_termination = dot->value_or(true);
            in._description = std::string(nic->get("Description").value_or(""));
        }
        const auto& src = nic ? *nic : p;
        const auto subnet_text = src.get("SubnetId");
        const auto zone_text = p.get("Placement.AvailabilityZone");
        std::optional<aws_ec2::error> err;
        if (subnet_text) {
            const auto sid = parse_id(id_kind::subnet, *subnet_text);
            if (!sid) {
                return aws_ec2::make_error("InvalidSubnetID.Malformed",
                                           "Invalid id: \"" + std::string(*subnet_text) + "\"");
            }
            in._subnet = *sid;
        } else {
            const auto def = _vpcs.ensure_default_vpc(ctx._principal.account);
            if (!def) {
                return def.err();
            }
            const auto zone =
                zone_text ? std::string(*zone_text)
                          : (_region._zones.empty() ? std::string{} : _region._zones.front()._name);
            _network.read([&](const network_state_machine& sm) {
                for (const auto& [id, s] : sm.subnets()) {
                    if (s._vpc_id == *def && s._default_for_az && s._zone == zone &&
                        s._account == ctx._principal.account) {
                        in._subnet = id;
                    }
                }
            });
            if (in._subnet == 0) {
                return aws_ec2::make_error(
                    "VPCIdNotSpecified",
                    "No default VPC for this user. GroupName is only supported for EC2-Classic "
                    "and default VPC.");
            }
        }
        _network.read([&](const network_state_machine& sm) {
            const auto* s = sm.find_subnet(in._subnet);
            if (s == nullptr || s->_account != ctx._principal.account) {
                err =
                    aws_ec2::make_error("InvalidSubnetID.NotFound",
                                        "The subnet ID '" + render_id(id_kind::subnet, in._subnet) +
                                            "' does not exist");
                return;
            }
            in._vpc = s->_vpc_id;
            in._zone = s->_zone;
        });
        if (err) {
            return *err;
        }
        if (zone_text && *zone_text != in._zone) {
            return lifecycle_detail::invalid(
                "The subnet " + render_id(id_kind::subnet, in._subnet) +
                " is not in Availability Zone " + std::string(*zone_text) + ".");
        }
        if (const auto ip = src.get("PrivateIpAddress")) {
            const auto a = vpc_detail::parse4(*ip);
            if (!a) {
                return lifecycle_detail::invalid("Invalid private IP address '" + std::string(*ip) +
                                                 "'.");
            }
            if (in._max > 1) {
                return aws_ec2::make_error(
                    aws_ec2::codes::invalid_parameter_combination,
                    "A private IP address can only be given when MaxCount is 1.");
            }
            in._ipv4.push_back(*a);
        }
        const auto secondary = src.integer("SecondaryPrivateIpAddressCount", 0, 49);
        if (!secondary) {
            return secondary.err();
        }
        if (*secondary) {
            in._secondary = static_cast<std::uint32_t>(**secondary);
        }
        in._key_name = std::string(p.get("KeyName").value_or(""));
        in._user_data = std::string(p.get("UserData").value_or(""));
        if (in._user_data.size() > 21848) {
            return lifecycle_detail::invalid("User data is limited to 16384 bytes");
        }
        const auto dat = p.boolean("DisableApiTermination");
        const auto das = p.boolean("DisableApiStop");
        for (const auto* e : {&dat, &das}) {
            if (!*e) {
                return e->err();
            }
        }
        in._disable_api_termination = dat->value_or(false);
        in._disable_api_stop = das->value_or(false);
        if (const auto b = p.get("InstanceInitiatedShutdownBehavior")) {
            if (*b != "stop" && *b != "terminate") {
                return lifecycle_detail::invalid("Invalid value '" + std::string(*b) +
                                                 "' for InstanceInitiatedShutdownBehavior.");
            }
            in._shutdown =
                *b == "terminate" ? shutdown_behavior::terminate : shutdown_behavior::stop;
        }
        auto tags = tags_on_create(p, {"instance", "network-interface", "volume"});
        if (!tags) {
            return tags.err();
        }
        if (const auto it = tags->find("instance"); it != tags->end()) {
            in._instance_tags = it->second;
        }
        if (const auto it = tags->find("network-interface"); it != tags->end()) {
            in._interface_tags = it->second;
        }
        if (const auto it = tags->find("volume"); it != tags->end()) {
            in._volume_tags = it->second;
        }
        if (auto e = ebs_inputs(p, in)) {
            return *e;
        }
        return in;
    }

    /// The network volumes a launch makes: a snapshot image's root, with
    /// a mapping of the root device changing its size, type and
    /// `DeleteOnTermination`, then every other mapping's `Ebs` entry.
    /// `NoDevice` drops a device the image would add (images list only
    /// their root here, so it changes nothing but may not name the root);
    /// instance-store `VirtualName` mappings are refused.
    auto ebs_inputs(const aws_ec2::params& p, run_input& in) const
        -> std::optional<aws_ec2::error> {
        const auto maps = p.structs("BlockDeviceMapping");
        if (!maps) {
            return maps.err();
        }
        const auto& root = in._image._root_device;
        std::set<std::string> names;
        std::optional<aws_ec2::params> root_map;
        std::vector<run_input::ebs_mapping> extra;
        for (const auto& m : *maps) {
            const auto name = m.get("DeviceName");
            if (!name || name->empty()) {
                return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                           "The request must contain the parameter "
                                           "BlockDeviceMapping.DeviceName");
            }
            if (!valid_device_name(*name)) {
                return lifecycle_detail::invalid("Invalid device name " + std::string(*name));
            }
            if (!names.insert(std::string(*name)).second) {
                return lifecycle_detail::invalid("The device '" + std::string(*name) +
                                                 "' is used in more than one block-device "
                                                 "mapping");
            }
            if (m.get("VirtualName")) {
                return lifecycle_detail::unsupported(
                    "Instance-store volumes beyond the root are not supported.");
            }
            if (m.has("NoDevice")) {
                if (*name == root) {
                    return lifecycle_detail::invalid("The root device " + root +
                                                     " cannot be suppressed.");
                }
                continue;
            }
            const auto ebs = m.sub("Ebs");
            if (ebs.all().empty()) {
                return lifecycle_detail::invalid("The block device mapping for " +
                                                 std::string(*name) + " has no Ebs entry.");
            }
            if (*name == root) {
                if (in.local_root()) {
                    return lifecycle_detail::unsupported(
                        "The root of image " + render_id(id_kind::image, in._image._id) +
                        " is a local image volume; its mapping cannot change.");
                }
                root_map = ebs;
                continue;
            }
            auto e = ebs_mapping_of(ebs, std::string(*name), 0);
            if (!e) {
                return e.err();
            }
            extra.push_back(*e);
        }
        if (!in.local_root()) {
            auto r =
                ebs_mapping_of(root_map.value_or(aws_ec2::params{}), root, in._image._snapshot);
            if (!r) {
                return r.err();
            }
            auto mapping = *r;
            if (!mapping._create.contains("Size")) {
                mapping._create["Size"] = std::to_string(in._image._size_gib);
            }
            in._ebs.push_back(std::move(mapping));
        }
        for (auto& e : extra) {
            in._ebs.push_back(std::move(e));
        }
        if (!in._ebs.empty() && _volumes == nullptr) {
            return lifecycle_detail::unsupported("Network volumes are not served here.");
        }
        if (in._ebs.size() + 1 > k_max_instance_devices) {
            return lifecycle_detail::invalid("Too many block device mappings.");
        }
        return std::nullopt;
    }

    /// One mapping's `Ebs` entry as CreateVolume's parameters. `snapshot`
    /// is the image's root snapshot (0 for other devices), which a
    /// mapping may repeat but not change.
    [[nodiscard]] static auto ebs_mapping_of(const aws_ec2::params& ebs, std::string device,
                                             std::uint64_t snapshot)
        -> aws_ec2::result<run_input::ebs_mapping> {
        run_input::ebs_mapping out;
        out._device = std::move(device);
        const auto dot = ebs.boolean("DeleteOnTermination");
        if (!dot) {
            return dot.err();
        }
        out._delete_on_termination = dot->value_or(true);
        const auto snap = ebs.get("SnapshotId");
        if (snapshot != 0) {
            const auto image_snap = render_id(id_kind::snapshot, snapshot);
            if (snap && *snap != image_snap) {
                return lifecycle_detail::invalid("The root device's snapshot is the image's (" +
                                                 image_snap + ").");
            }
            out._create["SnapshotId"] = image_snap;
        } else if (snap) {
            out._create["SnapshotId"] = std::string(*snap);
        }
        for (const auto* k : {"VolumeSize", "VolumeType", "Iops", "Throughput", "KmsKeyId",
                              "Encrypted", "VolumeInitializationRate"}) {
            if (const auto v = ebs.get(k)) {
                out._create[std::string_view(k) == "VolumeSize" ? "Size" : k] = std::string(*v);
            }
        }
        if (!out._create.contains("Size") && !out._create.contains("SnapshotId")) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter size or "
                                       "snapshotId for " +
                                           out._device);
        }
        for (const auto& [k, v] : ebs.all()) {
            if (k != "DeleteOnTermination" && k != "SnapshotId" && k != "VolumeSize" &&
                k != "VolumeType" && k != "Iops" && k != "Throughput" && k != "KmsKeyId" &&
                k != "Encrypted" && k != "VolumeInitializationRate") {
                return lifecycle_detail::unsupported("Ebs." + k + " is not supported.");
            }
        }
        return out;
    }

    /// Creates `in`'s network volumes for one instance in `zone`, all or
    /// none: the devices for its record.
    auto create_ebs(const call_context& ctx, const run_input& in, std::uint64_t instance,
                    std::int64_t now) -> aws_ec2::result<std::vector<instance_device>> {
        std::vector<instance_device> out;
        for (const auto& m : in._ebs) {
            auto args = m._create;
            args["AvailabilityZone"] = in._zone;
            std::size_t t = 1;
            for (const auto& [k, v] : in._volume_tags) {
                args["TagSpecification.1.ResourceType"] = "volume";
                args["TagSpecification.1.Tag." + std::to_string(t) + ".Key"] = k;
                args["TagSpecification.1.Tag." + std::to_string(t) + ".Value"] = v;
                ++t;
            }
            const auto v = _volumes->create(ctx, aws_ec2::params(std::move(args)));
            if (!v) {
                remove_ebs(ctx._principal.account, out);
                return v.err();
            }
            out.push_back(instance_device{._name = m._device,
                                          ._backing = device_backing::ebs,
                                          ._volume_id = v->_id,
                                          ._size_gib = v->_size_gib,
                                          ._delete_on_termination = m._delete_on_termination,
                                          ._attached_ms = now,
                                          ._attachment_id = instance,
                                          ._state = device_state::attached});
        }
        return out;
    }

    auto remove_ebs(std::string_view account, const std::vector<instance_device>& ds) -> void {
        for (const auto& d : ds) {
            (void)_volumes->remove(account, d._volume_id);
        }
    }

    auto prepare_run(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = run_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        auto& c = plan.on("instance", "*");
        c._keys.emplace_back("ec2:InstanceType", std::vector<std::string>{in->_type._name});
        c._keys.emplace_back("ec2:AvailabilityZone", std::vector<std::string>{in->_zone});
        c._keys.emplace_back("ec2:RootDeviceType",
                             std::vector<std::string>{in->local_root() ? "instance-store" : "ebs"});
        if (!in->_ebs.empty()) {
            plan.on("volume", "*");
        }
        if (!in->local_root()) {
            plan.on("snapshot", render_id(id_kind::snapshot, in->_image._snapshot));
        }
        auto& img = plan.on("image", render_id(id_kind::image, in->_image._id));
        if (in->_image._owner != ctx._principal.account) {
            img._account = in->_image._owner;
        }
        plan.on("subnet", render_id(id_kind::subnet, in->_subnet));
        plan.on("network-interface", "*");
        if (!in->_instance_tags.empty()) {
            plan.tag_on_create(ctx._operation, "instance", "*", to_pairs(in->_instance_tags));
        }
        if (!in->_interface_tags.empty()) {
            plan.tag_on_create(ctx._operation, "network-interface", "*",
                               to_pairs(in->_interface_tags));
        }
        return plan;
    }

    auto run(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return run_once(_network, ctx, p, _config._token_retention_ms, [&]() -> result_xml {
            auto in = run_inputs(ctx, p);
            if (!in) {
                return in.err();
            }
            return launch(ctx, p, *in);
        });
    }

    auto launch(const call_context& ctx, const aws_ec2::params& p, const run_input& in)
        -> result_xml {
        const auto& account = ctx._principal.account;
        const auto pages = in._type._memory_gib;
        const auto choice = choose(
            placement_request{
                ._account = account,
                ._min_count = in._min,
                ._max_count = in._max,
                ._vcpus = in._type._cores,
                ._pages_1g = pages,
                ._nics = 1,
                ._blks = static_cast<std::uint16_t>((in.local_root() ? 1 : 0) + in._ebs.size())},
            _fleet.candidates(in._zone), _fleet.seen(account), _fleet.spread());
        if (choice._insufficient || choice._servers.empty()) {
            return aws_ec2::make_error("InsufficientInstanceCapacity",
                                       "We currently do not have sufficient " + in._type._name +
                                           " capacity in the Availability Zone you requested (" +
                                           in._zone + ").");
        }
        const auto n = choice._servers.size();
        auto iids = ids(id_kind::instance, n);
        auto nids = ids(id_kind::network_interface, n);
        auto aids = ids(id_kind::network_interface_attachment, n);
        auto vids = ids(id_kind::volume, n);
        for (const auto* e : {&iids, &nids, &aids, &vids}) {
            if (!*e) {
                return e->err();
            }
        }
        // The network volumes, all or none (the first instance's also
        // checks the mappings against CreateVolume's rules).
        const auto now = lifecycle_detail::now_ms();
        std::vector<std::vector<instance_device>> ebs(n);
        const auto drop_ebs = [&] {
            for (const auto& ds : ebs) {
                remove_ebs(account, ds);
            }
        };
        for (std::size_t i = 0; i < n && !in._ebs.empty(); ++i) {
            auto ds = create_ebs(ctx, in, (*iids)[i], now);
            if (!ds) {
                drop_ebs();
                return ds.err();
            }
            ebs[i] = std::move(*ds);
        }
        // The interfaces, all or none.
        for (std::size_t i = 0; i < n; ++i) {
            create_interface_command c;
            c._account = account;
            c._interface_id = (*nids)[i];
            c._subnet_id = in._subnet;
            c._description = in._description;
            c._ipv4 = in._ipv4;
            c._ipv4_count = in._secondary;
            c._tags = in._interface_tags;
            const auto r = _network.submit(c);
            if (!r || !r->_code.empty()) {
                for (std::size_t k = 0; k < i; ++k) {
                    (void)_network.submit(delete_interface_command{account, (*nids)[k]});
                }
                drop_ebs();
                if (!r) {
                    return lifecycle_detail::unavailable();
                }
                return aws_ec2::make_error(r->_code, r->_message);
            }
        }
        std::vector<instance_record> recs;
        for (std::size_t i = 0; i < n; ++i) {
            instance_record v;
            v._id = (*iids)[i];
            v._account = account;
            v._reservation = (*iids)[0];
            v._launch_index = static_cast<std::uint32_t>(i);
            v._type = in._type._name;
            v._vcpus = in._type._cores;
            v._memory_mib = in._type._memory_gib * 1024U;
            v._pages_1g = pages;
            v._architecture = in._image._architecture;
            v._image = in._image._id;
            v._key_name = in._key_name;
            v._user_data = in._user_data;
            v._client_token = std::string(p.get("ClientToken").value_or(""));
            v._zone = in._zone;
            v._vpc = in._vpc;
            v._subnet = in._subnet;
            v._server = choice._servers[i];
            v._nics.push_back(
                instance_nic{._interface_id = (*nids)[i],
                             ._attachment_id = (*aids)[i],
                             ._device_index = 0,
                             ._delete_on_termination = in._nic_delete_on_termination});
            if (in.local_root()) {
                v._devices.push_back(instance_device{._name = in._image._root_device,
                                                     ._backing = device_backing::local,
                                                     ._volume_id = (*vids)[i],
                                                     ._size_gib = in._image._size_gib,
                                                     ._delete_on_termination = true,
                                                     ._attached_ms = now});
            }
            for (const auto& d : ebs[i]) {
                v._devices.push_back(d);
            }
            v._root_device = in._image._root_device;
            v._workflow = placement_workflow_id(v._id, 0);
            v._disable_api_termination = in._disable_api_termination;
            v._disable_api_stop = in._disable_api_stop;
            v._shutdown = in._shutdown;
            v._launch_ms = now;
            v._changed_ms = now;
            v._tags = in._instance_tags;
            recs.push_back(std::move(v));
        }
        const auto put = _instances.submit(put_instances_command{recs});
        if (!put || (*put != instance_status::ok && *put != instance_status::duplicate)) {
            for (const auto id : *nids) {
                (void)_network.submit(delete_interface_command{account, id});
            }
            drop_ebs();
            return lifecycle_detail::unavailable();
        }
        for (const auto& v : recs) {
            const auto& nic = v._nics.front();
            (void)_network.submit(attach_interface_command{
                account, nic._interface_id,
                interface_attachment{._attachment_id = nic._attachment_id,
                                     ._instance_id = v._id,
                                     ._server_id = v._server,
                                     ._vtep = _fleet.vtep(v._server),
                                     ._device_index = 0,
                                     ._delete_on_termination = nic._delete_on_termination,
                                     ._attached_ms = now}});
            if (const auto cmd = workflow_of(v)) {
                (void)_instances.propose_workflow(encode_command(*cmd));
            }
        }
        return "<reservationId>" + reservation_id_text(recs.front()._reservation) +
               "</reservationId><ownerId>" + aws_query::xml_escape(account) +
               "</ownerId><groupSet/><instancesSet>" + _describe.instance_items(recs) +
               "</instancesSet>";
    }

    // ---- Start, Stop, Terminate ------------------------------------------------------

    auto prepare_many(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        const auto wanted = vpc_detail::id_list(p, "InstanceId", id_kind::instance);
        if (!wanted) {
            return wanted.err();
        }
        if (wanted->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter InstanceId");
        }
        if (ctx._operation == "StopInstances") {
            const auto h = p.boolean("Hibernate");
            if (!h) {
                return h.err();
            }
            if (h->value_or(false)) {
                return lifecycle_detail::unsupported("Hibernation is not supported.");
            }
        }
        authz_plan plan;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto id : *wanted) {
                auto& c = plan.on("instance", render_id(id_kind::instance, id));
                if (const auto* v = sm.find(ctx._principal.account, id)) {
                    c._resource_tags = to_pairs(v->_tags);
                    c._keys.emplace_back("ec2:InstanceType", std::vector<std::string>{v->_type});
                }
            }
        });
        return plan;
    }

    struct state_change {
        std::uint64_t _id = 0;
        instance_phase _before = instance_phase::pending;
        instance_phase _after = instance_phase::pending;
    };

    [[nodiscard]] static auto changes_xml(const std::vector<state_change>& cs) -> std::string {
        aws_query::xml_writer w;
        w.open("instancesSet");
        for (const auto& c : cs) {
            w.open("item")
                .element("instanceId", render_id(id_kind::instance, c._id))
                .open("currentState")
                .element("code", std::to_string(phase_code(c._after)))
                .element("name", phase_name(c._after))
                .close()
                .open("previousState")
                .element("code", std::to_string(phase_code(c._before)))
                .element("name", phase_name(c._before))
                .close()
                .close();
        }
        w.close();
        return w.str();
    }

    /// Moves each instance as `decide` says, then starts its workflow.
    /// `decide` answers the transition to make, nullopt to leave it as it
    /// is (answered with its state), or an error for the whole call.
    template<class Decide>
    auto change(const call_context& ctx, const aws_ec2::params& p, Decide decide) -> result_xml {
        const auto wanted = *vpc_detail::id_list(p, "InstanceId", id_kind::instance);
        auto recs = records(ctx, wanted);
        if (!recs) {
            return recs.err();
        }
        std::vector<std::pair<instance_record, std::optional<transition_instance_command>>> plan;
        for (const auto& v : *recs) {
            auto d = decide(v);
            if (!d) {
                return d.err();
            }
            plan.emplace_back(v, *d);
        }
        std::vector<state_change> out;
        for (auto& [v, t] : plan) {
            if (!t) {
                out.push_back({v._id, v._phase, v._phase});
                continue;
            }
            const auto r = _instances.submit(*t);
            if (!r) {
                return lifecycle_detail::unavailable();
            }
            if (*r == instance_status::wrong_phase) {
                return aws_ec2::make_error("IncorrectInstanceState",
                                           "The instance '" + render_id(id_kind::instance, v._id) +
                                               "' is not in a state from which it can be changed.");
            }
            auto moved = v;
            moved._phase = t->_to;
            moved._workflow = t->_workflow;
            if (t->_server != 0) {
                moved._server = t->_server;
            }
            if (t->_new_generation) {
                ++moved._generation;
            }
            if (const auto cmd = workflow_of(moved)) {
                (void)_instances.propose_workflow(encode_command(*cmd));
            }
            out.push_back({v._id, v._phase, t->_to});
        }
        return changes_xml(out);
    }

    [[nodiscard]] auto transition(const instance_record& v, phase_set from, instance_phase to,
                                  std::string workflow) const -> transition_instance_command {
        transition_instance_command t;
        t._account = v._account;
        t._id = v._id;
        t._from = from;
        t._to = to;
        t._workflow = std::move(workflow);
        t._now_ms = lifecycle_detail::now_ms();
        if (to == instance_phase::stopping || to == instance_phase::shutting_down) {
            t._transition = lifecycle_detail::user_initiated(t._now_ms);
            t._state_reason = "Client.UserInitiatedShutdown";
        }
        return t;
    }

    using decision = aws_ec2::result<std::optional<transition_instance_command>>;

    auto stop(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return change(ctx, p, [&](const instance_record& v) -> decision {
            const auto id = render_id(id_kind::instance, v._id);
            switch (v._phase) {
                case instance_phase::stopping:
                case instance_phase::stopped:
                    return std::optional<transition_instance_command>{};
                case instance_phase::running:
                    break;
                case instance_phase::pending:
                case instance_phase::shutting_down:
                case instance_phase::terminated:
                    return aws_ec2::make_error("IncorrectInstanceState",
                                               "The instance '" + id +
                                                   "' is not in a state from which it can be "
                                                   "stopped.");
            }
            if (v._disable_api_stop) {
                return aws_ec2::make_error("OperationNotPermitted",
                                           "The instance '" + id +
                                               "' may not be stopped. Modify its "
                                               "'disableApiStop' instance attribute and try "
                                               "again.");
            }
            return std::optional{
                transition(v, phases(instance_phase::running), instance_phase::stopping,
                           "stop/" + std::to_string(v._id) + "/" + std::to_string(v._generation))};
        });
    }

    auto start(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return change(ctx, p, [&](const instance_record& v) -> decision {
            const auto id = render_id(id_kind::instance, v._id);
            switch (v._phase) {
                case instance_phase::pending:
                case instance_phase::running:
                    return std::optional<transition_instance_command>{};
                case instance_phase::stopped:
                    break;
                case instance_phase::stopping:
                case instance_phase::shutting_down:
                case instance_phase::terminated:
                    return aws_ec2::make_error("IncorrectInstanceState",
                                               "The instance '" + id +
                                                   "' is not in a state from which it can be "
                                                   "started.");
            }
            // A local volume pins the instance to its server (Requirement
            // 7.4). One with only network volumes could go anywhere in its
            // zone, but its interface attachment names the server's VTEP
            // until interfaces follow a move, so it goes back to its last
            // server too.
            const auto server = v.pinned_server() != 0 ? v.pinned_server() : v._server;
            auto cands = _fleet.candidates(v._zone);
            std::erase_if(cands, [&](const placement_candidate& c) { return c._server != server; });
            const auto choice = choose(placement_request{._account = v._account,
                                                         ._vcpus = v._vcpus,
                                                         ._pages_1g = v._pages_1g,
                                                         ._nics = 0,
                                                         ._pinned_server = server},
                                       cands, _fleet.seen(v._account), _fleet.spread());
            if (choice._insufficient || choice._servers.empty()) {
                return aws_ec2::make_error("InsufficientInstanceCapacity",
                                           "There is not enough capacity on the server holding " +
                                               id + "'s instance-store volumes to start it.");
            }
            auto t = transition(v, phases(instance_phase::stopped), instance_phase::pending,
                                placement_workflow_id(v._id, v._generation + 1));
            t._server = server;
            t._new_generation = true;
            return std::optional{t};
        });
    }

    auto terminate(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return change(ctx, p, [&](const instance_record& v) -> decision {
            const auto id = render_id(id_kind::instance, v._id);
            if (v._phase == instance_phase::terminated ||
                v._phase == instance_phase::shutting_down) {
                return std::optional<transition_instance_command>{};
            }
            if (v._disable_api_termination) {
                return aws_ec2::make_error("OperationNotPermitted",
                                           "The instance '" + id +
                                               "' may not be terminated. Modify its "
                                               "'disableApiTermination' instance attribute and "
                                               "try again.");
            }
            return std::optional{
                transition(v,
                           phases(instance_phase::pending, instance_phase::running,
                                  instance_phase::stopping, instance_phase::stopped),
                           instance_phase::shutting_down, "terminate/" + std::to_string(v._id))};
        });
    }

    // ---- AttachVolume and DetachVolume --------------------------------------------

    auto prepare_volume(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        const auto volume = vpc_detail::required_id(p, "VolumeId", id_kind::volume);
        if (!volume) {
            return volume.err();
        }
        authz_plan plan;
        if (p.get("InstanceId") || ctx._operation == "AttachVolume") {
            const auto instance = vpc_detail::required_id(p, "InstanceId", id_kind::instance);
            if (!instance) {
                return instance.err();
            }
            _instances.read([&](const instance_state_machine& sm) {
                auto& c = plan.on("instance", render_id(id_kind::instance, *instance));
                if (const auto* v = sm.find(ctx._principal.account, *instance)) {
                    c._resource_tags = to_pairs(v->_tags);
                    c._keys.emplace_back("ec2:InstanceType", std::vector<std::string>{v->_type});
                }
            });
        }
        (void)plan.on("volume", render_id(id_kind::volume, *volume));
        return plan;
    }

    [[nodiscard]] static auto attachment_xml(std::uint64_t instance, const instance_device& d,
                                             std::string_view status) -> std::string {
        aws_query::xml_writer w;
        w.element("attachTime", instance_detail::time_text(d._attached_ms))
            .element("device", d._name)
            .element("instanceId", render_id(id_kind::instance, instance))
            .element("status", status)
            .element("volumeId", render_id(id_kind::volume, d._volume_id))
            .boolean("deleteOnTermination", d._delete_on_termination);
        return w.str();
    }

    /// `base`, or `base.<n>` for the first `n` no workflow has: two
    /// calls in one millisecond must not share one.
    [[nodiscard]] auto fresh_workflow_id(const std::string& base) const -> std::string {
        auto id = base;
        for (int n = 1; workflow_exists(id); ++n) {
            id = base + "." + std::to_string(n);
        }
        return id;
    }

    /// The state of an attach or detach of `volume` still under way, if
    /// one is: the calls answer from it until its workflow ends (its first
    /// step, which shows it in the records, may not have run yet).
    [[nodiscard]] auto volume_busy(std::uint64_t volume) const -> std::optional<std::string_view> {
        const auto a = std::string(k_attach_kind) + "/" + std::to_string(volume) + "/";
        const auto d = std::string(k_detach_kind) + "/" + std::to_string(volume) + "/";
        std::optional<std::string_view> out;
        _instances.read_workflows([&](const workflow_state_machine& sm) {
            for (const auto& [id, wf] : sm.workflows()) {
                if (wf.finished()) {
                    continue;
                }
                if (id.starts_with(a)) {
                    out = "attaching";
                } else if (id.starts_with(d)) {
                    out = "detaching";
                }
            }
        });
        return out;
    }

    [[nodiscard]] static auto valid_device_name(std::string_view n) -> bool {
        return n.size() > 5 && n.size() <= 32 && n.starts_with("/dev/") &&
               std::ranges::all_of(n.substr(5), [](char c) {
                   return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
               });
    }

    [[nodiscard]] static auto incorrect_state(std::uint64_t volume, std::string_view state)
        -> aws_ec2::error {
        return aws_ec2::make_error(
            "IncorrectState", "Volume '" + render_id(id_kind::volume, volume) + "' is in the '" +
                                  std::string(state) + "' state.");
    }

    /// AttachVolume (Requirement 7.5): the device joins the record as
    /// `attaching`, and a workflow makes the backend's attachment, claims
    /// a storage function and has hull plug it in. Only a running instance
    /// that no workflow is moving takes one (EC2 also attaches to stopped
    /// instances; here a stopped instance has no server reservation to
    /// claim a function from, so that waits for network-volume starts).
    auto attach_volume(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (_volumes == nullptr) {
            return lifecycle_detail::unsupported("Network volumes are not served here.");
        }
        const auto volume = *vpc_detail::required_id(p, "VolumeId", id_kind::volume);
        const auto instance = *vpc_detail::required_id(p, "InstanceId", id_kind::instance);
        const auto device = vpc_detail::required(p, "Device");
        if (!device) {
            return device.err();
        }
        if (!valid_device_name(*device)) {
            return lifecycle_detail::invalid("Value (" + *device +
                                             ") for parameter device is invalid. " + *device +
                                             " is not a valid EBS device name.");
        }
        const auto vol = _volumes->find(ctx._principal.account, volume);
        if (!vol) {
            return aws_ec2::make_error(
                "InvalidVolume.NotFound",
                "The volume '" + render_id(id_kind::volume, volume) + "' does not exist.");
        }
        auto recs = records(ctx, {instance});
        if (!recs) {
            return recs.err();
        }
        const auto v = recs->front();
        const auto iid = render_id(id_kind::instance, instance);
        if (v._zone != vol->_zone) {
            return aws_ec2::make_error("InvalidVolume.ZoneMismatch",
                                       "The volume '" + render_id(id_kind::volume, volume) +
                                           "' is not in the same availability zone as instance '" +
                                           iid + "'");
        }
        if (v._phase != instance_phase::running || moving(v)) {
            return aws_ec2::make_error("IncorrectInstanceState",
                                       "The instance '" + iid + "' is not 'running'.");
        }
        for (const auto& d : v._devices) {
            if (d._name == *device) {
                return lifecycle_detail::invalid("Attachment point " + *device +
                                                 " is already in use");
            }
        }
        if (const auto busy = volume_busy(volume)) {
            return incorrect_state(volume, *busy);
        }
        const auto others = attachments_of(ctx._principal.account, volume);
        const bool here = std::ranges::any_of(
            others, [&](const instance_volume_attachment& a) { return a._instance == instance; });
        if (here || (!others.empty() && !vol->_multi_attach)) {
            return aws_ec2::make_error("VolumeInUse", render_id(id_kind::volume, volume) +
                                                          " is already attached to an instance");
        }
        volume_attach_params a;
        a._account = v._account;
        a._instance = v._id;
        a._server = v._server;
        a._reservation = placement_workflow_id(v._id, v._generation);
        a._device = instance_device{._name = *device,
                                    ._backing = device_backing::ebs,
                                    ._volume_id = volume,
                                    ._size_gib = vol->_size_gib,
                                    ._delete_on_termination = false,
                                    ._attached_ms = lifecycle_detail::now_ms(),
                                    // One attachment per instance and volume,
                                    // so the instance's ID names it (a stop
                                    // retires it, a start makes it again).
                                    ._attachment_id = v._id,
                                    ._state = device_state::attaching};
        const auto id =
            fresh_workflow_id(std::string(k_attach_kind) + "/" + std::to_string(volume) + "/" +
                              std::to_string(v._id) + "/" + std::to_string(a._device._attached_ms));
        const auto r = _instances.propose_workflow(
            encode_command(start_workflow_command{._id = id,
                                                  ._kind = std::string(k_attach_kind),
                                                  ._params = encode_volume_attach_params(a),
                                                  ._steps = attach_steps()}));
        if (!r) {
            return lifecycle_detail::unavailable();
        }
        return attachment_xml(v._id, a._device, "attaching");
    }

    /// DetachVolume: the device goes `detaching`, and a workflow has hull
    /// unplug it, retires the attachment and gives the function back. A
    /// detach always forces hull's (the guest is not asked first), so
    /// `Force` changes nothing.
    auto detach_volume(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (_volumes == nullptr) {
            return lifecycle_detail::unsupported("Network volumes are not served here.");
        }
        const auto volume = *vpc_detail::required_id(p, "VolumeId", id_kind::volume);
        if (!_volumes->find(ctx._principal.account, volume)) {
            return aws_ec2::make_error(
                "InvalidVolume.NotFound",
                "The volume '" + render_id(id_kind::volume, volume) + "' does not exist.");
        }
        if (const auto busy = volume_busy(volume)) {
            return incorrect_state(volume, *busy);
        }
        auto all = attachments_of(ctx._principal.account, volume);
        if (const auto want = p.get("InstanceId")) {
            const auto instance = parse_id(id_kind::instance, *want);
            std::erase_if(
                all, [&](const instance_volume_attachment& a) { return a._instance != instance; });
            if (all.empty()) {
                return aws_ec2::make_error("InvalidAttachment.NotFound",
                                           "Volume '" + render_id(id_kind::volume, volume) +
                                               "' is not attached to instance '" +
                                               std::string(*want) + "'");
            }
        }
        if (const auto dev = p.get("Device")) {
            std::erase_if(
                all, [&](const instance_volume_attachment& a) { return a._device._name != *dev; });
        }
        if (all.empty()) {
            return incorrect_state(volume, "available");
        }
        if (all.size() > 1) {
            return lifecycle_detail::invalid(
                "The volume is attached to more than one instance: name the instance.");
        }
        const auto& at = all.front();
        auto recs = records(ctx, {at._instance});
        if (!recs) {
            return recs.err();
        }
        const auto v = recs->front();
        if (moving(v)) {
            return aws_ec2::make_error("IncorrectInstanceState",
                                       "The instance '" + render_id(id_kind::instance, v._id) +
                                           "' is changing state; try again once it has.");
        }
        if (at._device._name == v._root_device) {
            return aws_ec2::make_error(
                "OperationNotPermitted",
                "Unable to detach root volume '" + render_id(id_kind::volume, volume) +
                    "' from instance '" + render_id(id_kind::instance, v._id) + "'");
        }
        if (at._device._state != device_state::attached) {
            return incorrect_state(
                volume, at._device._state == device_state::attaching ? "attaching" : "detaching");
        }
        volume_attach_params a;
        a._account = v._account;
        a._instance = v._id;
        a._server = v._server;
        a._reservation = placement_workflow_id(v._id, v._generation);
        a._device = at._device;
        // A stopped instance has no VM, no reservation and (after its stop)
        // no attachment: the workflow's hull and function steps find
        // nothing and the device just leaves the record.
        const auto id = fresh_workflow_id(std::string(k_detach_kind) + "/" +
                                          std::to_string(volume) + "/" + std::to_string(v._id) +
                                          "/" + std::to_string(lifecycle_detail::now_ms()));
        const auto r = _instances.propose_workflow(
            encode_command(start_workflow_command{._id = id,
                                                  ._kind = std::string(k_detach_kind),
                                                  ._params = encode_volume_attach_params(a),
                                                  ._steps = detach_steps()}));
        if (!r) {
            return lifecycle_detail::unavailable();
        }
        return attachment_xml(v._id, a._device, "detaching");
    }
};

}  // namespace kythira::ec2
