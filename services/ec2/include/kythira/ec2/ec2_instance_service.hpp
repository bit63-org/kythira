// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_instance_service.hpp
/// @brief The instance operations over the instance records
///        (`.kiro/specs/ec2-compatible-api/` task 13, Requirements 5.6,
///        7.5, 7.7 and 7.8): DescribeInstances, DescribeInstanceStatus,
///        DescribeInstanceAttribute and ModifyInstanceAttribute.
///
/// ### Describes
///
/// `DescribeInstances` answers from the instance records
/// (ec2_instances.hpp) and, for each network interface, the network
/// group's interface record (addresses, MAC, source/destination check),
/// grouped into EC2's reservations. Pages hold whole instances, in ID
/// order, and group the page's instances by reservation. Terminated
/// instances are shown for an hour.
///
/// `DescribeInstanceStatus` derives both checks from the server an
/// instance runs on (Requirement 5.6), through `instance_environment`:
///
/// | Server | System check | Instance check |
/// |---|---|---|
/// | link up, reporting the VM | `ok` / `passed` | `ok` / `passed` |
/// | link up, VM not reported yet | `ok` / `passed` | `initializing` |
/// | link down (silent) | `insufficient-data` | `insufficient-data` |
/// | declared lost | `impaired` / `failed` | `impaired` / `failed` |
///
/// Only `running` instances are listed unless `IncludeAllInstances` is
/// true; the others show `not-applicable`.
///
/// ### Attributes
///
/// `ModifyInstanceAttribute` changes one attribute per call, in either of
/// EC2's forms (`InstanceType.Value=...`, or `Attribute=instanceType` with
/// `Value=...`): the instance type and user data only while `stopped`
/// (`IncorrectInstanceState` otherwise), `DisableApiTermination`,
/// `DisableApiStop` and `InstanceInitiatedShutdownBehavior` at any time
/// before termination. The rest (`SourceDestCheck`, `GroupId`, the
/// kernel, `EbsOptimized`, `EnaSupport`, `SriovNetSupport`, device
/// mappings) are refused with UnsupportedOperation until a backend has
/// them. `DescribeInstanceAttribute` answers every attribute EC2 names;
/// those with no Kythira counterpart answer EC2's empty form.
///
/// Builds on every toolchain.

#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What the status checks read of an instance's server.
struct instance_health {
    enum class link : std::uint8_t {
        unknown = 0,      ///< never placed, or the server is not known here
        reachable = 1,    ///< connected and reporting
        unreachable = 2,  ///< silent: the link is down
        lost = 3,         ///< declared lost by the operator
    };
    link _link = link::unknown;
    bool _vm_reported = false;  ///< the newest inventory lists the instance's VM
};

/// The fleet layer as the instance operations see it.
class instance_environment {
public:
    instance_environment() = default;
    instance_environment(const instance_environment&) = delete;
    instance_environment(instance_environment&&) = delete;
    auto operator=(const instance_environment&) -> instance_environment& = delete;
    auto operator=(instance_environment&&) -> instance_environment& = delete;
    virtual ~instance_environment() = default;

    [[nodiscard]] virtual auto health(const instance_record& i) const -> instance_health = 0;
};

namespace instance_detail {

[[nodiscard]] inline auto invalid(std::string m) -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(m));
}
[[nodiscard]] inline auto unsupported(std::string m) -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(m));
}
[[nodiscard]] inline auto unavailable() -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::internal_error,
                               "The request could not be committed in time; retry it.");
}
[[nodiscard]] inline auto not_found(std::string_view id) -> aws_ec2::error {
    return aws_ec2::make_error("InvalidInstanceID.NotFound",
                               "The instance ID '" + std::string(id) + "' does not exist");
}
[[nodiscard]] inline auto wrong_state(std::string_view id, std::string_view state)
    -> aws_ec2::error {
    return aws_ec2::make_error("IncorrectInstanceState",
                               "The instance '" + std::string(id) +
                                   "' is not in a state from which it can be " +
                                   std::string(state) + ".");
}
[[nodiscard]] inline auto time_text(std::int64_t ms) -> std::string {
    return aws_ec2::timestamp(std::chrono::system_clock::time_point(std::chrono::milliseconds(ms)));
}
[[nodiscard]] inline auto to_pairs(const tag_map& t) -> tag_pairs {
    tag_pairs out;
    out.reserve(t.size());
    for (const auto& [k, v] : t) {
        out.emplace_back(k, v);
    }
    return out;
}

/// The status-check words for one instance.
struct checks {
    std::string_view _system = "not-applicable";
    std::string_view _system_reach = "not-applicable";
    std::string_view _instance = "not-applicable";
    std::string_view _instance_reach = "not-applicable";
};

[[nodiscard]] inline auto checks_of(const instance_record& i, const instance_health& h) -> checks {
    if (i._phase != instance_phase::running) {
        return {};
    }
    using L = instance_health::link;
    switch (h._link) {
        case L::reachable:
            return h._vm_reported ? checks{"ok", "passed", "ok", "passed"}
                                  : checks{"ok", "passed", "initializing", "initializing"};
        case L::lost:
            return {"impaired", "failed", "impaired", "failed"};
        case L::unknown:
        case L::unreachable:
            break;
    }
    return {"insufficient-data", "insufficient-data", "insufficient-data", "insufficient-data"};
}

}  // namespace instance_detail

class instance_service {
public:
    instance_service(instance_store& instances, network_store& network,
                     const instance_environment& env, instance_type_catalog types,
                     region_config region, std::shared_ptr<const aws_query::marker_sealer> sealer)
        : _instances(instances),
          _network(network),
          _env(env),
          _types(std::move(types)),
          _region(std::move(region)),
          _sealer(std::move(sealer)) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        const auto read = [this](auto exec) -> operation_handler {
            return {[](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                        return authz_plan{};
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("DescribeInstances", read(&instance_service::describe_instances));
        fe.on("DescribeInstanceStatus", read(&instance_service::describe_status));
        fe.on("DescribeInstanceAttribute",
              bind(&instance_service::prepare_instance, &instance_service::describe_attribute));
        fe.on("ModifyInstanceAttribute",
              bind(&instance_service::prepare_instance, &instance_service::modify_attribute));
    }

    /// The leader's sweep: drops instances terminated more than an hour ago.
    auto purge(std::int64_t now_ms) -> void {
        (void)_instances.submit(purge_instances_command{now_ms});
    }

    /// The `<item>`s of an `instancesSet` for `records`, as
    /// DescribeInstances shows them (RunInstances answers with them).
    [[nodiscard]] auto instance_items(const std::vector<instance_record>& records) const
        -> std::string {
        std::string out;
        _network.read([&](const network_state_machine& sm) {
            for (const auto& i : records) {
                aws_query::xml_writer w;
                w.open("item");
                write_instance(w, sm, i);
                w.close();
                out += w.str();
            }
        });
        return out;
    }

private:
    instance_store& _instances;
    network_store& _network;
    const instance_environment& _env;
    instance_type_catalog _types;
    region_config _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    // ---- reads ------------------------------------------------------------------

    [[nodiscard]] auto record(const call_context& ctx, std::uint64_t id) const
        -> std::optional<instance_record> {
        std::optional<instance_record> out;
        _instances.read([&](const instance_state_machine& sm) {
            if (const auto* v = sm.find(ctx._principal.account, id)) {
                out = *v;
            }
        });
        return out;
    }

    [[nodiscard]] auto instance_id(const aws_ec2::params& p) const
        -> aws_ec2::result<std::uint64_t> {
        return vpc_detail::required_id(p, "InstanceId", id_kind::instance);
    }

    [[nodiscard]] auto zone_id(std::string_view name) const -> std::string {
        for (const auto& z : _region._zones) {
            if (z._name == name) {
                return z._id;
            }
        }
        return {};
    }

    [[nodiscard]] auto dns_name(std::uint32_t a) const -> std::string {
        auto t = vpc_detail::text4(a);
        std::ranges::replace(t, '.', '-');
        return "ip-" + t + "." +
               (_region._name == "us-east-1" ? std::string("ec2.internal")
                                             : _region._name + ".compute.internal");
    }

    /// The primary interface's record (device index 0), if it still exists.
    [[nodiscard]] static auto primary(const network_state_machine& sm, const instance_record& i)
        -> const interface_record* {
        for (const auto& n : i._nics) {
            if (n._device_index == 0) {
                return sm.find_interface(n._interface_id);
            }
        }
        return nullptr;
    }

    // ---- prepare ----------------------------------------------------------------

    auto prepare_instance(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = instance_id(p);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        auto& c = plan.on("instance", render_id(id_kind::instance, *id));
        if (const auto v = record(ctx, *id)) {
            c._resource_tags = instance_detail::to_pairs(v->_tags);
            c._keys.emplace_back("ec2:InstanceType", std::vector<std::string>{v->_type});
        }
        return plan;
    }

    // ---- rendering --------------------------------------------------------------

    auto write_state(aws_query::xml_writer& w, std::string_view tag, instance_phase ph) const
        -> void {
        w.open(tag)
            .element("code", std::to_string(phase_code(ph)))
            .element("name", phase_name(ph))
            .close();
    }

    [[nodiscard]] static auto device_status(const instance_record& i, const instance_device& d)
        -> std::string_view {
        if (i._phase == instance_phase::terminated) {
            return "detached";
        }
        switch (d._state) {
            case device_state::attaching:
                return "attaching";
            case device_state::detaching:
                return "detaching";
            case device_state::attached:
                break;
        }
        return "attached";
    }

    auto write_devices(aws_query::xml_writer& w, const instance_record& i) const -> void {
        w.open("blockDeviceMapping");
        for (const auto& d : i._devices) {
            if (d._backing != device_backing::ebs) {
                continue;  // EC2 lists instance-store volumes nowhere here
            }
            w.open("item")
                .element("deviceName", d._name)
                .open("ebs")
                .element("volumeId", render_id(id_kind::volume, d._volume_id))
                .element("status", device_status(i, d))
                .element("attachTime", instance_detail::time_text(d._attached_ms))
                .boolean("deleteOnTermination", d._delete_on_termination)
                .close()
                .close();
        }
        w.close();
    }

    auto write_interfaces(aws_query::xml_writer& w, const network_state_machine& sm,
                          const instance_record& i) const -> void {
        w.open("networkInterfaceSet");
        if (i._phase == instance_phase::terminated) {
            w.close();  // EC2 lists none once the interfaces are gone
            return;
        }
        auto nics = i._nics;
        std::ranges::sort(nics, {}, &instance_nic::_device_index);
        for (const auto& n : nics) {
            const auto* r = sm.find_interface(n._interface_id);
            if (r == nullptr || r->_ipv4.empty()) {
                continue;
            }
            w.open("item")
                .element("networkInterfaceId", render_id(id_kind::network_interface, r->_id))
                .element("subnetId", render_id(id_kind::subnet, r->_subnet_id))
                .element("vpcId", render_id(id_kind::vpc, r->_vpc_id))
                .element("description", r->_description)
                .element("ownerId", r->_account)
                .element("status", r->_attachment ? "in-use" : "available")
                .element("macAddress", vpc_detail::mac_text(r->_mac))
                .element("privateIpAddress", vpc_detail::text4(r->_ipv4.front()))
                .element("privateDnsName", dns_name(r->_ipv4.front()))
                .boolean("sourceDestCheck", r->_source_dest_check)
                .raw("<groupSet/>");
            w.open("attachment")
                .element("attachmentId",
                         render_id(id_kind::network_interface_attachment, n._attachment_id))
                .element("deviceIndex", std::to_string(n._device_index))
                .element("networkCardIndex", "0")
                .element("status", i._phase == instance_phase::terminated ? "detached" : "attached")
                .element("attachTime",
                         instance_detail::time_text(r->_attachment ? r->_attachment->_attached_ms
                                                                   : i._launch_ms))
                .boolean("deleteOnTermination", n._delete_on_termination)
                .close();
            bool first = true;
            aws_ec2::item_list(w, "privateIpAddressesSet", r->_ipv4, [&](auto& x, std::uint32_t a) {
                x.element("privateIpAddress", vpc_detail::text4(a))
                    .element("privateDnsName", dns_name(a))
                    .boolean("primary", first);
                first = false;
            });
            aws_ec2::item_list(w, "ipv6AddressesSet", r->_ipv6, [](auto& x, const ipv6_address& a) {
                x.element("ipv6Address", vpc_detail::text6(a));
            });
            w.element("interfaceType", "interface").close();
        }
        w.close();
    }

    auto write_instance(aws_query::xml_writer& w, const network_state_machine& sm,
                        const instance_record& i) const -> void {
        const auto id = render_id(id_kind::instance, i._id);
        const auto* nic = i._phase == instance_phase::terminated ? nullptr : primary(sm, i);
        const auto* root = i.root();
        w.element("instanceId", id).element("imageId", render_id(id_kind::image, i._image));
        write_state(w, "instanceState", i._phase);
        w.element("privateDnsName", nic != nullptr ? dns_name(nic->_ipv4.front()) : std::string{})
            .element("dnsName", "")
            .element("reason", i._transition);
        if (!i._key_name.empty()) {
            w.element("keyName", i._key_name);
        }
        w.element("amiLaunchIndex", std::to_string(i._launch_index))
            .raw("<productCodes/>")
            .element("instanceType", i._type)
            .element("launchTime", instance_detail::time_text(i._launch_ms))
            .open("placement")
            .element("availabilityZone", i._zone)
            .element("availabilityZoneId", zone_id(i._zone))
            .element("groupName", "")
            .element("tenancy", "default")
            .close()
            .open("monitoring")
            .element("state", "disabled")
            .close();
        if (i._phase != instance_phase::terminated) {
            w.element("subnetId", render_id(id_kind::subnet, i._subnet))
                .element("vpcId", render_id(id_kind::vpc, i._vpc));
            if (nic != nullptr) {
                w.element("privateIpAddress", vpc_detail::text4(nic->_ipv4.front()));
            }
        }
        w.boolean("sourceDestCheck", nic == nullptr || nic->_source_dest_check).raw("<groupSet/>");
        if (!i._state_reason.empty()) {
            w.open("stateReason")
                .element("code", i._state_reason)
                .element("message", i._state_reason + ": " + reason_message(i._state_reason))
                .close();
        }
        w.element("architecture", i._architecture)
            .element("rootDeviceType", root != nullptr && root->_backing == device_backing::local
                                           ? "instance-store"
                                           : "ebs")
            .element("rootDeviceName", i._root_device);
        write_devices(w, i);
        w.element("virtualizationType", "hvm");
        if (!i._client_token.empty()) {
            w.element("clientToken", i._client_token);
        }
        aws_ec2::tag_set(w, i._tags);
        w.element("hypervisor", "xen");
        write_interfaces(w, sm, i);
        w.boolean("ebsOptimized", false)
            .boolean("enaSupport", true)
            .open("cpuOptions")
            .element("coreCount", std::to_string(i._vcpus))
            .element("threadsPerCore", "1")
            .close()
            .element("bootMode", "uefi")
            .element("platformDetails", "Linux/UNIX")
            .element("usageOperation", "RunInstances")
            .element("currentInstanceBootMode", "uefi");
    }

    /// EC2's message for a state reason code.
    [[nodiscard]] static auto reason_message(std::string_view code) -> std::string {
        if (code == "Client.UserInitiatedShutdown") {
            return "User initiated shutdown";
        }
        if (code == "Client.InstanceInitiatedShutdown") {
            return "Instance initiated shutdown";
        }
        if (code == "Server.InsufficientInstanceCapacity") {
            return "Insufficient capacity to satisfy instance request";
        }
        if (code == "Server.ScheduledStop") {
            return "Stopped due to scheduled retirement";
        }
        if (code == "Server.SpotInstanceTermination") {
            return "Spot instance termination";
        }
        return "Internal error";
    }

    // ---- describes ----------------------------------------------------------------

    /// Every visible instance the call names (each must exist), in ID order.
    [[nodiscard]] auto visible(const call_context& ctx, const std::vector<std::uint64_t>& wanted,
                               std::vector<instance_record>& out) const
        -> std::optional<aws_ec2::error> {
        std::optional<aws_ec2::error> err;
        _instances.read([&](const instance_state_machine& sm) {
            for (const auto& [id, v] : sm.instances()) {
                if (v._account != ctx._principal.account) {
                    continue;
                }
                if (!wanted.empty() && std::ranges::find(wanted, id) == wanted.end()) {
                    continue;
                }
                out.push_back(v);
            }
            for (const auto id : wanted) {
                if (sm.find(ctx._principal.account, id) == nullptr) {
                    err = instance_detail::not_found(render_id(id_kind::instance, id));
                    return;
                }
            }
        });
        return err;
    }

    [[nodiscard]] auto instance_fields(const network_state_machine& sm, const instance_record& i,
                                       std::string_view n) const -> std::vector<std::string> {
        using V = std::vector<std::string>;
        if (n == "instance-id") {
            return {render_id(id_kind::instance, i._id)};
        }
        if (n == "instance-state-name") {
            return {std::string(phase_name(i._phase))};
        }
        if (n == "instance-state-code") {
            return {std::to_string(phase_code(i._phase))};
        }
        if (n == "instance-type") {
            return {i._type};
        }
        if (n == "image-id") {
            return {render_id(id_kind::image, i._image)};
        }
        if (n == "availability-zone") {
            return {i._zone};
        }
        if (n == "subnet-id") {
            return i._phase == instance_phase::terminated
                       ? V{}
                       : V{render_id(id_kind::subnet, i._subnet)};
        }
        if (n == "vpc-id") {
            return i._phase == instance_phase::terminated ? V{}
                                                          : V{render_id(id_kind::vpc, i._vpc)};
        }
        if (n == "reservation-id") {
            return {reservation_id_text(i._reservation)};
        }
        if (n == "owner-id") {
            return {i._account};
        }
        if (n == "key-name") {
            return i._key_name.empty() ? V{} : V{i._key_name};
        }
        if (n == "client-token") {
            return i._client_token.empty() ? V{} : V{i._client_token};
        }
        if (n == "architecture") {
            return {i._architecture};
        }
        if (n == "launch-time") {
            return {instance_detail::time_text(i._launch_ms)};
        }
        if (n == "ami-launch-index") {
            return {std::to_string(i._launch_index)};
        }
        if (n == "root-device-name") {
            return {i._root_device};
        }
        if (n == "root-device-type") {
            const auto* r = i.root();
            return {r != nullptr && r->_backing == device_backing::local ? "instance-store"
                                                                         : "ebs"};
        }
        if (n == "state-reason-code") {
            return i._state_reason.empty() ? V{} : V{i._state_reason};
        }
        if (n == "tenancy") {
            return {"default"};
        }
        if (n == "virtualization-type") {
            return {"hvm"};
        }
        if (n == "hypervisor") {
            return {"xen"};
        }
        if (n == "block-device-mapping.device-name" || n == "block-device-mapping.volume-id" ||
            n == "block-device-mapping.delete-on-termination") {
            V out;
            for (const auto& d : i._devices) {
                if (d._backing != device_backing::ebs) {
                    continue;
                }
                if (n == "block-device-mapping.device-name") {
                    out.push_back(d._name);
                } else if (n == "block-device-mapping.volume-id") {
                    out.push_back(render_id(id_kind::volume, d._volume_id));
                } else {
                    out.emplace_back(d._delete_on_termination ? "true" : "false");
                }
            }
            return out;
        }
        if (i._phase == instance_phase::terminated) {
            return {};
        }
        V out;
        for (const auto& nic : i._nics) {
            const auto* r = sm.find_interface(nic._interface_id);
            if (r == nullptr) {
                continue;
            }
            if (n == "network-interface.network-interface-id") {
                out.push_back(render_id(id_kind::network_interface, r->_id));
            } else if (n == "network-interface.mac-address" || n == "mac-address") {
                out.push_back(vpc_detail::mac_text(r->_mac));
            } else if (n == "network-interface.addresses.private-ip-address" ||
                       (n == "private-ip-address" && nic._device_index == 0 && !r->_ipv4.empty())) {
                if (n == "private-ip-address") {
                    out.push_back(vpc_detail::text4(r->_ipv4.front()));
                } else {
                    for (const auto a : r->_ipv4) {
                        out.push_back(vpc_detail::text4(a));
                    }
                }
            } else if (n == "private-dns-name" && nic._device_index == 0 && !r->_ipv4.empty()) {
                out.push_back(dns_name(r->_ipv4.front()));
            } else if (n == "network-interface.ipv6-addresses.ipv6-address" ||
                       n == "ipv6-address") {
                for (const auto& a : r->_ipv6) {
                    out.push_back(vpc_detail::text6(a));
                }
            }
        }
        return out;
    }

    auto describe_instances(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        static const filter_names names{"ami-launch-index",
                                        "architecture",
                                        "availability-zone",
                                        "block-device-mapping.delete-on-termination",
                                        "block-device-mapping.device-name",
                                        "block-device-mapping.volume-id",
                                        "client-token",
                                        "hypervisor",
                                        "image-id",
                                        "instance-id",
                                        "instance-state-code",
                                        "instance-state-name",
                                        "instance-type",
                                        "ipv6-address",
                                        "key-name",
                                        "launch-time",
                                        "mac-address",
                                        "network-interface.addresses.private-ip-address",
                                        "network-interface.ipv6-addresses.ipv6-address",
                                        "network-interface.mac-address",
                                        "network-interface.network-interface-id",
                                        "owner-id",
                                        "private-dns-name",
                                        "private-ip-address",
                                        "reservation-id",
                                        "root-device-name",
                                        "root-device-type",
                                        "state-reason-code",
                                        "subnet-id",
                                        "tag:",
                                        "tag-key",
                                        "tag-value",
                                        "tenancy",
                                        "virtualization-type",
                                        "vpc-id"};
        const auto fs = filter_set::read(p, names);
        if (!fs) {
            return fs.err();
        }
        const auto wanted = vpc_detail::id_list(p, "InstanceId", id_kind::instance);
        if (!wanted) {
            return wanted.err();
        }
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, 1000);
        if (!req) {
            return req.err();
        }
        if (req->_max && !wanted->empty()) {
            return aws_ec2::make_error(
                aws_ec2::codes::invalid_parameter_combination,
                "The parameter instancesSet cannot be used with the parameter maxResults");
        }
        std::vector<instance_record> records;
        if (auto e = visible(ctx, *wanted, records)) {
            return *e;
        }
        // One item per instance, keyed by ID; the page is then grouped by
        // reservation, in the order its first instance appears.
        std::vector<std::pair<std::string, std::pair<std::uint64_t, std::string>>> items;
        _network.read([&](const network_state_machine& sm) {
            for (const auto& i : records) {
                const auto lookup = [&](std::string_view n) { return instance_fields(sm, i, n); };
                if (!fs->matches(lookup, i._tags)) {
                    continue;
                }
                aws_query::xml_writer w;
                w.open("item");
                write_instance(w, sm, i);
                w.close();
                items.emplace_back(render_id(id_kind::instance, i._id),
                                   std::pair{i._reservation, w.str()});
            }
        });
        const auto pg = paginate(items, *req, *_sealer, context);
        std::vector<std::pair<std::uint64_t, std::string>> groups;
        for (const auto& [reservation, xml] : pg._items) {
            auto it = std::ranges::find(groups, reservation,
                                        &std::pair<std::uint64_t, std::string>::first);
            if (it == groups.end()) {
                groups.emplace_back(reservation, std::string{});
                it = std::prev(groups.end());
            }
            it->second += xml;
        }
        std::string out = "<reservationSet>";
        for (const auto& [reservation, xml] : groups) {
            out += "<item><reservationId>" + reservation_id_text(reservation) +
                   "</reservationId><ownerId>" + aws_query::xml_escape(ctx._principal.account) +
                   "</ownerId><groupSet/><instancesSet>" + xml + "</instancesSet></item>";
        }
        return out + "</reservationSet>" + next_token_xml(pg._next_token);
    }

    auto describe_status(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        static const filter_names names{"availability-zone",
                                        "event.code",
                                        "instance-state-code",
                                        "instance-state-name",
                                        "instance-status.reachability",
                                        "instance-status.status",
                                        "system-status.reachability",
                                        "system-status.status"};
        const auto fs = filter_set::read(p, names);
        if (!fs) {
            return fs.err();
        }
        const auto wanted = vpc_detail::id_list(p, "InstanceId", id_kind::instance);
        if (!wanted) {
            return wanted.err();
        }
        const auto all = p.boolean("IncludeAllInstances");
        if (!all) {
            return all.err();
        }
        const bool include_all = all->value_or(false);
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, 1000);
        if (!req) {
            return req.err();
        }
        if (req->_max && !wanted->empty()) {
            return aws_ec2::make_error(
                aws_ec2::codes::invalid_parameter_combination,
                "The parameter instancesSet cannot be used with the parameter maxResults");
        }
        std::vector<instance_record> records;
        if (auto e = visible(ctx, *wanted, records)) {
            return *e;
        }
        std::vector<std::pair<std::string, std::string>> items;
        for (const auto& i : records) {
            if (!include_all && i._phase != instance_phase::running) {
                continue;
            }
            const auto ck = instance_detail::checks_of(i, _env.health(i));
            const auto lookup = [&](std::string_view n) -> std::vector<std::string> {
                if (n == "availability-zone") {
                    return {i._zone};
                }
                if (n == "instance-state-name") {
                    return {std::string(phase_name(i._phase))};
                }
                if (n == "instance-state-code") {
                    return {std::to_string(phase_code(i._phase))};
                }
                if (n == "system-status.status") {
                    return {std::string(ck._system)};
                }
                if (n == "system-status.reachability") {
                    return {std::string(ck._system_reach)};
                }
                if (n == "instance-status.status") {
                    return {std::string(ck._instance)};
                }
                if (n == "instance-status.reachability") {
                    return {std::string(ck._instance_reach)};
                }
                return {};  // event.code: no scheduled events
            };
            if (!fs->matches(lookup, {})) {
                continue;
            }
            const auto status = [](aws_query::xml_writer& w, std::string_view tag,
                                   std::string_view st, std::string_view reach) {
                w.open(tag).element("status", st).open("details");
                if (st != "not-applicable") {
                    w.open("item").element("name", "reachability").element("status", reach).close();
                }
                w.close().close();
            };
            aws_query::xml_writer w;
            w.open("item")
                .element("instanceId", render_id(id_kind::instance, i._id))
                .element("availabilityZone", i._zone)
                .element("availabilityZoneId", zone_id(i._zone))
                .raw("<eventsSet/>");
            write_state(w, "instanceState", i._phase);
            status(w, "systemStatus", ck._system, ck._system_reach);
            status(w, "instanceStatus", ck._instance, ck._instance_reach);
            w.close();
            items.emplace_back(render_id(id_kind::instance, i._id), w.str());
        }
        const auto pg = paginate(items, *req, *_sealer, context);
        std::string out = "<instanceStatusSet>";
        for (const auto& x : pg._items) {
            out += x;
        }
        return out + "</instanceStatusSet>" + next_token_xml(pg._next_token);
    }

    // ---- attributes ---------------------------------------------------------------

    auto describe_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *instance_id(p);
        const auto name = vpc_detail::required(p, "Attribute");
        if (!name) {
            return name.err();
        }
        const auto v = record(ctx, id);
        if (!v) {
            return instance_detail::not_found(render_id(id_kind::instance, id));
        }
        aws_query::xml_writer w;
        w.element("instanceId", render_id(id_kind::instance, id));
        const auto value = [&](std::string_view tag, std::string_view text) {
            w.open(tag).element("value", text).close();
        };
        const auto flag = [&](std::string_view tag, bool b) {
            w.open(tag).boolean("value", b).close();
        };
        const auto& a = *name;
        if (a == "instanceType") {
            value("instanceType", v->_type);
        } else if (a == "userData") {
            if (v->_user_data.empty()) {
                w.raw("<userData/>");
            } else {
                value("userData", v->_user_data);
            }
        } else if (a == "disableApiTermination") {
            flag("disableApiTermination", v->_disable_api_termination);
        } else if (a == "disableApiStop") {
            flag("disableApiStop", v->_disable_api_stop);
        } else if (a == "instanceInitiatedShutdownBehavior") {
            value("instanceInitiatedShutdownBehavior",
                  v->_shutdown == shutdown_behavior::terminate ? "terminate" : "stop");
        } else if (a == "rootDeviceName") {
            value("rootDeviceName", v->_root_device);
        } else if (a == "blockDeviceMapping") {
            write_devices(w, *v);
        } else if (a == "ebsOptimized") {
            flag("ebsOptimized", false);
        } else if (a == "enaSupport") {
            flag("enaSupport", true);
        } else if (a == "sourceDestCheck") {
            bool check = true;
            _network.read([&](const network_state_machine& sm) {
                if (const auto* nic = primary(sm, *v)) {
                    check = nic->_source_dest_check;
                }
            });
            flag("sourceDestCheck", check);
        } else if (a == "kernel" || a == "ramdisk" || a == "productCodes" || a == "groupSet") {
            w.raw("<" + a + "/>");
        } else if (a == "sriovNetSupport") {
            value("sriovNetSupport", "simple");
        } else if (a == "enclaveOptions") {
            w.open("enclaveOptions").boolean("enabled", false).close();
        } else {
            return instance_detail::invalid("Value (" + a +
                                            ") for parameter attribute is invalid. Unknown "
                                            "attribute.");
        }
        return w.str();
    }

    /// The one attribute a ModifyInstanceAttribute names, as (name, value).
    [[nodiscard]] static auto modified(const aws_ec2::params& p)
        -> aws_ec2::result<std::pair<std::string, std::string>> {
        static const std::vector<std::pair<std::string_view, std::string_view>> forms = {
            {"InstanceType.Value", "instanceType"},
            {"UserData.Value", "userData"},
            {"DisableApiTermination.Value", "disableApiTermination"},
            {"DisableApiStop.Value", "disableApiStop"},
            {"InstanceInitiatedShutdownBehavior.Value", "instanceInitiatedShutdownBehavior"},
            {"SourceDestCheck.Value", "sourceDestCheck"},
            {"EbsOptimized.Value", "ebsOptimized"},
            {"EnaSupport.Value", "enaSupport"},
            {"SriovNetSupport.Value", "sriovNetSupport"},
            {"Kernel.Value", "kernel"},
            {"Ramdisk.Value", "ramdisk"},
        };
        std::vector<std::pair<std::string, std::string>> found;
        for (const auto& [param, attr] : forms) {
            if (const auto v = p.get(param)) {
                if (std::ranges::find(found, std::string(attr),
                                      &std::pair<std::string, std::string>::first) == found.end()) {
                    found.emplace_back(attr, std::string(*v));
                }
            }
        }
        if (const auto a = p.get("Attribute")) {
            found.emplace_back(std::string(*a), std::string(p.get("Value").value_or("")));
        }
        const auto groups = p.list("GroupId");
        if (!groups) {
            return groups.err();
        }
        if (!groups->empty()) {
            found.emplace_back("groupSet", std::string{});
        }
        if (!p.sub("BlockDeviceMapping").empty()) {
            found.emplace_back("blockDeviceMapping", std::string{});
        }
        if (found.empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter Attribute");
        }
        if (found.size() > 1) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Only one attribute can be modified per call.");
        }
        return found.front();
    }

    [[nodiscard]] static auto parse_flag(std::string_view text) -> std::optional<bool> {
        if (text == "true") {
            return true;
        }
        if (text == "false") {
            return false;
        }
        return std::nullopt;
    }

    auto modify_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *instance_id(p);
        const auto text = render_id(id_kind::instance, id);
        const auto m = modified(p);
        if (!m) {
            return m.err();
        }
        const auto& [attr, value] = *m;
        modify_instance_command c;
        c._account = ctx._principal.account;
        c._id = id;
        if (attr == "instanceType") {
            const auto t = _types.find(value);
            if (!t) {
                return aws_ec2::make_error("InvalidInstanceAttributeValue",
                                           "The instance type '" + value + "' is not supported.");
            }
            c._attribute = instance_attribute::instance_type;
            c._text = t->_name;
            c._vcpus = t->_cores;
            c._memory_mib = t->_memory_gib * 1024U;
            c._pages_1g = t->_memory_gib;
        } else if (attr == "userData") {
            if (value.size() > 21848) {  // 16 KiB once decoded, as base64
                return instance_detail::invalid("User data is limited to 16384 bytes");
            }
            c._attribute = instance_attribute::user_data;
            c._text = value;
        } else if (attr == "disableApiTermination" || attr == "disableApiStop") {
            const auto f = parse_flag(value);
            if (!f) {
                return instance_detail::invalid("Invalid value '" + value + "' for " + attr +
                                                ". It must be true or false.");
            }
            c._attribute = attr == "disableApiStop" ? instance_attribute::disable_api_stop
                                                    : instance_attribute::disable_api_termination;
            c._flag = *f;
        } else if (attr == "instanceInitiatedShutdownBehavior") {
            if (value != "stop" && value != "terminate") {
                return aws_ec2::make_error(
                    "InvalidInstanceAttributeValue",
                    "Value (" + value +
                        ") for parameter instanceInitiatedShutdownBehavior is invalid.");
            }
            c._attribute = instance_attribute::shutdown_behavior;
            c._shutdown =
                value == "terminate" ? shutdown_behavior::terminate : shutdown_behavior::stop;
        } else if (attr == "sourceDestCheck" || attr == "groupSet" || attr == "ebsOptimized" ||
                   attr == "enaSupport" || attr == "sriovNetSupport" || attr == "kernel" ||
                   attr == "ramdisk" || attr == "blockDeviceMapping") {
            return instance_detail::unsupported(
                "The instance attribute '" + attr +
                "' cannot be changed here; change a network interface's with "
                "ModifyNetworkInterfaceAttribute.");
        } else {
            return instance_detail::invalid("Value (" + attr +
                                            ") for parameter attribute is invalid. Unknown "
                                            "attribute.");
        }
        const auto r = _instances.submit(c);
        if (!r) {
            return instance_detail::unavailable();
        }
        switch (*r) {
            case instance_status::ok:
            case instance_status::duplicate:
                return std::string(aws_ec2::return_true);
            case instance_status::not_found:
                return instance_detail::not_found(text);
            case instance_status::wrong_phase:
                return aws_ec2::make_error("IncorrectInstanceState",
                                           "The instance '" + text +
                                               "' is not in the 'stopped' "
                                               "state.");
            case instance_status::invalid:
            case instance_status::conflict:
                break;
        }
        return instance_detail::invalid("The attribute value is not valid for " + text + ".");
    }
};

}  // namespace kythira::ec2
