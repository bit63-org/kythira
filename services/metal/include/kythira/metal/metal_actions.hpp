// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file metal_actions.hpp
/// @brief The admin API's operations, its `metal:` IAM action table and
///        its static-key roles (.kiro/specs/metal-host-lifecycle/ task 3,
///        Requirements 2.1-2.2).
///
/// The API is Kythira's own: no AWS API manages a provider's hosts, so
/// none is emulated. It is spoken the way the AWS JSON services are, so
/// every SigV4 client works: `POST /` with `Content-Type:
/// application/x-amz-json-1.1`, `X-Amz-Target: KythiraMetal_20261127.<Op>`
/// and a JSON body, signed for the service `metal`.
///
/// Host operations act on `arn:<partition>:metal:<region>:<account>:host/<id>`
/// (the caller's account: hosts belong to the provider, so the account is
/// whose policy decides, not an owner). `RegisterHost`, `DescribeHosts`
/// and the catalog operations (images, boot nodes, racks, power domains)
/// act on `*`.

#include <raft/aws_request_authorizer.hpp>
#include <raft/static_key_authorizer.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kythira::metal {

inline constexpr std::string_view api_target_prefix = "KythiraMetal_20261127.";
inline constexpr std::string_view api_content_type = "application/x-amz-json-1.1";
/// The SigV4 credential-scope service and the IAM action prefix.
inline constexpr std::string_view api_service = "metal";

enum class api_operation : std::uint8_t {
    // Requirement 2.2.
    register_host,
    update_host,
    describe_hosts,
    describe_host_events,
    open_enrollment_window,
    provision_host,
    reprovision_host,
    cordon_host,
    uncordon_host,
    drain_host,
    deprovision_host,
    declare_host_lost,
    retire_host,
    // The registry's catalog: images, boot nodes, unclaimed reports.
    put_image,
    delete_image,
    describe_images,
    put_boot_node,
    remove_boot_node,
    describe_boot_nodes,
    describe_unclaimed_hosts,
    discard_unclaimed_host,
    // Requirement 1.7, task 2b: racks, in the catalog. Appended so the
    // table above keeps its positions.
    register_rack,
    update_rack,
    describe_racks,
    // Requirement 17.7, task 18.
    update_host_layout,
    // Requirement 5.5, task 10c: a manual driver's operator task done.
    confirm_power_task,
    // Requirement 14, task 14a: the registry group's members, to move the
    // data layer from a seed onto its own AZ's members and back.
    add_registry_member,
    remove_registry_member,
    describe_registry_members,
    // Requirement 14.3, task 14a-2: whether every host holds a
    // certificate from a region's own CA, before its link is cut.
    verify_region_cutover,
    // Requirement 6.2, task 21b: the operator confirms the key
    // fingerprint a host in an enrollment window shows on its console.
    confirm_enrollment_window,
    // az-cold-start task 2 (Requirements 5.1, 5.5): a host's power-on
    // tier, domain and inrush, and the power domains' budgets (catalog).
    set_host_power_on,
    put_power_domain,
    describe_power_domains,
    // az-cold-start task 12 (Requirement 7): the operator's drill and
    // early end of recovery mode, and its status.
    begin_recovery,
    end_recovery,
    describe_recovery,
};

struct api_operation_info {
    api_operation op;
    std::string_view name;
    /// Changes the registry, so it takes a client token (Requirement 2.3).
    bool mutating;
    /// Acts on one host's ARN rather than `*`.
    bool on_host;
};

inline constexpr std::array<api_operation_info, 37> api_operations = {{
    {api_operation::register_host, "RegisterHost", true, false},
    {api_operation::update_host, "UpdateHost", true, true},
    {api_operation::describe_hosts, "DescribeHosts", false, false},
    {api_operation::describe_host_events, "DescribeHostEvents", false, true},
    {api_operation::open_enrollment_window, "OpenEnrollmentWindow", true, true},
    {api_operation::provision_host, "ProvisionHost", true, true},
    {api_operation::reprovision_host, "ReprovisionHost", true, true},
    {api_operation::cordon_host, "CordonHost", true, true},
    {api_operation::uncordon_host, "UncordonHost", true, true},
    {api_operation::drain_host, "DrainHost", true, true},
    {api_operation::deprovision_host, "DeprovisionHost", true, true},
    {api_operation::declare_host_lost, "DeclareHostLost", true, true},
    {api_operation::retire_host, "RetireHost", true, true},
    {api_operation::put_image, "PutImage", true, false},
    {api_operation::delete_image, "DeleteImage", true, false},
    {api_operation::describe_images, "DescribeImages", false, false},
    {api_operation::put_boot_node, "PutBootNode", true, false},
    {api_operation::remove_boot_node, "RemoveBootNode", true, false},
    {api_operation::describe_boot_nodes, "DescribeBootNodes", false, false},
    {api_operation::describe_unclaimed_hosts, "DescribeUnclaimedHosts", false, false},
    {api_operation::discard_unclaimed_host, "DiscardUnclaimedHost", true, false},
    {api_operation::register_rack, "RegisterRack", true, false},
    {api_operation::update_rack, "UpdateRack", true, false},
    {api_operation::describe_racks, "DescribeRacks", false, false},
    {api_operation::update_host_layout, "UpdateHostLayout", true, true},
    {api_operation::confirm_power_task, "ConfirmPowerTask", true, true},
    {api_operation::add_registry_member, "AddRegistryMember", true, false},
    {api_operation::remove_registry_member, "RemoveRegistryMember", true, false},
    {api_operation::describe_registry_members, "DescribeRegistryMembers", false, false},
    {api_operation::verify_region_cutover, "VerifyRegionCutover", false, false},
    {api_operation::confirm_enrollment_window, "ConfirmEnrollmentWindow", true, true},
    {api_operation::set_host_power_on, "SetHostPowerOn", true, true},
    {api_operation::put_power_domain, "PutPowerDomain", true, false},
    {api_operation::describe_power_domains, "DescribePowerDomains", false, false},
    {api_operation::begin_recovery, "BeginRecovery", true, false},
    {api_operation::end_recovery, "EndRecovery", true, false},
    {api_operation::describe_recovery, "DescribeRecovery", false, false},
}};

// `info` indexes the table by the enum: every entry sits at its own value.
static_assert([] {
    for (std::size_t i = 0; i < api_operations.size(); ++i) {
        if (static_cast<std::size_t>(api_operations[i].op) != i) {
            return false;
        }
    }
    return true;
}());

[[nodiscard]] constexpr auto find_operation(std::string_view name) noexcept
    -> std::optional<api_operation_info> {
    for (const auto& o : api_operations) {
        if (o.name == name) {
            return o;
        }
    }
    return std::nullopt;
}

[[nodiscard]] constexpr auto info(api_operation op) noexcept -> const api_operation_info& {
    return api_operations[static_cast<std::size_t>(op)];
}

inline constexpr std::string_view host_arn_template =
    "arn:${Partition}:metal:${Region}:${Account}:host/${HostId}";

[[nodiscard]] inline auto host_arn(std::string_view partition, std::string_view region,
                                   std::string_view account, std::uint64_t host_id) -> std::string {
    return "arn:" + std::string(partition) + ":metal:" + std::string(region) + ":" +
           std::string(account) + ":host/" + std::to_string(host_id);
}

/// The `metal` actions, for `iam_evaluator::add_actions`.
[[nodiscard]] inline auto metal_actions() -> aws_auth::aws_action_table {
    aws_auth::aws_action_table t;
    t.service_prefix = std::string(api_service);
    for (const auto& o : api_operations) {
        t.actions.push_back(
            {std::string(o.name), {o.on_host ? std::string(host_arn_template) : "*"}, {}});
    }
    return t;
}

/// Static-key roles: `read_only` describes; `read_write` also runs the
/// host lifecycle (naming a host's rack and power-on tier included); the
/// catalog (images, boot nodes, racks, power domains) needs `admin`.
[[nodiscard]] inline auto metal_static_roles() -> aws_auth::static_role_table {
    aws_auth::static_role_table t;
    t.service_prefix = std::string(api_service);
    t.read_only = {"Describe*"};
    t.read_write = {"RegisterHost",     "UpdateHost",       "OpenEnrollmentWindow",
                    "ProvisionHost",    "ReprovisionHost",  "CordonHost",
                    "UncordonHost",     "DrainHost",        "DeprovisionHost",
                    "DeclareHostLost",  "RetireHost",       "DiscardUnclaimedHost",
                    "UpdateHostLayout", "ConfirmPowerTask", "ConfirmEnrollmentWindow",
                    "SetHostPowerOn"};
    return t;
}

}  // namespace kythira::metal
