// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_security_group_service.hpp
/// @brief The security group operations (`.kiro/specs/ec2-compatible-api/`
///        task 17b, Requirements 20.1-20.6) over the network group's group
///        and rule model (`ec2_security_groups.hpp`, `ec2_network_group.hpp`).
///
/// `CreateSecurityGroup`, `DeleteSecurityGroup`, `DescribeSecurityGroups`,
/// `DescribeSecurityGroupRules`, `AuthorizeSecurityGroupIngress` / `Egress`,
/// `RevokeSecurityGroupIngress` / `Egress`, `ModifySecurityGroupRules`,
/// `UpdateSecurityGroupRuleDescriptionsIngress` / `Egress` and
/// `ModifyNetworkInterfaceAttribute` (`Groups`, tracking, source/destination
/// check, description). The VPC service (`ec2_vpc_service.hpp`) owns one
/// and registers it, so whatever serves VPCs serves groups.
///
/// ### IpPermissions
///
/// One `IpPermissions` entry names a protocol and ports and any number of
/// peers (`IpRanges`, `Ipv6Ranges`, `UserIdGroupPairs`); each peer is one
/// rule with its own `sgr-` ID. The describes group rules back into
/// permissions the way EC2 does: one entry per protocol and port range,
/// with every peer of that shape in it. Prefix lists and peers in other
/// accounts have no antikythera backing and are refused with
/// `UnsupportedOperation`; a group of another VPC is refused by the
/// network group.
///
/// ### Quotas
///
/// Rules per group and groups per interface travel in each command (the
/// account's numbers from `security_group_config`); the 2,500 groups an
/// account may hold in a region span network groups, so they are counted
/// here from a read of every group before the create. Two racing creates
/// can both pass that count, which leaves an account one group over at
/// worst, never a frame over its bounds (those are the group's).

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_client_token.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_network_store.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_security_groups.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// The account quotas of Requirement 20.4, settable per account.
struct security_group_config {
    security_group_limits _limits{};
    std::uint32_t _groups_per_region = 2500;
    struct account_override {
        security_group_limits _limits{};
        std::uint32_t _groups_per_region = 2500;
    };
    std::map<std::string, account_override, std::less<>> _accounts{};
};

namespace sg_detail {

using vpc_detail::invalid;
using vpc_detail::unsupported;

/// EC2's character set for VPC group names and descriptions.
[[nodiscard]] inline auto valid_text(std::string_view s) -> bool {
    constexpr std::string_view extra = " ._-:/()#,@[]+=&;{}!$*";
    return std::ranges::all_of(s, [extra](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               extra.find(c) != std::string_view::npos;
    });
}

[[nodiscard]] inline auto port_of(const aws_ec2::params& p, std::string_view name)
    -> aws_ec2::result<std::optional<std::int32_t>> {
    auto v = p.integer(name, -1, 65535);
    if (!v) {
        return v.err();
    }
    if (!*v) {
        return std::optional<std::int32_t>{};
    }
    return std::optional<std::int32_t>{static_cast<std::int32_t>(**v)};
}

[[nodiscard]] inline auto cidr4_peer(std::string_view text, security_group_rule& r)
    -> std::optional<aws_ec2::error> {
    const auto c = vpc_detail::parse_cidr4(text);
    if (!c) {
        return invalid("CIDR block " + std::string(text) + " is malformed");
    }
    r._family = 4;
    r._prefix = vpc_detail::route_prefix4(c->_prefix);
    r._length = c->_length;
    return std::nullopt;
}

[[nodiscard]] inline auto cidr6_peer(std::string_view text, security_group_rule& r)
    -> std::optional<aws_ec2::error> {
    const auto c = vpc_detail::parse_cidr6(text);
    if (!c) {
        return invalid("CIDR block " + std::string(text) + " is malformed");
    }
    r._family = 6;
    r._prefix = c->_prefix;
    r._length = c->_length;
    return std::nullopt;
}

[[nodiscard]] inline auto cidr_text(const security_group_rule& r) -> std::string {
    if (r._family == 4) {
        const std::uint32_t a = (std::uint32_t{r._prefix[0]} << 24U) |
                                (std::uint32_t{r._prefix[1]} << 16U) |
                                (std::uint32_t{r._prefix[2]} << 8U) | r._prefix[3];
        return vpc_detail::text4(ipv4_cidr{a, r._length});
    }
    return vpc_detail::text6(r._prefix, r._length);
}

/// A permission's shape: what one `IpPermissions` entry shares.
[[nodiscard]] inline auto shape(const security_group_rule& r) {
    return std::tuple(r._direction, r._all_protocols, r._protocol, r._from, r._to);
}

}  // namespace sg_detail

class security_group_service {
public:
    security_group_service(
        network_store& store, region_config region,
        std::shared_ptr<const aws_query::marker_sealer> sealer,
        std::function<aws_ec2::result<std::uint64_t>(std::string_view)> default_vpc,
        security_group_config config = {})
        : _store(store),
          _region(std::move(region)),
          _sealer(std::move(sealer)),
          _default_vpc(std::move(default_vpc)),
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
        const auto read = [this](auto exec) -> operation_handler {
            return {vpc_detail::no_resources,
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("CreateSecurityGroup",
              bind(&security_group_service::prepare_create, &security_group_service::create));
        fe.on("DeleteSecurityGroup",
              bind(&security_group_service::prepare_group, &security_group_service::remove));
        fe.on("DescribeSecurityGroups", read(&security_group_service::describe_groups));
        fe.on("DescribeSecurityGroupRules", read(&security_group_service::describe_rules));
        fe.on("AuthorizeSecurityGroupIngress",
              bind(&security_group_service::prepare_group, &security_group_service::authorize));
        fe.on("AuthorizeSecurityGroupEgress",
              bind(&security_group_service::prepare_group, &security_group_service::authorize));
        fe.on("RevokeSecurityGroupIngress",
              bind(&security_group_service::prepare_group, &security_group_service::revoke));
        fe.on("RevokeSecurityGroupEgress",
              bind(&security_group_service::prepare_group, &security_group_service::revoke));
        fe.on("ModifySecurityGroupRules",
              bind(&security_group_service::prepare_group, &security_group_service::modify));
        fe.on("UpdateSecurityGroupRuleDescriptionsIngress",
              bind(&security_group_service::prepare_group, &security_group_service::describe_as));
        fe.on("UpdateSecurityGroupRuleDescriptionsEgress",
              bind(&security_group_service::prepare_group, &security_group_service::describe_as));
        fe.on("ModifyNetworkInterfaceAttribute",
              bind(&security_group_service::prepare_modify_interface,
                   &security_group_service::modify_interface));
    }

    /// The account's quotas.
    [[nodiscard]] auto limits(std::string_view account) const -> security_group_limits {
        const auto it = _config._accounts.find(account);
        return it == _config._accounts.end() ? _config._limits : it->second._limits;
    }

    /// `SecurityGroupId.N` (and `SecurityGroup.N` by name in the default
    /// VPC) of CreateNetworkInterface and RunInstances, as group IDs.
    auto groups_of(const call_context& ctx, const aws_ec2::params& p, std::string_view ids,
                   std::string_view names) -> aws_ec2::result<std::vector<std::uint64_t>> {
        auto listed = vpc_detail::id_list(p, ids, id_kind::security_group);
        if (!listed) {
            return listed.err();
        }
        auto out = std::move(listed).value();
        auto named = p.list(names);
        if (!named) {
            return named.err();
        }
        for (const auto& n : *named) {
            auto id = by_name(ctx, n);
            if (!id) {
                return id.err();
            }
            out.push_back(*id);
        }
        return out;
    }

    /// `ConnectionTrackingSpecification` (CreateNetworkInterface's and
    /// ModifyNetworkInterfaceAttribute's), nullopt when absent.
    static auto tracking_of(const aws_ec2::params& p, std::string_view name)
        -> aws_ec2::result<std::optional<connection_tracking>> {
        if (!p.has(name)) {
            return std::optional<connection_tracking>{};
        }
        const auto sub = p.sub(name);
        connection_tracking t;
        auto tcp = sub.integer("TcpEstablishedTimeout", 0, 1'000'000);
        auto stream = sub.integer("UdpStreamTimeout", 0, 65535);
        auto udp = sub.integer("UdpTimeout", 0, 65535);
        for (const auto* r : {&tcp, &stream, &udp}) {
            if (!*r) {
                return r->err();
            }
        }
        t._tcp_established = static_cast<std::uint32_t>(tcp->value_or(t._tcp_established));
        t._udp_stream = static_cast<std::uint16_t>(stream->value_or(t._udp_stream));
        t._udp = static_cast<std::uint16_t>(udp->value_or(t._udp));
        if (auto e = check_tracking(t)) {
            return *e;
        }
        return std::optional{t};
    }

    /// An interface's `groupSet` items.
    static auto write_group_set(aws_query::xml_writer& w, const network_state_machine& sm,
                                const interface_record& i) -> void {
        aws_ec2::item_list(w, "groupSet", i._groups, [&](auto& x, std::uint64_t g) {
            const auto* rec = sm.find_group(g);
            x.element("groupId", render_id(id_kind::security_group, g))
                .element("groupName", rec == nullptr ? std::string() : rec->_name);
        });
    }

    /// An interface's `connectionTrackingConfiguration`, when set.
    static auto write_tracking(aws_query::xml_writer& w, const interface_record& i) -> void {
        if (!i._tracking) {
            return;
        }
        w.open("connectionTrackingConfiguration")
            .element("tcpEstablishedTimeout", std::to_string(i._tracking->_tcp_established))
            .element("udpStreamTimeout", std::to_string(i._tracking->_udp_stream))
            .element("udpTimeout", std::to_string(i._tracking->_udp))
            .close();
    }

private:
    network_store& _store;
    region_config _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
    std::function<aws_ec2::result<std::uint64_t>(std::string_view)> _default_vpc;
    security_group_config _config;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    // ---- plumbing ---------------------------------------------------------------

    template<class F> auto read_state(F&& f) const {
        using R = decltype(f(std::declval<const network_state_machine&>()));
        std::optional<R> out;
        _store.read([&](const network_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    auto ids(id_kind k, std::uint64_t n) -> aws_ec2::result<std::vector<std::uint64_t>> {
        if (n == 0) {
            return std::vector<std::uint64_t>{};
        }
        const auto r = _store.catalog(allocate_ids_command{k, n});
        if (!r) {
            return vpc_detail::unavailable();
        }
        if (r->_status != catalog_status::ok) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of identifiers.");
        }
        std::vector<std::uint64_t> out;
        for (auto i = r->_first; i < r->_end; ++i) {
            out.push_back(i);
        }
        return out;
    }

    auto submit(const network_command& c) -> aws_ec2::result<network_result> {
        auto r = _store.submit(c);
        if (!r) {
            return vpc_detail::unavailable();
        }
        if (!r->ok()) {
            return r->error();
        }
        return std::move(*r);
    }

    [[nodiscard]] auto groups_per_region(std::string_view account) const -> std::uint32_t {
        const auto it = _config._accounts.find(account);
        return it == _config._accounts.end() ? _config._groups_per_region
                                             : it->second._groups_per_region;
    }

    /// The default VPC, or EC2's error when the account has none.
    auto default_vpc(const call_context& ctx) -> aws_ec2::result<std::uint64_t> {
        auto id = _default_vpc(ctx._principal.account);
        if (!id) {
            return id.err();
        }
        const bool exists = read_state([&](const network_state_machine& sm) {
            const auto* v = sm.find_vpc(*id);
            return v != nullptr && v->_account == ctx._principal.account;
        });
        if (*id == 0 || !exists) {
            return aws_ec2::make_error("VPCIdNotSpecified",
                                       "No default VPC for this user. GroupName is only "
                                       "supported for EC2-Classic and default VPC.");
        }
        return *id;
    }

    /// A group of the default VPC by name.
    auto by_name(const call_context& ctx, std::string_view name) -> aws_ec2::result<std::uint64_t> {
        auto vpc = default_vpc(ctx);
        if (!vpc) {
            return vpc.err();
        }
        const auto id = read_state([&](const network_state_machine& sm) -> std::uint64_t {
            const auto* g = sm.group_named(*sm.find_vpc(*vpc), name);
            return g == nullptr ? 0 : g->_id;
        });
        if (id == 0) {
            return aws_ec2::make_error("InvalidGroup.NotFound",
                                       "The security group '" + std::string(name) +
                                           "' does not exist in default VPC '" +
                                           render_id(id_kind::vpc, *vpc) + "'");
        }
        return id;
    }

    /// `GroupId`, or `GroupName` in the default VPC.
    auto group_of(const call_context& ctx, const aws_ec2::params& p)
        -> aws_ec2::result<std::uint64_t> {
        if (p.has("GroupId")) {
            return vpc_detail::required_id(p, "GroupId", id_kind::security_group);
        }
        if (const auto n = p.get("GroupName"); n && !n->empty()) {
            return by_name(ctx, *n);
        }
        return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                   "The request must contain the parameter groupId");
    }

    [[nodiscard]] auto group_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_state([&](const network_state_machine& sm) {
            const auto* g = sm.find_group(id);
            return g != nullptr && g->_account == account ? g->_tags : tag_map{};
        });
    }

    static auto check_on(authz_plan& plan, std::string type, std::string id, const tag_map& tags)
        -> void {
        auto& c = plan.on(std::move(type), std::move(id));
        c._resource_tags = to_pairs(tags);
    }

    static auto create_tags_of(const aws_ec2::params& p, std::string_view type)
        -> aws_ec2::result<tag_map> {
        auto all = tags_on_create(p, {type});
        if (!all) {
            return all.err();
        }
        const auto it = all->find(type);
        return it == all->end() ? tag_map{} : it->second;
    }

    // ---- prepare ---------------------------------------------------------------------

    auto prepare_create(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto name = vpc_detail::required(p, "GroupName");
        if (!name) {
            return name.err();
        }
        auto description = vpc_detail::required(p, "GroupDescription");
        if (!description) {
            return description.err();
        }
        if (name->size() > k_max_group_name || !sg_detail::valid_text(*name)) {
            return sg_detail::invalid("Value (" + *name +
                                      ") for parameter GroupName is invalid. Character sets "
                                      "beyond ASCII are not supported.");
        }
        if (name->starts_with("sg-")) {
            return sg_detail::invalid("Value (" + *name +
                                      ") for parameter GroupName is invalid. Group names may "
                                      "not be in the format sg-*.");
        }
        if (*name == "default") {
            return aws_ec2::make_error("InvalidGroup.Reserved",
                                       "The security group 'default' is reserved.");
        }
        if (description->size() > k_max_group_description || !sg_detail::valid_text(*description)) {
            return sg_detail::invalid("Value (" + *description +
                                      ") for parameter GroupDescription is invalid. Character "
                                      "sets beyond ASCII are not supported.");
        }
        auto tags = create_tags_of(p, "security-group");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("security-group", "*");
        if (p.has("VpcId")) {
            auto vpc = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
            if (!vpc) {
                return vpc.err();
            }
            plan.on("vpc", render_id(id_kind::vpc, *vpc));
        }
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "security-group", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_group(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        // By ID only here: a name is resolved in execute, after the
        // default VPC exists.
        authz_plan plan;
        if (p.has("GroupId")) {
            auto id = vpc_detail::required_id(p, "GroupId", id_kind::security_group);
            if (!id) {
                return id.err();
            }
            check_on(plan, "security-group", render_id(id_kind::security_group, *id),
                     group_tags(*id, ctx._principal.account));
        } else if (!p.has("GroupName")) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter groupId");
        } else {
            plan.on("security-group", "*");
        }
        return plan;
    }

    auto prepare_modify_interface(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
        if (!id) {
            return id.err();
        }
        for (const auto* name : {"Attachment", "EnaSrdSpecification", "EnablePrimaryIpv6",
                                 "AssociatePublicIpAddress", "AssociatedSubnetId.1"}) {
            if (p.has(name)) {
                return sg_detail::unsupported(std::string(name) + " is not supported yet.");
            }
        }
        auto groups = vpc_detail::id_list(p, "SecurityGroupId", id_kind::security_group);
        if (!groups) {
            return groups.err();
        }
        if (auto t = tracking_of(p, "ConnectionTrackingSpecification"); !t) {
            return t.err();
        }
        if (auto b = p.boolean("SourceDestCheck.Value"); !b) {
            return b.err();
        }
        authz_plan plan;
        const auto tags = read_state([&](const network_state_machine& sm) {
            const auto* i = sm.find_interface(*id);
            return i != nullptr && i->_account == ctx._principal.account ? i->_tags : tag_map{};
        });
        check_on(plan, "network-interface", render_id(id_kind::network_interface, *id), tags);
        for (const auto g : *groups) {
            check_on(plan, "security-group", render_id(id_kind::security_group, g),
                     group_tags(g, ctx._principal.account));
        }
        return plan;
    }

    // ---- rules from the request -------------------------------------------------------

    /// The rules an `IpPermissions` list (or the old top-level form) names,
    /// normalised, in `direction`. Peers naming groups by name resolve in
    /// the default VPC.
    auto rules_of(const call_context& ctx, const aws_ec2::params& p, rule_direction direction)
        -> aws_ec2::result<std::vector<security_group_rule>> {
        std::vector<security_group_rule> out;
        auto listed = p.structs("IpPermissions");
        if (!listed) {
            return listed.err();
        }
        auto perms = std::move(listed).value();
        // The old form: IpProtocol, FromPort, ToPort and CidrIp at the top.
        if (perms.empty() && (p.has("IpProtocol") || p.has("CidrIp"))) {
            aws_ec2::params::map_type m;
            for (const auto* n : {"IpProtocol", "FromPort", "ToPort"}) {
                if (const auto v = p.get(n)) {
                    m.emplace(n, std::string(*v));
                }
            }
            if (const auto v = p.get("CidrIp")) {
                m.emplace("IpRanges.1.CidrIp", std::string(*v));
            }
            perms.emplace_back(std::move(m));
        }
        if (p.has("SourceSecurityGroupName") || p.has("SourceSecurityGroupOwnerId")) {
            return sg_detail::unsupported(
                "SourceSecurityGroupName is not supported; use IpPermissions with "
                "UserIdGroupPairs.");
        }
        for (const auto& perm : perms) {
            auto one = permission_rules(ctx, perm, direction);
            if (!one) {
                return one.err();
            }
            out.insert(out.end(), one->begin(), one->end());
        }
        return out;
    }

    auto permission_rules(const call_context& ctx, const aws_ec2::params& perm,
                          rule_direction direction)
        -> aws_ec2::result<std::vector<security_group_rule>> {
        auto proto = vpc_detail::required(perm, "IpProtocol");
        if (!proto) {
            return proto.err();
        }
        security_group_rule base;
        base._direction = direction;
        if (auto e = parse_protocol(*proto, base)) {
            return *e;
        }
        auto from = sg_detail::port_of(perm, "FromPort");
        auto to = sg_detail::port_of(perm, "ToPort");
        if (!from) {
            return from.err();
        }
        if (!to) {
            return to.err();
        }
        if (perm.has("PrefixListIds")) {
            return sg_detail::unsupported("Prefix lists are not supported.");
        }
        std::vector<security_group_rule> out;
        const auto finish = [&](security_group_rule r) -> std::optional<aws_ec2::error> {
            if (auto e = normalise_rule(r, *from, *to)) {
                return e;
            }
            out.push_back(std::move(r));
            return std::nullopt;
        };
        auto v4 = perm.structs("IpRanges");
        auto v6 = perm.structs("Ipv6Ranges");
        auto pairs = perm.structs("UserIdGroupPairs");
        for (const auto* l : {&v4, &v6, &pairs}) {
            if (!*l) {
                return l->err();
            }
        }
        for (const auto& range : *v4) {
            auto r = base;
            r._description = std::string(range.get("Description").value_or(""));
            if (auto e = sg_detail::cidr4_peer(range.get("CidrIp").value_or(""), r)) {
                return *e;
            }
            if (auto e = finish(std::move(r))) {
                return *e;
            }
        }
        for (const auto& range : *v6) {
            auto r = base;
            r._description = std::string(range.get("Description").value_or(""));
            if (auto e = sg_detail::cidr6_peer(range.get("CidrIpv6").value_or(""), r)) {
                return *e;
            }
            if (auto e = finish(std::move(r))) {
                return *e;
            }
        }
        for (const auto& pair : *pairs) {
            auto r = base;
            r._description = std::string(pair.get("Description").value_or(""));
            if (const auto user = pair.get("UserId");
                user && !user->empty() && *user != ctx._principal.account) {
                return sg_detail::unsupported(
                    "A rule may only name a security group of the same account.");
            }
            if (pair.has("VpcPeeringConnectionId")) {
                return sg_detail::unsupported("Peered VPC security groups are not supported.");
            }
            r._family = k_peer_group;
            if (pair.has("GroupId")) {
                auto id = vpc_detail::required_id(pair, "GroupId", id_kind::security_group);
                if (!id) {
                    return id.err();
                }
                r._peer_group = *id;
            } else if (const auto n = pair.get("GroupName"); n && !n->empty()) {
                auto id = by_name(ctx, *n);
                if (!id) {
                    return id.err();
                }
                r._peer_group = *id;
            } else {
                return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                           "A UserIdGroupPairs entry needs a GroupId.");
            }
            if (auto e = finish(std::move(r))) {
                return *e;
            }
        }
        if (out.empty()) {
            return sg_detail::invalid(
                "The request must contain a CIDR block, an IPv6 CIDR block or a security group "
                "for each permission.");
        }
        return out;
    }

    // ---- execute -------------------------------------------------------------------------

    auto create(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto& account = ctx._principal.account;
        std::uint64_t vpc = 0;
        if (p.has("VpcId")) {
            vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        } else {
            auto d = default_vpc(ctx);
            if (!d) {
                return d.err();
            }
            vpc = *d;
        }
        const auto held = read_state([&](const network_state_machine& sm) {
            std::size_t n = 0;
            for (const auto& [_, g] : sm.security_groups()) {
                n += g._account == account ? 1 : 0;
            }
            return n;
        });
        if (held >= groups_per_region(account)) {
            return aws_ec2::make_error("SecurityGroupLimitExceeded",
                                       "The maximum number of security groups has been reached.");
        }
        auto made = ids(id_kind::security_group, 1);
        if (!made) {
            return made.err();
        }
        auto rule = ids(id_kind::security_group_rule, 1);
        if (!rule) {
            return rule.err();
        }
        create_security_group_command c;
        c._account = account;
        c._group_id = made->front();
        c._vpc_id = vpc;
        c._name = std::string(*p.get("GroupName"));
        c._description = std::string(*p.get("GroupDescription"));
        c._egress_rule_id = rule->front();
        c._tags = *create_tags_of(p, "security-group");
        auto r = submit(c);
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("return", "true")
            .element("groupId", render_id(id_kind::security_group, c._group_id));
        aws_ec2::tag_set(w, c._tags);
        w.element("securityGroupArn",
                  ctx.arn("security-group", render_id(id_kind::security_group, c._group_id)));
        return w.str();
    }

    auto remove(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto id = group_of(ctx, p);
        if (!id) {
            return id.err();
        }
        auto r = submit(delete_security_group_command{ctx._principal.account, *id});
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("return", "true").element("groupId", render_id(id_kind::security_group, *id));
        return w.str();
    }

    [[nodiscard]] static auto direction_of(const call_context& ctx) -> rule_direction {
        return ctx._operation.ends_with("Egress") ? rule_direction::egress
                                                  : rule_direction::ingress;
    }

    auto authorize(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto direction = direction_of(ctx);
        if (direction == rule_direction::egress && !p.has("GroupId")) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter groupId");
        }
        if (p.has("TagSpecification")) {
            return sg_detail::unsupported("Tags on security group rules are not supported yet.");
        }
        auto group = group_of(ctx, p);
        if (!group) {
            return group.err();
        }
        auto parsed = rules_of(ctx, p, direction);
        if (!parsed) {
            return parsed.err();
        }
        auto rules = std::move(parsed).value();
        if (rules.empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter ipPermissions");
        }
        auto rule_ids = ids(id_kind::security_group_rule, rules.size());
        if (!rule_ids) {
            return rule_ids.err();
        }
        for (std::size_t i = 0; i < rules.size(); ++i) {
            rules.at(i)._id = rule_ids->at(i);
        }
        auto r = submit(authorize_rules_command{ctx._principal.account, *group, rules,
                                                limits(ctx._principal.account)});
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("return", "true");
        aws_ec2::item_list(w, "securityGroupRuleSet", rules,
                           [&](auto& x, const security_group_rule& rule) {
                               write_rule(x, ctx._principal.account, *group, rule);
                           });
        return w.str();
    }

    auto revoke(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto direction = direction_of(ctx);
        auto group = group_of(ctx, p);
        if (!group) {
            return group.err();
        }
        auto by_id = vpc_detail::id_list(p, "SecurityGroupRuleId", id_kind::security_group_rule);
        if (!by_id) {
            return by_id.err();
        }
        auto rules = rules_of(ctx, p, direction);
        if (!rules) {
            return rules.err();
        }
        if (!by_id->empty() && !rules->empty()) {
            return aws_ec2::make_error(
                aws_ec2::codes::invalid_parameter_combination,
                "IpPermissions and SecurityGroupRuleIds cannot be given together.");
        }
        auto r =
            submit(revoke_rules_command{ctx._principal.account, *group, direction, *rules, *by_id});
        if (!r) {
            return r.err();
        }
        return std::string("<return>true</return><unknownIpPermissionSet/>");
    }

    auto modify(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto group = vpc_detail::required_id(p, "GroupId", id_kind::security_group);
        if (!group) {
            return group.err();
        }
        auto entries = p.structs("SecurityGroupRule");
        if (!entries) {
            return entries.err();
        }
        if (entries->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter SecurityGroupRule");
        }
        std::vector<security_group_rule> rules;
        for (const auto& e : *entries) {
            auto id =
                vpc_detail::required_id(e, "SecurityGroupRuleId", id_kind::security_group_rule);
            if (!id) {
                return id.err();
            }
            const auto body = e.sub("SecurityGroupRule");
            security_group_rule r;
            r._id = *id;
            auto proto = vpc_detail::required(body, "IpProtocol");
            if (!proto) {
                return proto.err();
            }
            if (auto err = parse_protocol(*proto, r)) {
                return *err;
            }
            r._description = std::string(body.get("Description").value_or(""));
            if (body.has("PrefixListId")) {
                return sg_detail::unsupported("Prefix lists are not supported.");
            }
            const int peers = (body.has("CidrIpv4") ? 1 : 0) + (body.has("CidrIpv6") ? 1 : 0) +
                              (body.has("ReferencedGroupId") ? 1 : 0);
            if (peers != 1) {
                return sg_detail::invalid(
                    "Each rule needs exactly one of CidrIpv4, CidrIpv6 and ReferencedGroupId.");
            }
            std::optional<aws_ec2::error> peer_error;
            if (const auto c4 = body.get("CidrIpv4")) {
                peer_error = sg_detail::cidr4_peer(*c4, r);
            } else if (const auto c6 = body.get("CidrIpv6")) {
                peer_error = sg_detail::cidr6_peer(*c6, r);
            } else {
                auto ref =
                    vpc_detail::required_id(body, "ReferencedGroupId", id_kind::security_group);
                if (!ref) {
                    return ref.err();
                }
                r._family = k_peer_group;
                r._peer_group = *ref;
            }
            if (peer_error) {
                return *peer_error;
            }
            auto from = sg_detail::port_of(body, "FromPort");
            auto to = sg_detail::port_of(body, "ToPort");
            if (!from) {
                return from.err();
            }
            if (!to) {
                return to.err();
            }
            if (auto err = normalise_rule(r, *from, *to)) {
                return *err;
            }
            rules.push_back(std::move(r));
        }
        auto r = submit(modify_rules_command{ctx._principal.account, *group, rules});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto describe_as(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto direction = direction_of(ctx);
        auto group = group_of(ctx, p);
        if (!group) {
            return group.err();
        }
        auto parsed = rules_of(ctx, p, direction);
        if (!parsed) {
            return parsed.err();
        }
        auto rules = std::move(parsed).value();
        auto by_id = p.structs("SecurityGroupRuleDescription");
        if (!by_id) {
            return by_id.err();
        }
        for (const auto& d : *by_id) {
            auto id =
                vpc_detail::required_id(d, "SecurityGroupRuleId", id_kind::security_group_rule);
            if (!id) {
                return id.err();
            }
            security_group_rule r;
            r._id = *id;
            r._description = std::string(d.get("Description").value_or(""));
            rules.push_back(std::move(r));
        }
        if (rules.empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter ipPermissions");
        }
        for (const auto& r : rules) {
            if (r._description.size() > k_max_group_description ||
                !sg_detail::valid_text(r._description)) {
                return sg_detail::invalid("The rule description is invalid.");
            }
        }
        auto r =
            submit(rule_descriptions_command{ctx._principal.account, *group, direction, rules});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto modify_interface(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto& account = ctx._principal.account;
        const auto nic =
            *vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
        auto groups = *vpc_detail::id_list(p, "SecurityGroupId", id_kind::security_group);
        auto tracking = *tracking_of(p, "ConnectionTrackingSpecification");
        const auto check = *p.boolean("SourceDestCheck.Value");
        const auto description = p.get("Description.Value");
        const bool any = !groups.empty() || tracking || check || description;
        if (!any) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain an attribute to modify.");
        }
        if (check || description) {
            modify_interface_command c;
            c._account = account;
            c._interface_id = nic;
            c._source_dest_check = check;
            if (description) {
                c._description = std::string(*description);
            }
            auto r = submit(c);
            if (!r) {
                return r.err();
            }
        }
        if (!groups.empty() || tracking) {
            set_interface_groups_command c;
            c._account = account;
            c._interface_id = nic;
            if (!groups.empty()) {
                c._groups = std::move(groups);
            }
            c._tracking = tracking;
            c._limits = limits(account);
            auto r = submit(c);
            if (!r) {
                return r.err();
            }
        }
        return std::string(aws_ec2::return_true);
    }

    // ---- describes ------------------------------------------------------------------------

    auto write_rule(aws_query::xml_writer& w, std::string_view account, std::uint64_t group,
                    const security_group_rule& r) const -> void {
        w.element("securityGroupRuleId", render_id(id_kind::security_group_rule, r._id))
            .element("groupId", render_id(id_kind::security_group, group))
            .element("groupOwnerId", account)
            .boolean("isEgress", r._direction == rule_direction::egress)
            .element("ipProtocol", protocol_name(r))
            .element("fromPort", std::to_string(r._from))
            .element("toPort", std::to_string(r._to));
        if (r._family == k_peer_group) {
            w.open("referencedGroupInfo")
                .element("groupId", render_id(id_kind::security_group, r._peer_group))
                .element("userId", account)
                .close();
        } else {
            w.element(r._family == 4 ? "cidrIpv4" : "cidrIpv6", sg_detail::cidr_text(r));
        }
        if (!r._description.empty()) {
            w.element("description", r._description);
        }
        w.raw("<tagSet/>");
        w.element("securityGroupRuleArn",
                  resource_arn("security-group-rule", "aws", _region._name, account,
                               render_id(id_kind::security_group_rule, r._id))
                      .value_or(std::string()));
    }

    /// One direction's rules as EC2's `IpPermissions`: one entry per
    /// protocol and port range, its peers grouped by kind.
    static auto write_permissions(aws_query::xml_writer& w, std::string_view tag,
                                  const security_group_record& g, rule_direction d) -> void {
        std::vector<std::vector<const security_group_rule*>> perms;
        for (const auto& r : g._rules) {
            if (r._direction != d) {
                continue;
            }
            if (perms.empty() || sg_detail::shape(*perms.back().front()) != sg_detail::shape(r)) {
                perms.emplace_back();
            }
            perms.back().push_back(&r);
        }
        aws_ec2::item_list(w, tag, perms, [&](auto& x, const auto& rules) {
            const auto& first = *rules.front();
            x.element("ipProtocol", protocol_name(first));
            if (!first._all_protocols &&
                (first._from != -1 || first._to != -1 || first._protocol == k_protocol_icmp ||
                 first._protocol == k_protocol_icmpv6)) {
                x.element("fromPort", std::to_string(first._from))
                    .element("toPort", std::to_string(first._to));
            }
            const auto list = [&](std::string_view name, auto keep, auto body) {
                std::vector<const security_group_rule*> v;
                std::ranges::copy_if(rules, std::back_inserter(v), keep);
                aws_ec2::item_list(x, name, v, [&](auto& y, const security_group_rule* r) {
                    body(y, *r);
                    if (!r->_description.empty()) {
                        y.element("description", r->_description);
                    }
                });
            };
            list(
                "groups", [](const auto* r) { return r->_family == k_peer_group; },
                [&](auto& y, const security_group_rule& r) {
                    y.element("userId", g._account)
                        .element("groupId", render_id(id_kind::security_group, r._peer_group));
                });
            list(
                "ipRanges", [](const auto* r) { return r->_family == 4; },
                [](auto& y, const security_group_rule& r) {
                    y.element("cidrIp", sg_detail::cidr_text(r));
                });
            list(
                "ipv6Ranges", [](const auto* r) { return r->_family == 6; },
                [](auto& y, const security_group_rule& r) {
                    y.element("cidrIpv6", sg_detail::cidr_text(r));
                });
            x.raw("<prefixListIds/>");
        });
    }

    auto write_group(aws_query::xml_writer& w, const call_context& ctx,
                     const security_group_record& g) const -> void {
        w.element("ownerId", g._account)
            .element("groupId", render_id(id_kind::security_group, g._id))
            .element("groupName", g._name)
            .element("groupDescription", g._description)
            .element("vpcId", render_id(id_kind::vpc, g._vpc_id));
        write_permissions(w, "ipPermissions", g, rule_direction::ingress);
        write_permissions(w, "ipPermissionsEgress", g, rule_direction::egress);
        aws_ec2::tag_set(w, g._tags);
        w.element("securityGroupArn",
                  ctx.arn("security-group", render_id(id_kind::security_group, g._id)));
    }

    /// One page of items, each keyed for paging.
    auto page_out(
        const call_context& ctx, const aws_ec2::params& p, std::int64_t max_hi,
        std::string_view set_name,
        const std::function<aws_ec2::result<std::vector<std::pair<std::string, std::string>>>(
            const network_state_machine&)>& items) const -> result_xml {
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, max_hi);
        if (!req) {
            return req.err();
        }
        return read_state([&](const network_state_machine& sm) -> result_xml {
            auto all = items(sm);
            if (!all) {
                return all.err();
            }
            const auto pg = paginate(*all, *req, *_sealer, context);
            std::string out = "<" + std::string(set_name) + ">";
            for (const auto& x : pg._items) {
                out += x;
            }
            out += "</" + std::string(set_name) + ">" + next_token_xml(pg._next_token);
            return out;
        });
    }

    auto describe_groups(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto& account = ctx._principal.account;
        (void)_default_vpc(account);  // first use makes the default VPC and its group
        const auto fs = filter_set::read(p, {"description",
                                             "egress.ip-permission.cidr",
                                             "egress.ip-permission.from-port",
                                             "egress.ip-permission.group-id",
                                             "egress.ip-permission.ipv6-cidr",
                                             "egress.ip-permission.protocol",
                                             "egress.ip-permission.to-port",
                                             "group-id",
                                             "group-name",
                                             "ip-permission.cidr",
                                             "ip-permission.from-port",
                                             "ip-permission.group-id",
                                             "ip-permission.ipv6-cidr",
                                             "ip-permission.protocol",
                                             "ip-permission.to-port",
                                             "owner-id",
                                             "tag:",
                                             "tag-key",
                                             "tag-value",
                                             "vpc-id"});
        if (!fs) {
            return fs.err();
        }
        auto wanted = vpc_detail::id_list(p, "GroupId", id_kind::security_group);
        if (!wanted) {
            return wanted.err();
        }
        auto names = p.list("GroupName");
        if (!names) {
            return names.err();
        }
        std::uint64_t default_vpc_id = 0;
        if (!names->empty()) {
            auto d = default_vpc(ctx);
            if (!d) {
                return d.err();
            }
            default_vpc_id = *d;
        }
        if (p.has("MaxResults") && (!wanted->empty() || !names->empty())) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "MaxResults cannot be given with group IDs or names.");
        }
        const auto fields = [](const security_group_record& g,
                               std::string_view n) -> std::vector<std::string> {
            if (n == "group-id") {
                return {render_id(id_kind::security_group, g._id)};
            }
            if (n == "group-name") {
                return {g._name};
            }
            if (n == "description") {
                return {g._description};
            }
            if (n == "owner-id") {
                return {g._account};
            }
            if (n == "vpc-id") {
                return {render_id(id_kind::vpc, g._vpc_id)};
            }
            const bool egress = n.starts_with("egress.");
            const auto field = n.substr(n.find("ip-permission.") + 14);
            std::vector<std::string> out;
            for (const auto& r : g._rules) {
                if ((r._direction == rule_direction::egress) != egress) {
                    continue;
                }
                if (field == "protocol") {
                    out.push_back(protocol_name(r));
                } else if (field == "from-port") {
                    out.push_back(std::to_string(r._from));
                } else if (field == "to-port") {
                    out.push_back(std::to_string(r._to));
                } else if ((field == "cidr" && r._family == 4) ||
                           (field == "ipv6-cidr" && r._family == 6)) {
                    out.push_back(sg_detail::cidr_text(r));
                } else if (field == "group-id" && r._family == k_peer_group) {
                    out.push_back(render_id(id_kind::security_group, r._peer_group));
                }
            }
            return out;
        };
        return page_out(
            ctx, p, 1000, "securityGroupInfo",
            [&](const network_state_machine& sm)
                -> aws_ec2::result<std::vector<std::pair<std::string, std::string>>> {
                std::vector<std::pair<std::string, std::string>> items;
                std::set<std::uint64_t> found;
                std::set<std::string> found_names;
                for (const auto& [id, g] : sm.security_groups()) {
                    if (g._account != account) {
                        continue;
                    }
                    const bool by_id = std::ranges::find(*wanted, id) != wanted->end();
                    const bool by_name = g._vpc_id == default_vpc_id &&
                                         std::ranges::find(*names, g._name) != names->end();
                    if ((!wanted->empty() || !names->empty()) && !by_id && !by_name) {
                        continue;
                    }
                    if (by_id) {
                        found.insert(id);
                    }
                    if (by_name) {
                        found_names.insert(g._name);
                    }
                    if (!fs->matches([&](std::string_view n) { return fields(g, n); }, g._tags)) {
                        continue;
                    }
                    aws_query::xml_writer x;
                    x.open("item");
                    write_group(x, ctx, g);
                    x.close();
                    items.emplace_back(render_id(id_kind::security_group, id), x.str());
                }
                for (const auto id : *wanted) {
                    if (!found.contains(id)) {
                        return aws_ec2::make_error("InvalidGroup.NotFound",
                                                   "The security group '" +
                                                       render_id(id_kind::security_group, id) +
                                                       "' does not exist");
                    }
                }
                for (const auto& n : *names) {
                    if (!found_names.contains(n)) {
                        return aws_ec2::make_error(
                            "InvalidGroup.NotFound",
                            "The security group '" + n + "' does not exist in default VPC '" +
                                render_id(id_kind::vpc, default_vpc_id) + "'");
                    }
                }
                return items;
            });
    }

    auto describe_rules(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto& account = ctx._principal.account;
        (void)_default_vpc(account);
        const auto fs = filter_set::read(
            p, {"group-id", "security-group-rule-id", "tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        auto wanted = vpc_detail::id_list(p, "SecurityGroupRuleId", id_kind::security_group_rule);
        if (!wanted) {
            return wanted.err();
        }
        return page_out(
            ctx, p, 1000, "securityGroupRuleSet",
            [&](const network_state_machine& sm)
                -> aws_ec2::result<std::vector<std::pair<std::string, std::string>>> {
                std::vector<std::pair<std::string, std::string>> items;
                std::set<std::uint64_t> found;
                for (const auto& [gid, g] : sm.security_groups()) {
                    if (g._account != account) {
                        continue;
                    }
                    for (const auto& r : g._rules) {
                        if (!wanted->empty() &&
                            std::ranges::find(*wanted, r._id) == wanted->end()) {
                            continue;
                        }
                        found.insert(r._id);
                        const auto lookup = [&](std::string_view n) -> std::vector<std::string> {
                            if (n == "group-id") {
                                return {render_id(id_kind::security_group, gid)};
                            }
                            return {render_id(id_kind::security_group_rule, r._id)};
                        };
                        if (!fs->matches(lookup, tag_map{})) {
                            continue;
                        }
                        aws_query::xml_writer x;
                        x.open("item");
                        write_rule(x, account, gid, r);
                        x.close();
                        items.emplace_back(render_id(id_kind::security_group_rule, r._id), x.str());
                    }
                }
                for (const auto id : *wanted) {
                    if (!found.contains(id)) {
                        return aws_ec2::make_error("InvalidSecurityGroupRuleId.NotFound",
                                                   "The security group rule ID '" +
                                                       render_id(id_kind::security_group_rule, id) +
                                                       "' does not exist");
                    }
                }
                return items;
            });
    }
};

}  // namespace kythira::ec2
