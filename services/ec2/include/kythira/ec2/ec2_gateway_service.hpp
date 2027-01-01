// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_gateway_service.hpp
/// @brief The internet and egress-only gateway operations
///        (`.kiro/specs/ec2-compatible-api/` task 17a, Requirement 19.3).
///
/// `CreateInternetGateway`, `DeleteInternetGateway`, `AttachInternetGateway`,
/// `DetachInternetGateway`, `DescribeInternetGateways`,
/// `CreateEgressOnlyInternetGateway`, `DeleteEgressOnlyInternetGateway` and
/// `DescribeEgressOnlyInternetGateways`. The VPC service owns one and
/// registers it when its store hosts the region's edge group.
///
/// An internet gateway's record is regional (`ec2_edge_group.hpp`); its
/// attachment is in both groups, because the VPC's frames list it.
/// Attaching commits in the edge group first and then in the VPC's network
/// group, undoing the first if the second refuses; detaching runs the other
/// way, so a server never routes to a gateway the edge has dropped. A retry
/// after a lost answer finds the first half done (the same attachment is a
/// retried proposal in both groups) and finishes the second. An
/// egress-only gateway lives wholly in its VPC's network group.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_client_token.hpp>
#include <kythira/ec2/ec2_edge_group.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_network_store.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

struct gateway_config {
    /// Internet gateways an account may hold in a region (EC2's default 5).
    std::uint32_t _internet_gateways = 5;
    std::map<std::string, std::uint32_t, std::less<>> _accounts{};
    /// The region's public IPv4 pools (Requirement 19.1), as CIDRs. Without
    /// one, AllocateAddress answers AddressLimitExceeded.
    std::vector<std::string> _public_ipv4_pools{};
    /// Elastic IPs an account may hold in a region (EC2's default 5).
    std::uint32_t _addresses = 5;
    std::map<std::string, std::uint32_t, std::less<>> _address_accounts{};
    /// NAT gateways an account may run in one zone (EC2's default 5).
    std::uint32_t _nat_gateways = 5;
    std::map<std::string, std::uint32_t, std::less<>> _nat_accounts{};
    std::int64_t _token_retention_ms = 24LL * 60 * 60 * 1000;
};

class gateway_service {
public:
    gateway_service(network_store& store, edge_store& edge, std::string region,
                    std::shared_ptr<const aws_query::marker_sealer> sealer,
                    std::function<aws_ec2::result<std::uint64_t>(std::string_view)> default_vpc,
                    gateway_config config = {})
        : _store(store),
          _edge(edge),
          _region(std::move(region)),
          _sealer(std::move(sealer)),
          _default_vpc(std::move(default_vpc)),
          _config(std::move(config)) {
        for (const auto& text : _config._public_ipv4_pools) {
            if (const auto c = vpc_detail::parse_cidr4(text)) {
                _pools.push_back(*c);
            }
        }
    }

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
        using self = gateway_service;
        fe.on("CreateInternetGateway", bind(&self::prepare_create_igw, &self::create_igw));
        fe.on("DeleteInternetGateway", bind(&self::prepare_igw, &self::delete_igw));
        fe.on("AttachInternetGateway", bind(&self::prepare_igw_vpc, &self::attach_igw));
        fe.on("DetachInternetGateway", bind(&self::prepare_igw_vpc, &self::detach_igw));
        fe.on("DescribeInternetGateways", read(&self::describe_igws));
        fe.on("CreateEgressOnlyInternetGateway",
              bind(&self::prepare_create_eigw, &self::create_eigw));
        fe.on("DeleteEgressOnlyInternetGateway", bind(&self::prepare_eigw, &self::delete_eigw));
        fe.on("DescribeEgressOnlyInternetGateways", read(&self::describe_eigws));
        fe.on("AllocateAddress", bind(&self::prepare_allocate, &self::allocate));
        fe.on("ReleaseAddress", bind(&self::prepare_address, &self::release));
        fe.on("AssociateAddress", bind(&self::prepare_associate, &self::associate));
        fe.on("DisassociateAddress", bind(&self::prepare_disassociate, &self::disassociate));
        fe.on("DescribeAddresses", read(&self::describe_addresses));
        fe.on("CreateNatGateway", bind(&self::prepare_create_nat, &self::create_nat));
        fe.on("DeleteNatGateway", bind(&self::prepare_nat, &self::delete_nat));
        fe.on("DescribeNatGateways", read(&self::describe_nats));
    }

    /// Drops the public-address associations of a deleted interface.
    auto interface_deleted(std::string_view account, std::uint64_t interface_id) -> void {
        (void)edge(disassociate_address_command{std::string(account), 0, interface_id});
    }

    /// The public address associated with each private address of
    /// `interface_id`, for the interface describes.
    [[nodiscard]] auto public_addresses(std::uint64_t interface_id) const
        -> std::map<std::uint32_t, const address_record*> {
        std::map<std::uint32_t, const address_record*> out;
        _edge.read_edge([&](const edge_state_machine& sm) {
            for (const auto& [_, a] : sm.addresses()) {
                if (a._association && a._association->_interface_id == interface_id) {
                    out.emplace(a._association->_private_ip, &a);
                }
            }
        });
        return out;
    }

private:
    network_store& _store;
    edge_store& _edge;
    std::string _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
    std::vector<ipv4_cidr> _pools;
    std::function<aws_ec2::result<std::uint64_t>(std::string_view)> _default_vpc;
    gateway_config _config;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;
    using items_result = aws_ec2::result<std::vector<std::pair<std::string, std::string>>>;

    // ---- plumbing ------------------------------------------------------------------

    auto one_id(id_kind k) -> aws_ec2::result<std::uint64_t> {
        const auto r = _store.catalog(allocate_ids_command{k, 1});
        if (!r) {
            return vpc_detail::unavailable();
        }
        if (r->_status != catalog_status::ok) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of identifiers.");
        }
        return r->_first;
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

    auto edge(const edge_command& c) -> aws_ec2::result<edge_result> {
        auto r = _edge.edge(c);
        if (!r) {
            return vpc_detail::unavailable();
        }
        if (!r->ok()) {
            return r->error();
        }
        return std::move(*r);
    }

    template<class F> auto read_edge(F&& f) const {
        using R = decltype(f(std::declval<const edge_state_machine&>()));
        std::optional<R> out;
        _edge.read_edge([&](const edge_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    template<class F> auto read_network(F&& f) const {
        using R = decltype(f(std::declval<const network_state_machine&>()));
        std::optional<R> out;
        _store.read([&](const network_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    auto ensure_default(const call_context& ctx) -> std::optional<aws_ec2::error> {
        auto r = _default_vpc(ctx._principal.account);
        if (!r) {
            return r.err();
        }
        return std::nullopt;
    }

    [[nodiscard]] auto igw_limit(std::string_view account) const -> std::uint32_t {
        const auto it = _config._accounts.find(account);
        return it == _config._accounts.end() ? _config._internet_gateways : it->second;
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

    [[nodiscard]] auto igw_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_edge([&](const edge_state_machine& sm) {
            const auto* g = sm.find_internet_gateway(id, account);
            return g == nullptr ? tag_map{} : g->_tags;
        });
    }

    [[nodiscard]] auto eigw_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_network([&](const network_state_machine& sm) {
            const auto* g = sm.find_egress_gateway(id);
            return g == nullptr || g->_account != account ? tag_map{} : g->_tags;
        });
    }

    [[nodiscard]] auto vpc_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_network([&](const network_state_machine& sm) {
            const auto* v = sm.find_vpc(id);
            return v == nullptr || v->_account != account ? tag_map{} : v->_tags;
        });
    }

    [[nodiscard]] static auto igw_not_found(std::uint64_t id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidInternetGatewayID.NotFound",
                                   "The internetGateway ID '" +
                                       render_id(id_kind::internet_gateway, id) +
                                       "' does not exist");
    }

    // ---- prepare -------------------------------------------------------------------

    auto prepare_create_igw(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto tags = create_tags_of(p, "internet-gateway");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("internet-gateway", "*");
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "internet-gateway", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_igw(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "InternetGatewayId", id_kind::internet_gateway);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "internet-gateway", render_id(id_kind::internet_gateway, *id),
                 igw_tags(*id, ctx._principal.account));
        return plan;
    }

    auto prepare_igw_vpc(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto plan = prepare_igw(ctx, p);
        if (!plan) {
            return plan;
        }
        auto vpc = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        if (!vpc) {
            return vpc.err();
        }
        auto out = *plan;
        check_on(out, "vpc", render_id(id_kind::vpc, *vpc), vpc_tags(*vpc, ctx._principal.account));
        return out;
    }

    auto prepare_create_eigw(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto vpc = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        if (!vpc) {
            return vpc.err();
        }
        if (const auto t = p.get("ClientToken")) {
            if (auto e = vpc_detail::check_client_token(*t)) {
                return *e;
            }
        }
        auto tags = create_tags_of(p, "egress-only-internet-gateway");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("egress-only-internet-gateway", "*");
        check_on(plan, "vpc", render_id(id_kind::vpc, *vpc),
                 vpc_tags(*vpc, ctx._principal.account));
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "egress-only-internet-gateway", "*",
                               to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_eigw(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "EgressOnlyInternetGatewayId",
                                          id_kind::egress_only_internet_gateway);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "egress-only-internet-gateway",
                 render_id(id_kind::egress_only_internet_gateway, *id),
                 eigw_tags(*id, ctx._principal.account));
        return plan;
    }

    // ---- internet gateways -------------------------------------------------------------

    static auto write_igw(aws_query::xml_writer& w, const internet_gateway_record& g) -> void {
        w.open("attachmentSet");
        if (g._vpc_id != 0) {
            w.open("item")
                .element("vpcId", render_id(id_kind::vpc, g._vpc_id))
                .element("state", "available")
                .close();
        }
        w.close();
        w.element("internetGatewayId", render_id(id_kind::internet_gateway, g._id))
            .element("ownerId", g._account);
        aws_ec2::tag_set(w, g._tags);
    }

    auto create_igw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto id = one_id(id_kind::internet_gateway);
        if (!id) {
            return id.err();
        }
        create_internet_gateway_command c;
        c._account = ctx._principal.account;
        c._gateway_id = *id;
        c._tags = *create_tags_of(p, "internet-gateway");
        c._limit = igw_limit(c._account);
        if (auto r = edge(c); !r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.open("internetGateway");
        write_igw(w, internet_gateway_record{c._gateway_id, c._account, 0, c._tags});
        w.close();
        return w.str();
    }

    auto delete_igw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "InternetGatewayId", id_kind::internet_gateway);
        if (auto r = edge(delete_internet_gateway_command{ctx._principal.account, id}); !r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto attach_igw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto id = *vpc_detail::required_id(p, "InternetGatewayId", id_kind::internet_gateway);
        const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        const bool vpc_exists = read_network([&](const network_state_machine& sm) {
            const auto* v = sm.find_vpc(vpc);
            return v != nullptr && v->_account == account;
        });
        if (!vpc_exists) {
            return aws_ec2::make_error(
                "InvalidVpcID.NotFound",
                "The vpc ID '" + render_id(id_kind::vpc, vpc) + "' does not exist");
        }
        if (auto r = edge(attach_gateway_to_vpc_command{account, id, vpc}); !r) {
            return r.err();
        }
        auto r = submit(attach_internet_gateway_command{account, vpc, id});
        if (!r) {
            // The VPC refused (gone meanwhile): undo the edge half so the
            // gateway is free again.
            (void)_edge.edge(detach_gateway_from_vpc_command{account, id, vpc});
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto detach_igw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto id = *vpc_detail::required_id(p, "InternetGatewayId", id_kind::internet_gateway);
        const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        const auto attached = read_edge([&](const edge_state_machine& sm) -> std::optional<bool> {
            const auto* g = sm.find_internet_gateway(id, account);
            if (g == nullptr) {
                return std::nullopt;
            }
            return g->_vpc_id == vpc;
        });
        if (!attached) {
            return igw_not_found(id);
        }
        if (!*attached) {
            return aws_ec2::make_error("Gateway.NotAttached",
                                       "resource " + render_id(id_kind::internet_gateway, id) +
                                           " is not attached to network " +
                                           render_id(id_kind::vpc, vpc));
        }
        // The VPC first: its routes go blackhole before the edge stops
        // routing for the gateway. A VPC that already let go (a retry after
        // a lost answer) answers Gateway.NotAttached, and the edge half
        // still runs.
        const bool held = read_network([&](const network_state_machine& sm) {
            const auto* v = sm.find_vpc(vpc);
            return v != nullptr && v->_internet_gateway_id == id;
        });
        // Not while the VPC has public addresses (Requirement 19.3): asked
        // of the edge before the VPC lets go. Should one be associated in
        // between, the edge refuses and the VPC takes the gateway back.
        const bool mapped = read_edge([&](const edge_state_machine& sm) {
            return std::ranges::any_of(sm.addresses(), [&](const auto& kv) {
                return kv.second._association && kv.second._association->_vpc_id == vpc;
            });
        });
        if (mapped) {
            return aws_ec2::make_error("DependencyViolation",
                                       "Network " + render_id(id_kind::vpc, vpc) +
                                           " has some mapped public address(es). Please unmap "
                                           "those public address(es) before detaching the "
                                           "gateway.");
        }
        if (held) {
            if (auto r = submit(detach_internet_gateway_command{account, vpc, id}); !r) {
                return r.err();
            }
        }
        if (auto r = edge(detach_gateway_from_vpc_command{account, id, vpc}); !r) {
            if (held) {
                (void)_store.submit(attach_internet_gateway_command{account, vpc, id});
            }
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    /// One page of items from a read of both groups.
    auto page_out(const call_context& ctx, const aws_ec2::params& p, std::int64_t max_hi,
                  std::string_view set_name, const std::function<items_result()>& items) const
        -> result_xml {
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, max_hi);
        if (!req) {
            return req.err();
        }
        auto all = items();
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
    }

    auto describe_igws(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto fs =
            filter_set::read(p, {"attachment.state", "attachment.vpc-id", "internet-gateway-id",
                                 "owner-id", "tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        auto wanted = vpc_detail::id_list(p, "InternetGatewayId", id_kind::internet_gateway);
        if (!wanted) {
            return wanted.err();
        }
        if (p.has("MaxResults") && !wanted->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "MaxResults cannot be given with gateway IDs.");
        }
        return page_out(ctx, p, 1000, "internetGatewaySet", [&]() -> items_result {
            return read_edge([&](const edge_state_machine& sm) -> items_result {
                std::vector<std::pair<std::string, std::string>> items;
                for (const auto id : *wanted) {
                    if (sm.find_internet_gateway(id, account) == nullptr) {
                        return igw_not_found(id);
                    }
                }
                for (const auto& [id, g] : sm.internet_gateways()) {
                    if (g._account != account ||
                        (!wanted->empty() && std::ranges::find(*wanted, id) == wanted->end())) {
                        continue;
                    }
                    const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                        if (n == "internet-gateway-id") {
                            return {render_id(id_kind::internet_gateway, id)};
                        }
                        if (n == "owner-id") {
                            return {g._account};
                        }
                        if (g._vpc_id == 0) {
                            return {};
                        }
                        if (n == "attachment.vpc-id") {
                            return {render_id(id_kind::vpc, g._vpc_id)};
                        }
                        return {"available"};  // attachment.state
                    };
                    if (!fs->matches(fields, g._tags)) {
                        continue;
                    }
                    aws_query::xml_writer x;
                    x.open("item");
                    write_igw(x, g);
                    x.close();
                    items.emplace_back(render_id(id_kind::internet_gateway, id), x.str());
                }
                return items;
            });
        });
    }

    // ---- Elastic IPs ---------------------------------------------------------------------

    [[nodiscard]] auto address_limit(std::string_view account) const -> std::uint32_t {
        const auto it = _config._address_accounts.find(account);
        return it == _config._address_accounts.end() ? _config._addresses : it->second;
    }

    [[nodiscard]] auto address_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_edge([&](const edge_state_machine& sm) {
            const auto* a = sm.find_address(id, account);
            return a == nullptr ? tag_map{} : a->_tags;
        });
    }

    [[nodiscard]] static auto address_not_found(std::uint64_t id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidAllocationID.NotFound",
                                   "The allocation ID '" +
                                       render_id(id_kind::address_allocation, id) +
                                       "' does not exist");
    }

    auto prepare_allocate(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        if (const auto d = p.get("Domain"); d && *d != "vpc") {
            return vpc_detail::unsupported("Only Elastic IP addresses of domain vpc exist here.");
        }
        for (const auto* name : {"CustomerOwnedIpv4Pool", "IpamPoolId"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) + " is not supported.");
            }
        }
        if (const auto pool = p.get("PublicIpv4Pool"); pool && *pool != "amazon") {
            return vpc_detail::unsupported("Only the region's own pool (amazon) is supported.");
        }
        if (const auto g = p.get("NetworkBorderGroup"); g && *g != _region) {
            return vpc_detail::invalid("The network border group " + std::string(*g) +
                                       " is not in this region.");
        }
        if (const auto a = p.get("Address"); a && !vpc_detail::parse4(*a)) {
            return aws_ec2::make_error("InvalidAddress.Malformed",
                                       "The address " + std::string(*a) + " is malformed.");
        }
        auto tags = create_tags_of(p, "elastic-ip");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("elastic-ip", "*");
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "elastic-ip", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_address(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        if (!p.has("AllocationId")) {
            if (p.has("PublicIp")) {
                return vpc_detail::unsupported(
                    "EC2-Classic addresses do not exist; name the AllocationId.");
            }
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter AllocationId");
        }
        auto id = vpc_detail::required_id(p, "AllocationId", id_kind::address_allocation);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "elastic-ip", render_id(id_kind::address_allocation, *id),
                 address_tags(*id, ctx._principal.account));
        return plan;
    }

    auto prepare_associate(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto plan = prepare_address(ctx, p);
        if (!plan) {
            return plan;
        }
        const auto nic = p.get("NetworkInterfaceId");
        const auto inst = p.get("InstanceId");
        if (nic.has_value() == inst.has_value()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Exactly one of NetworkInterfaceId and InstanceId must "
                                       "be given.");
        }
        auto out = *plan;
        if (nic) {
            auto id = vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
            if (!id) {
                return id.err();
            }
            out.on("network-interface", render_id(id_kind::network_interface, *id));
        } else {
            auto id = vpc_detail::required_id(p, "InstanceId", id_kind::instance);
            if (!id) {
                return id.err();
            }
            out.on("instance", render_id(id_kind::instance, *id));
        }
        if (const auto a = p.get("PrivateIpAddress"); a && !vpc_detail::parse4(*a)) {
            return vpc_detail::invalid("The private address " + std::string(*a) + " is malformed.");
        }
        if (auto b = p.boolean("AllowReassociation"); !b) {
            return b.err();
        }
        return out;
    }

    auto prepare_disassociate(call_context&, const aws_ec2::params& p) -> plan_result {
        if (!p.has("AssociationId")) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter AssociationId");
        }
        auto id = vpc_detail::required_id(p, "AssociationId", id_kind::address_association);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        plan.on("elastic-ip", "*");
        return plan;
    }

    auto allocate(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto id = one_id(id_kind::address_allocation);
        if (!id) {
            return id.err();
        }
        allocate_address_command c;
        c._account = ctx._principal.account;
        c._allocation_id = *id;
        c._pools = _pools;
        if (const auto a = p.get("Address")) {
            c._address = *vpc_detail::parse4(*a);
        }
        c._tags = *create_tags_of(p, "elastic-ip");
        c._limit = address_limit(c._account);
        auto r = edge(c);
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("publicIp", vpc_detail::text4(r->_public_ip))
            .element("allocationId", render_id(id_kind::address_allocation, *id))
            .element("domain", "vpc")
            .element("publicIpv4Pool", "amazon")
            .element("networkBorderGroup", _region);
        aws_ec2::tag_set(w, c._tags);
        return w.str();
    }

    auto release(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "AllocationId", id_kind::address_allocation);
        if (auto r = edge(release_address_command{ctx._principal.account, id}); !r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto associate(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto id = *vpc_detail::required_id(p, "AllocationId", id_kind::address_allocation);
        const auto allow = p.boolean("AllowReassociation")->value_or(false);
        std::optional<std::uint32_t> wanted_ip;
        if (const auto a = p.get("PrivateIpAddress")) {
            wanted_ip = vpc_detail::parse4(*a);
        }
        // The interface as the VPC's network group holds it now.
        address_association assoc;
        std::optional<aws_ec2::error> problem;
        if (p.has("NetworkInterfaceId")) {
            const auto nic =
                *vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
            _store.read([&](const network_state_machine& sm) {
                const auto* i = sm.find_interface(nic);
                if (i == nullptr || i->_account != account) {
                    problem = aws_ec2::make_error("InvalidNetworkInterfaceID.NotFound",
                                                  "The networkInterface ID '" +
                                                      render_id(id_kind::network_interface, nic) +
                                                      "' does not exist");
                    return;
                }
                assoc._interface_id = i->_id;
                assoc._vpc_id = i->_vpc_id;
                assoc._private_ip = i->_ipv4.front();
                assoc._instance_id = i->_attachment ? i->_attachment->_instance_id : 0;
                if (wanted_ip) {
                    if (std::ranges::find(i->_ipv4, *wanted_ip) == i->_ipv4.end()) {
                        problem = vpc_detail::invalid(
                            "The private address is not on the network interface.");
                    }
                    assoc._private_ip = *wanted_ip;
                }
            });
        } else {
            const auto instance = *vpc_detail::required_id(p, "InstanceId", id_kind::instance);
            _store.read([&](const network_state_machine& sm) {
                for (const auto& [_, i] : sm.interfaces()) {
                    if (i._account == account && i._attachment &&
                        i._attachment->_instance_id == instance &&
                        i._attachment->_device_index == 0) {
                        assoc._interface_id = i._id;
                        assoc._vpc_id = i._vpc_id;
                        assoc._private_ip = wanted_ip.value_or(i._ipv4.front());
                        assoc._instance_id = instance;
                    }
                }
            });
            if (assoc._interface_id == 0) {
                problem = aws_ec2::make_error("InvalidInstanceID.NotFound",
                                              "The instance ID '" +
                                                  render_id(id_kind::instance, instance) +
                                                  "' does not exist");
            }
        }
        if (problem) {
            return *problem;
        }
        auto aid = one_id(id_kind::address_association);
        if (!aid) {
            return aid.err();
        }
        assoc._id = *aid;
        if (auto r = edge(associate_address_command{account, id, assoc, allow}); !r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("return", "true")
            .element("associationId", render_id(id_kind::address_association, *aid));
        return w.str();
    }

    auto disassociate(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "AssociationId", id_kind::address_association);
        if (auto r = edge(disassociate_address_command{ctx._principal.account, id, 0}); !r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto describe_addresses(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto fs = filter_set::read(
            p, {"allocation-id", "association-id", "domain", "instance-id", "network-border-group",
                "network-interface-id", "network-interface-owner-id", "private-ip-address",
                "public-ip", "tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        auto ids = vpc_detail::id_list(p, "AllocationId", id_kind::address_allocation);
        if (!ids) {
            return ids.err();
        }
        auto ips = p.list("PublicIp");
        if (!ips) {
            return ips.err();
        }
        return read_edge([&](const edge_state_machine& sm) -> result_xml {
            for (const auto id : *ids) {
                if (sm.find_address(id, account) == nullptr) {
                    return address_not_found(id);
                }
            }
            for (const auto& ip : *ips) {
                const auto a = vpc_detail::parse4(ip);
                const bool mine =
                    a && std::ranges::any_of(sm.addresses(), [&](const auto& kv) {
                        return kv.second._account == account && kv.second._public_ip == *a;
                    });
                if (!mine) {
                    return aws_ec2::make_error("InvalidAddress.NotFound",
                                               "Address '" + ip + "' not found.");
                }
            }
            aws_query::xml_writer w;
            w.open("addressesSet");
            for (const auto& [id, a] : sm.addresses()) {
                if (a._account != account) {
                    continue;
                }
                const bool named =
                    std::ranges::find(*ids, id) != ids->end() ||
                    std::ranges::find(*ips, vpc_detail::text4(a._public_ip)) != ips->end();
                if ((!ids->empty() || !ips->empty()) && !named) {
                    continue;
                }
                const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                    if (n == "allocation-id") {
                        return {render_id(id_kind::address_allocation, id)};
                    }
                    if (n == "domain") {
                        return {"vpc"};
                    }
                    if (n == "network-border-group") {
                        return {_region};
                    }
                    if (n == "public-ip") {
                        return {vpc_detail::text4(a._public_ip)};
                    }
                    if (!a._association) {
                        return {};
                    }
                    const auto& s = *a._association;
                    if (n == "association-id") {
                        return {render_id(id_kind::address_association, s._id)};
                    }
                    if (n == "instance-id") {
                        return s._instance_id == 0
                                   ? std::vector<std::string>{}
                                   : std::vector{render_id(id_kind::instance, s._instance_id)};
                    }
                    if (n == "network-interface-id") {
                        return {render_id(id_kind::network_interface, s._interface_id)};
                    }
                    if (n == "network-interface-owner-id") {
                        return {a._account};
                    }
                    return {vpc_detail::text4(s._private_ip)};  // private-ip-address
                };
                if (!fs->matches(fields, a._tags)) {
                    continue;
                }
                w.open("item")
                    .element("publicIp", vpc_detail::text4(a._public_ip))
                    .element("allocationId", render_id(id_kind::address_allocation, id))
                    .element("domain", "vpc");
                if (a._association) {
                    const auto& s = *a._association;
                    w.element("associationId", render_id(id_kind::address_association, s._id));
                    if (s._instance_id != 0) {
                        w.element("instanceId", render_id(id_kind::instance, s._instance_id));
                    }
                    w.element("networkInterfaceId",
                              render_id(id_kind::network_interface, s._interface_id))
                        .element("networkInterfaceOwnerId", a._account)
                        .element("privateIpAddress", vpc_detail::text4(s._private_ip));
                }
                aws_ec2::tag_set(w, a._tags);
                w.element("publicIpv4Pool", "amazon").element("networkBorderGroup", _region);
                w.close();
            }
            w.close();
            return w.str();
        });
    }

    // ---- NAT gateways ----------------------------------------------------------------------

    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    [[nodiscard]] auto nat_limit(std::string_view account) const -> std::uint32_t {
        const auto it = _config._nat_accounts.find(account);
        return it == _config._nat_accounts.end() ? _config._nat_gateways : it->second;
    }

    [[nodiscard]] static auto nat_not_found(std::uint64_t id) -> aws_ec2::error {
        return aws_ec2::make_error(
            "NatGatewayNotFound",
            "The NAT gateway '" + render_id(id_kind::nat_gateway, id) + "' does not exist");
    }

    [[nodiscard]] auto nat_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_edge([&](const edge_state_machine& sm) {
            const auto* n = sm.find_nat_gateway(id, account);
            return n == nullptr ? tag_map{} : n->_tags;
        });
    }

    auto prepare_create_nat(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        if (const auto t = p.get("ConnectivityType"); t && *t != "public") {
            return vpc_detail::unsupported("Private NAT gateways are not supported.");
        }
        for (const auto* name : {"SecondaryAllocationId.1", "SecondaryPrivateIpAddress.1",
                                 "SecondaryPrivateIpAddressCount", "AvailabilityMode", "VpcId"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) + " is not supported.");
            }
        }
        auto subnet = vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        if (!subnet) {
            return subnet.err();
        }
        if (!p.has("AllocationId")) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "A public NAT gateway needs an AllocationId.");
        }
        auto alloc = vpc_detail::required_id(p, "AllocationId", id_kind::address_allocation);
        if (!alloc) {
            return alloc.err();
        }
        if (const auto a = p.get("PrivateIpAddress"); a && !vpc_detail::parse4(*a)) {
            return vpc_detail::invalid("The private address " + std::string(*a) + " is malformed.");
        }
        if (const auto t = p.get("ClientToken")) {
            if (auto e = vpc_detail::check_client_token(*t)) {
                return *e;
            }
        }
        auto tags = create_tags_of(p, "natgateway");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("natgateway", "*");
        check_on(plan, "elastic-ip", render_id(id_kind::address_allocation, *alloc),
                 address_tags(*alloc, ctx._principal.account));
        plan.on("subnet", render_id(id_kind::subnet, *subnet));
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "natgateway", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_nat(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "NatGatewayId", id_kind::nat_gateway);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "natgateway", render_id(id_kind::nat_gateway, *id),
                 nat_tags(*id, ctx._principal.account));
        return plan;
    }

    auto write_nat(aws_query::xml_writer& w, const nat_gateway_record& n) const -> void {
        w.element("createTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                    std::chrono::milliseconds(n._created_ms))));
        if (n._state == nat_state::deleted) {
            w.element("deleteTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                        std::chrono::milliseconds(n._deleted_ms))));
        }
        if (!n._failure_code.empty()) {
            w.element("failureCode", n._failure_code).element("failureMessage", n._failure_message);
        }
        w.open("natGatewayAddressSet")
            .open("item")
            .element("allocationId", render_id(id_kind::address_allocation, n._allocation_id));
        if (n._state != nat_state::failed) {
            w.element("networkInterfaceId", render_id(id_kind::network_interface, n._interface_id))
                .element("privateIp", vpc_detail::text4(n._private_ip))
                .element("publicIp", vpc_detail::text4(n._public_ip))
                .element("associationId",
                         render_id(id_kind::address_association, n._association_id));
        }
        w.boolean("isPrimary", true)
            .element("status", n._state == nat_state::failed ? "failed" : "succeeded")
            .close()
            .close();
        w.element("natGatewayId", render_id(id_kind::nat_gateway, n._id))
            .element("state", nat_state_name(n._state))
            .element("subnetId", render_id(id_kind::subnet, n._subnet_id))
            .element("vpcId", render_id(id_kind::vpc, n._vpc_id))
            .element("connectivityType", "public");
        aws_ec2::tag_set(w, n._tags);
    }

    /// CreateNatGateway: the interface in the VPC first, then the regional
    /// record with the address. Should the edge refuse (the address gone
    /// or in use, the zone's quota) or find no internet gateway (the
    /// record goes `failed`, as EC2 shows it), the interface is deleted
    /// again.
    auto create_nat(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        return run_once(_store, ctx, p, _config._token_retention_ms, [&]() -> result_xml {
            const auto& account = ctx._principal.account;
            const auto subnet = *vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
            const auto alloc =
                *vpc_detail::required_id(p, "AllocationId", id_kind::address_allocation);
            // Its zone and VPC, and that the address is free, asked first so
            // a plain refusal makes no interface.
            const auto zone = read_network([&](const network_state_machine& sm) {
                const auto* s = sm.find_subnet(subnet);
                return s == nullptr || s->_account != account ? std::string{} : s->_zone;
            });
            if (zone.empty()) {
                return aws_ec2::make_error(
                    "InvalidSubnetID.NotFound",
                    "The subnet ID '" + render_id(id_kind::subnet, subnet) + "' does not exist");
            }
            const auto free = read_edge([&](const edge_state_machine& sm) -> int {
                const auto* a = sm.find_address(alloc, account);
                return a == nullptr ? 0 : (a->_association ? 1 : 2);
            });
            if (free == 0) {
                return address_not_found(alloc);
            }
            if (free == 1) {
                return aws_ec2::make_error("Resource.AlreadyAssociated",
                                           "Elastic IP address [" +
                                               render_id(id_kind::address_allocation, alloc) +
                                               "] is already associated");
            }
            auto nat = one_id(id_kind::nat_gateway);
            auto eni = one_id(id_kind::network_interface);
            auto assoc = one_id(id_kind::address_association);
            if (!nat || !eni || !assoc) {
                return vpc_detail::unavailable();
            }
            create_nat_gateway_command c;
            c._account = account;
            c._nat_id = *nat;
            c._interface._account = account;
            c._interface._interface_id = *eni;
            c._interface._subnet_id = subnet;
            c._interface._description =
                "Interface for NAT Gateway " + render_id(id_kind::nat_gateway, *nat);
            if (const auto a = p.get("PrivateIpAddress")) {
                c._interface._ipv4 = {*vpc_detail::parse4(*a)};
            }
            c._interface._ipv6_subnet_default = false;
            c._interface._enforced = false;  // EC2's NAT interfaces take no groups
            auto made = submit(c);
            if (!made) {
                return made.err();
            }
            const auto vpc = read_network([&](const network_state_machine& sm) {
                return sm.find_nat_gateway(*nat)->_vpc_id;
            });
            create_nat_record_command e;
            e._account = account;
            e._nat_id = *nat;
            e._subnet_id = subnet;
            e._zone = zone;
            e._allocation_id = alloc;
            e._association = address_association{*assoc, *eni, vpc, made->_ipv4.front(), 0};
            e._created_ms = now_ms();
            e._tags = *create_tags_of(p, "natgateway");
            e._limit = nat_limit(account);
            auto recorded = edge(e);
            if (!recorded || recorded->_failed) {
                (void)_store.submit(delete_nat_gateway_command{account, *nat});
            }
            if (!recorded) {
                return recorded.err();
            }
            aws_query::xml_writer w;
            if (const auto t = p.get("ClientToken")) {
                w.element("clientToken", *t);
            }
            w.open("natGateway");
            read_edge([&](const edge_state_machine& sm) {
                write_nat(w, *sm.find_nat_gateway(*nat, account));
                return 0;
            });
            w.close();
            return w.str();
        });
    }

    /// DeleteNatGateway: the record goes `deleted` and frees its address,
    /// then the VPC drops the interface. A retry after a lost answer finds
    /// the first half done and finishes the second.
    auto delete_nat(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto id = *vpc_detail::required_id(p, "NatGatewayId", id_kind::nat_gateway);
        if (auto r = edge(delete_nat_record_command{account, id, now_ms()}); !r) {
            return r.err();
        }
        const bool held = read_network(
            [&](const network_state_machine& sm) { return sm.find_nat_gateway(id) != nullptr; });
        if (held) {
            if (auto r = submit(delete_nat_gateway_command{account, id}); !r) {
                return r.err();
            }
        }
        aws_query::xml_writer w;
        w.element("natGatewayId", render_id(id_kind::nat_gateway, id));
        return w.str();
    }

    auto describe_nats(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto fs = filter_set::read(
            p, {"nat-gateway-id", "state", "subnet-id", "vpc-id", "tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        auto wanted = vpc_detail::id_list(p, "NatGatewayId", id_kind::nat_gateway);
        if (!wanted) {
            return wanted.err();
        }
        const auto now = now_ms();
        return page_out(ctx, p, 1000, "natGatewaySet", [&]() -> items_result {
            return read_edge([&](const edge_state_machine& sm) -> items_result {
                const auto shown = [&](const nat_gateway_record& n) {
                    return n._account == account &&
                           ((n._state != nat_state::deleted && n._state != nat_state::failed) ||
                            now - n._deleted_ms <= k_nat_retention_ms);
                };
                for (const auto id : *wanted) {
                    const auto* n = sm.find_nat_gateway(id, account);
                    if (n == nullptr || !shown(*n)) {
                        return nat_not_found(id);
                    }
                }
                std::vector<std::pair<std::string, std::string>> items;
                for (const auto& [id, n] : sm.nat_gateways()) {
                    if (!shown(n) ||
                        (!wanted->empty() && std::ranges::find(*wanted, id) == wanted->end())) {
                        continue;
                    }
                    const auto fields = [&](std::string_view name) -> std::vector<std::string> {
                        if (name == "nat-gateway-id") {
                            return {render_id(id_kind::nat_gateway, id)};
                        }
                        if (name == "state") {
                            return {std::string(nat_state_name(n._state))};
                        }
                        if (name == "subnet-id") {
                            return {render_id(id_kind::subnet, n._subnet_id)};
                        }
                        return {render_id(id_kind::vpc, n._vpc_id)};  // vpc-id
                    };
                    if (!fs->matches(fields, n._tags)) {
                        continue;
                    }
                    aws_query::xml_writer x;
                    x.open("item");
                    write_nat(x, n);
                    x.close();
                    items.emplace_back(render_id(id_kind::nat_gateway, id), x.str());
                }
                return items;
            });
        });
    }

    // ---- egress-only internet gateways ----------------------------------------------------

    static auto write_eigw(aws_query::xml_writer& w, const egress_gateway_record& g) -> void {
        w.open("attachmentSet")
            .open("item")
            .element("state", "attached")
            .element("vpcId", render_id(id_kind::vpc, g._vpc_id))
            .close()
            .close();
        w.element("egressOnlyInternetGatewayId",
                  render_id(id_kind::egress_only_internet_gateway, g._id));
        aws_ec2::tag_set(w, g._tags);
    }

    auto create_eigw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        return run_once(_store, ctx, p, _config._token_retention_ms, [&]() -> result_xml {
            const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
            auto id = one_id(id_kind::egress_only_internet_gateway);
            if (!id) {
                return id.err();
            }
            create_egress_gateway_command c;
            c._account = ctx._principal.account;
            c._vpc_id = vpc;
            c._gateway_id = *id;
            c._tags = *create_tags_of(p, "egress-only-internet-gateway");
            if (auto r = submit(c); !r) {
                return r.err();
            }
            aws_query::xml_writer w;
            if (const auto t = p.get("ClientToken")) {
                w.element("clientToken", *t);
            }
            w.open("egressOnlyInternetGateway");
            write_eigw(w, egress_gateway_record{c._gateway_id, vpc, c._account, c._tags});
            w.close();
            return w.str();
        });
    }

    auto delete_eigw(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "EgressOnlyInternetGatewayId",
                                                 id_kind::egress_only_internet_gateway);
        if (auto r = submit(delete_egress_gateway_command{ctx._principal.account, id}); !r) {
            return r.err();
        }
        return std::string("<returnCode>true</returnCode>");
    }

    auto describe_eigws(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto& account = ctx._principal.account;
        const auto fs = filter_set::read(p, {"tag:", "tag-key", "tag-value"});
        if (!fs) {
            return fs.err();
        }
        auto wanted = vpc_detail::id_list(p, "EgressOnlyInternetGatewayId",
                                          id_kind::egress_only_internet_gateway);
        if (!wanted) {
            return wanted.err();
        }
        return page_out(ctx, p, 255, "egressOnlyInternetGatewaySet", [&]() -> items_result {
            return read_network([&](const network_state_machine& sm) -> items_result {
                std::vector<std::pair<std::string, std::string>> items;
                for (const auto id : *wanted) {
                    const auto* g = sm.find_egress_gateway(id);
                    if (g == nullptr || g->_account != account) {
                        return aws_ec2::make_error(
                            "InvalidEgressOnlyInternetGatewayId.NotFound",
                            "The egress-only internet gateway '" +
                                render_id(id_kind::egress_only_internet_gateway, id) +
                                "' does not exist");
                    }
                }
                for (const auto& [id, g] : sm.egress_gateways()) {
                    if (g._account != account ||
                        (!wanted->empty() && std::ranges::find(*wanted, id) == wanted->end())) {
                        continue;
                    }
                    if (!fs->matches([](std::string_view) { return std::vector<std::string>{}; },
                                     g._tags)) {
                        continue;
                    }
                    aws_query::xml_writer x;
                    x.open("item");
                    write_eigw(x, g);
                    x.close();
                    items.emplace_back(render_id(id_kind::egress_only_internet_gateway, id),
                                       x.str());
                }
                return items;
            });
        });
    }
};

}  // namespace kythira::ec2
