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
    std::int64_t _token_retention_ms = 24LL * 60 * 60 * 1000;
};

class gateway_service {
public:
    gateway_service(network_store& store, edge_store& edge,
                    std::shared_ptr<const aws_query::marker_sealer> sealer,
                    std::function<aws_ec2::result<std::uint64_t>(std::string_view)> default_vpc,
                    gateway_config config = {})
        : _store(store),
          _edge(edge),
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
    }

private:
    network_store& _store;
    edge_store& _edge;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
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
        if (held) {
            if (auto r = submit(detach_internet_gateway_command{account, vpc, id}); !r) {
                return r.err();
            }
        }
        if (auto r = edge(detach_gateway_from_vpc_command{account, id, vpc}); !r) {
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
