// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_vpc_service.hpp
/// @brief The VPC, subnet, route-table and network-interface operations
///        (`.kiro/specs/ec2-compatible-api/` task 10, Requirements 11.1-11.8
///        and 11.13) over the network group (`ec2_network_group.hpp`).
///
/// Each operation's `prepare` reads its parameters, refuses bad ones with
/// EC2's error, and names what EC2 authorizes it on (the resource's ARN
/// with its tags, `*` for what it creates, tagging on create); `execute`
/// allocates what a create needs from the catalog, proposes one command to
/// the network group and renders EC2's answer from the committed result.
/// Every rule that depends on state (overlaps, limits, dependencies) is the
/// group's, so a refusal is decided against committed state.
///
/// ### Default VPCs
///
/// An account gets its default VPC on first use (Requirement 11.5), as an
/// EC2 account has one from the start: 172.31.0.0/16 with a /20 default
/// subnet per zone, the main table and nothing else. Every operation here
/// makes sure of it before it runs, so even the first DescribeVpcs shows
/// it. The VPC is created first and then claimed in the catalog with a
/// compare-and-set, so two front ends racing for an account's first call
/// agree on one; the loser deletes its own. After the account deletes it,
/// only CreateDefaultVpc makes another (EC2's DefaultVpcAlreadyExists while
/// one exists).
///
/// ### IPv6
///
/// `AmazonProvidedIpv6CidrBlock` gives the VPC the /56 made of the region's
/// /32 pool and the VPC's 24-bit VNI, so it is unique for as long as VNIs
/// are (never reused) and needs no allocator of its own.
///
/// ### Not here yet
///
/// AttachNetworkInterface and DetachNetworkInterface need instances (task
/// 13); they and RunInstances use the group's attach and detach commands
/// through the workflow that sends the frames. Security groups on an
/// interface are refused until task 17b; `MapPublicIpOnLaunch` and route
/// targets other than an interface or an instance are refused until the
/// internet gateways of task 17a.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What the VPC operations need from the data layer: the catalog's
/// allocators, default VPCs and ClientToken index, and the network group.
/// A call that cannot be committed in time answers nullopt, which the
/// service turns into a retryable InternalError.
class network_store {
public:
    network_store() = default;
    network_store(const network_store&) = delete;
    network_store(network_store&&) = delete;
    auto operator=(const network_store&) -> network_store& = delete;
    auto operator=(network_store&&) -> network_store& = delete;
    virtual ~network_store() = default;

    virtual auto catalog(const catalog_command& c) -> std::optional<catalog_result> = 0;
    [[nodiscard]] virtual auto default_vpc(std::string_view account) const -> std::uint64_t = 0;
    [[nodiscard]] virtual auto find_token(std::string_view account, std::string_view operation,
                                          std::string_view token, std::int64_t now_ms) const
        -> std::optional<token_record> = 0;
    /// Proposes to the network group that holds (or will hold) `vpc_id`.
    virtual auto submit(const network_command& c) -> std::optional<network_result> = 0;
    /// Runs `read` over a consistent view of every network group.
    virtual auto read(const std::function<void(const network_state_machine&)>& read) const
        -> void = 0;
};

struct vpc_service_config {
    /// The region's /32 that VPC IPv6 blocks come from (2000::/3 or fc00::/7).
    std::string _ipv6_pool = "fd4b:5900::";
    std::string _default_cidr = "172.31.0.0/16";
    std::uint8_t _default_subnet_length = 20;
    std::int64_t _token_retention_ms = 24LL * 60 * 60 * 1000;
};

namespace vpc_detail {

[[nodiscard]] inline auto invalid(std::string message) -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(message));
}

[[nodiscard]] inline auto unsupported(std::string message) -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(message));
}

[[nodiscard]] inline auto unavailable() -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::internal_error,
                               "The request could not be committed in time; retry it.");
}

[[nodiscard]] inline auto text4(std::uint32_t a) -> std::string {
    return std::to_string(a >> 24U) + "." + std::to_string((a >> 16U) & 0xFFU) + "." +
           std::to_string((a >> 8U) & 0xFFU) + "." + std::to_string(a & 0xFFU);
}

[[nodiscard]] inline auto text4(const ipv4_cidr& c) -> std::string {
    return text4(c._prefix) + "/" + std::to_string(c._length);
}

[[nodiscard]] inline auto text6(const ipv6_address& a) -> std::string {
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (inet_ntop(AF_INET6, a.data(), buf.data(), buf.size()) == nullptr) {
        return {};
    }
    return buf.data();
}

[[nodiscard]] inline auto text6(const ipv6_address& a, std::uint8_t length) -> std::string {
    return text6(a) + "/" + std::to_string(length);
}

[[nodiscard]] inline auto parse4(std::string_view s) -> std::optional<std::uint32_t> {
    const std::string z(s);
    in_addr a{};
    if (inet_pton(AF_INET, z.c_str(), &a) != 1) {
        return std::nullopt;
    }
    return ntohl(a.s_addr);
}

[[nodiscard]] inline auto parse6(std::string_view s) -> std::optional<ipv6_address> {
    const std::string z(s);
    ipv6_address out{};
    if (inet_pton(AF_INET6, z.c_str(), out.data()) != 1) {
        return std::nullopt;
    }
    return out;
}

[[nodiscard]] inline auto split_cidr(std::string_view s)
    -> std::optional<std::pair<std::string_view, std::uint8_t>> {
    const auto slash = s.find('/');
    if (slash == std::string_view::npos) {
        return std::nullopt;
    }
    unsigned len = 0;
    const auto tail = s.substr(slash + 1);
    const auto [end, ec] = std::from_chars(tail.data(), tail.data() + tail.size(), len);
    if (ec != std::errc{} || end != tail.data() + tail.size() || len > 128) {
        return std::nullopt;
    }
    return std::pair{s.substr(0, slash), static_cast<std::uint8_t>(len)};
}

[[nodiscard]] inline auto parse_cidr4(std::string_view s) -> std::optional<ipv4_cidr> {
    const auto parts = split_cidr(s);
    if (!parts || parts->second > 32) {
        return std::nullopt;
    }
    const auto a = parse4(parts->first);
    if (!a) {
        return std::nullopt;
    }
    return ipv4_cidr{*a, parts->second};
}

[[nodiscard]] inline auto parse_cidr6(std::string_view s) -> std::optional<ipv6_cidr> {
    const auto parts = split_cidr(s);
    if (!parts) {
        return std::nullopt;
    }
    const auto a = parse6(parts->first);
    if (!a) {
        return std::nullopt;
    }
    return ipv6_cidr{*a, parts->second};
}

/// The bytes of an IPv4 destination as routes keep them.
[[nodiscard]] inline auto route_prefix4(std::uint32_t a) -> ipv6_address {
    ipv6_address out{};
    out.at(0) = static_cast<std::uint8_t>(a >> 24U);
    out.at(1) = static_cast<std::uint8_t>(a >> 16U);
    out.at(2) = static_cast<std::uint8_t>(a >> 8U);
    out.at(3) = static_cast<std::uint8_t>(a);
    return out;
}

[[nodiscard]] inline auto route_destination(const route_record& r) -> std::string {
    if (r._family == 4) {
        const std::uint32_t a = (std::uint32_t{r._prefix[0]} << 24U) |
                                (std::uint32_t{r._prefix[1]} << 16U) |
                                (std::uint32_t{r._prefix[2]} << 8U) | r._prefix[3];
        return text4(ipv4_cidr{a, r._length});
    }
    return text6(r._prefix, r._length);
}

[[nodiscard]] inline auto mac_text(std::uint64_t m) -> std::string {
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    for (int b = 5; b >= 0; --b) {
        const auto v = static_cast<unsigned>((m >> (8U * static_cast<unsigned>(b))) & 0xFFU);
        out.push_back(hex[v >> 4U]);
        out.push_back(hex[v & 0xFU]);
        if (b != 0) {
            out.push_back(':');
        }
    }
    return out;
}

[[nodiscard]] inline auto no_resources(call_context&, const aws_ec2::params&)
    -> aws_ec2::result<authz_plan> {
    return authz_plan{};
}

/// A required parameter, or MissingParameter.
[[nodiscard]] inline auto required(const aws_ec2::params& p, std::string_view name)
    -> aws_ec2::result<std::string> {
    const auto v = p.get(name);
    if (!v || v->empty()) {
        return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                   "The request must contain the parameter " + std::string(name));
    }
    return std::string(*v);
}

/// A required ID of kind `k`, or its kind's Malformed error.
[[nodiscard]] inline auto required_id(const aws_ec2::params& p, std::string_view name, id_kind k)
    -> aws_ec2::result<std::uint64_t> {
    auto text = required(p, name);
    if (!text) {
        return text.err();
    }
    const auto id = parse_id(k, *text);
    if (!id) {
        const auto code = malformed_id_code(k);
        return aws_ec2::make_error(code.empty() ? aws_ec2::codes::invalid_parameter_value : code,
                                   "Invalid id: \"" + *text + "\"");
    }
    return *id;
}

/// The IDs listed under `name` (`VpcId.1`, `VpcId.2`, ...) of kind `k`, each checked.
[[nodiscard]] inline auto id_list(const aws_ec2::params& p, std::string_view name, id_kind k)
    -> aws_ec2::result<std::vector<std::uint64_t>> {
    auto texts = p.list(name);
    if (!texts) {
        return texts.err();
    }
    std::vector<std::uint64_t> out;
    for (const auto& t : *texts) {
        const auto id = parse_id(k, t);
        if (!id) {
            const auto code = malformed_id_code(k);
            return aws_ec2::make_error(
                code.empty() ? aws_ec2::codes::invalid_parameter_value : code,
                "Invalid id: \"" + t + "\"");
        }
        out.push_back(*id);
    }
    return out;
}

/// EC2 takes ClientTokens of up to 64 ASCII characters.
[[nodiscard]] inline auto check_client_token(std::string_view token)
    -> std::optional<aws_ec2::error> {
    if (token.size() > 64 || std::ranges::any_of(token, [](char c) {
            return static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7E;
        })) {
        return invalid("The ClientToken must be at most 64 printable ASCII characters.");
    }
    return std::nullopt;
}

/// A stable digest (FNV-1a 64, hex) of the operation and its parameters,
/// less the ClientToken and the request's envelope, as the ClientToken
/// index compares them. Stable across builds, since every replica of the
/// catalog compares fingerprints that other front ends computed.
[[nodiscard]] inline auto request_fingerprint(std::string_view operation, const aws_ec2::params& p)
    -> std::string {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    const auto mix = [&h](std::string_view s) {
        for (const char c : s) {
            h ^= static_cast<unsigned char>(c);
            h *= 0x100000001b3ULL;
        }
        h ^= 0xFFU;  // separator no text byte can fake
        h *= 0x100000001b3ULL;
    };
    mix(operation);
    for (const auto& [k, v] : p.all()) {  // a sorted map: order is canonical
        if (k == "ClientToken" || k == "Action" || k == "Version" || k == "DryRun") {
            continue;
        }
        mix(k);
        mix(v);
    }
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out(16, '0');
    for (std::size_t i = 0; i < 16; ++i) {
        out.at(15 - i) = hex[(h >> (4U * i)) & 0xFU];
    }
    return out;
}

[[nodiscard]] inline auto idempotent_parameter_mismatch() -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::idempotent_parameter_mismatch,
                               "The client token you provided is associated with a resource "
                               "that was created with different parameters.");
}

[[nodiscard]] inline auto now_ms() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace vpc_detail

class vpc_service {
public:
    vpc_service(network_store& store, region_config region,
                std::shared_ptr<const aws_query::marker_sealer> sealer,
                vpc_service_config config = {})
        : _store(store),
          _region(std::move(region)),
          _sealer(std::move(sealer)),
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
        fe.on("CreateVpc", bind(&vpc_service::prepare_create_vpc, &vpc_service::create_vpc));
        fe.on("CreateDefaultVpc", read(&vpc_service::create_default_vpc));
        fe.on("DeleteVpc", bind(&vpc_service::prepare_vpc, &vpc_service::delete_vpc));
        fe.on("DescribeVpcs", read(&vpc_service::describe_vpcs));
        fe.on("AssociateVpcCidrBlock",
              bind(&vpc_service::prepare_vpc, &vpc_service::associate_vpc_cidr));
        fe.on("DisassociateVpcCidrBlock", bind(&vpc_service::prepare_vpc_cidr_association,
                                               &vpc_service::disassociate_vpc_cidr));
        fe.on("CreateSubnet",
              bind(&vpc_service::prepare_create_subnet, &vpc_service::create_subnet));
        fe.on("CreateDefaultSubnet", read(&vpc_service::create_default_subnet));
        fe.on("DeleteSubnet", bind(&vpc_service::prepare_subnet, &vpc_service::delete_subnet));
        fe.on("DescribeSubnets", read(&vpc_service::describe_subnets));
        fe.on("ModifySubnetAttribute",
              bind(&vpc_service::prepare_subnet, &vpc_service::modify_subnet));
        fe.on("AssociateSubnetCidrBlock",
              bind(&vpc_service::prepare_subnet, &vpc_service::associate_subnet_cidr));
        fe.on("DisassociateSubnetCidrBlock", bind(&vpc_service::prepare_subnet_cidr_association,
                                                  &vpc_service::disassociate_subnet_cidr));
        fe.on("CreateRouteTable",
              bind(&vpc_service::prepare_create_route_table, &vpc_service::create_route_table));
        fe.on("DeleteRouteTable", bind(&vpc_service::prepare_table, &vpc_service::delete_table));
        fe.on("DescribeRouteTables", read(&vpc_service::describe_route_tables));
        fe.on("AssociateRouteTable",
              bind(&vpc_service::prepare_associate_table, &vpc_service::associate_table));
        fe.on("DisassociateRouteTable",
              bind(&vpc_service::prepare_table_association, &vpc_service::disassociate_table));
        fe.on("ReplaceRouteTableAssociation",
              bind(&vpc_service::prepare_replace_association, &vpc_service::replace_association));
        fe.on("CreateRoute", bind(&vpc_service::prepare_table, &vpc_service::create_route));
        fe.on("ReplaceRoute", bind(&vpc_service::prepare_table, &vpc_service::replace_route));
        fe.on("DeleteRoute", bind(&vpc_service::prepare_table, &vpc_service::delete_route));
        fe.on("CreateNetworkInterface",
              bind(&vpc_service::prepare_create_interface, &vpc_service::create_interface));
        fe.on("DeleteNetworkInterface",
              bind(&vpc_service::prepare_interface, &vpc_service::delete_interface));
        fe.on("DescribeNetworkInterfaces", read(&vpc_service::describe_interfaces));
    }

    /// The account's default VPC ID, made on first use. The catalog keeps
    /// the ID after the account deletes the VPC, so first-use creation runs
    /// once per account; a caller that needs the VPC checks it still exists
    /// (RunInstances without a subnet then fails as on EC2).
    auto ensure_default_vpc(std::string_view account) -> aws_ec2::result<std::uint64_t> {
        const auto known = _store.default_vpc(account);
        if (known != 0) {
            return known;
        }
        return make_default_vpc(account, 0);
    }

private:
    network_store& _store;
    region_config _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
    vpc_service_config _config;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    // ---- plumbing --------------------------------------------------------------

    auto ids(id_kind k, std::uint64_t n) -> aws_ec2::result<std::vector<std::uint64_t>> {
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

    auto one_id(id_kind k) -> aws_ec2::result<std::uint64_t> {
        auto v = ids(k, 1);
        if (!v) {
            return v.err();
        }
        return v->front();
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

    /// Runs `fn` once per ClientToken (when the operation was given one):
    /// a retry with the same parameters gets the first answer, one with
    /// other parameters IdempotentParameterMismatch.
    auto with_token(const call_context& ctx, const aws_ec2::params& p,
                    const std::function<result_xml()>& fn) -> result_xml {
        const auto token = p.get("ClientToken");
        if (!token) {
            return fn();
        }
        if (auto e = vpc_detail::check_client_token(*token)) {
            return *e;
        }
        const auto fp = vpc_detail::request_fingerprint(ctx._operation, p);
        const auto now = vpc_detail::now_ms();
        if (const auto t = _store.find_token(ctx._principal.account, ctx._operation, *token, now)) {
            if (t->_fingerprint != fp) {
                return vpc_detail::idempotent_parameter_mismatch();
            }
            return t->_result;
        }
        auto answer = fn();
        if (!answer) {
            return answer;
        }
        const auto r = _store.catalog(record_token_command{
            ctx._principal.account, std::string(ctx._operation), std::string(*token), fp, *answer,
            now, _config._token_retention_ms});
        if (r && r->_status == catalog_status::duplicate) {
            return r->_result;  // a racing retry committed first
        }
        if (r && r->_status == catalog_status::mismatch) {
            return vpc_detail::idempotent_parameter_mismatch();
        }
        return answer;
    }

    auto ensure_default(const call_context& ctx) -> std::optional<aws_ec2::error> {
        auto r = ensure_default_vpc(ctx._principal.account);
        if (!r) {
            return r.err();
        }
        return std::nullopt;
    }

    /// Makes a default VPC (172.31.0.0/16, a /20 subnet per zone) and
    /// claims it for the account if the account's default is still
    /// `expected`. Answers the account's default afterwards.
    auto make_default_vpc(std::string_view account, std::uint64_t expected)
        -> aws_ec2::result<std::uint64_t> {
        const auto cidr = vpc_detail::parse_cidr4(_config._default_cidr);
        if (!cidr) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The default VPC block is misconfigured.");
        }
        auto made = create_vpc_record(std::string(account), *cidr, false, true, {});
        if (!made) {
            return made.err();
        }
        const auto vpc_id = *made;
        for (std::size_t z = 0; z < _region._zones.size(); ++z) {
            const auto block = static_cast<std::uint32_t>(z)
                               << (32U - _config._default_subnet_length);
            auto sid = one_id(id_kind::subnet);
            if (!sid) {
                return sid.err();
            }
            auto r = submit(create_subnet_command{
                std::string(account),
                *sid,
                vpc_id,
                _region._zones.at(z)._name,
                ipv4_cidr{cidr->_prefix | block, _config._default_subnet_length},
                std::nullopt,
                true,
                {}});
            if (!r) {
                return r.err();
            }
        }
        const auto claim =
            _store.catalog(set_default_vpc_command{std::string(account), expected, vpc_id});
        if (!claim) {
            return vpc_detail::unavailable();
        }
        if (claim->_status == catalog_status::ok) {
            return vpc_id;
        }
        // Another front end's default won: remove ours.
        remove_vpc(account, vpc_id);
        return claim->_first;
    }

    /// Best-effort removal of a VPC this service made and lost a race for.
    auto remove_vpc(std::string_view account, std::uint64_t vpc_id) -> void {
        std::vector<std::uint64_t> subnets;
        _store.read([&](const network_state_machine& sm) {
            if (const auto* v = sm.find_vpc(vpc_id)) {
                subnets.assign(v->_subnets.begin(), v->_subnets.end());
            }
        });
        for (const auto s : subnets) {
            (void)_store.submit(delete_subnet_command{std::string(account), s});
        }
        (void)_store.submit(delete_vpc_command{std::string(account), vpc_id});
    }

    auto create_vpc_record(std::string account, ipv4_cidr cidr, bool ipv6, bool is_default,
                           tag_map tags) -> aws_ec2::result<std::uint64_t> {
        auto vpc_id = one_id(id_kind::vpc);
        auto assoc = one_id(id_kind::vpc_cidr_association);
        auto table = one_id(id_kind::route_table);
        auto main_assoc = one_id(id_kind::route_table_association);
        for (const auto* r : {&vpc_id, &assoc, &table, &main_assoc}) {
            if (!*r) {
                return r->err();
            }
        }
        const auto vni = _store.catalog(allocate_vni_command{});
        if (!vni) {
            return vpc_detail::unavailable();
        }
        if (vni->_status != catalog_status::ok) {
            return aws_ec2::make_error("VpcLimitExceeded",
                                       "The region has run out of VPC network identifiers.");
        }
        create_vpc_command c;
        c._account = std::move(account);
        c._vpc_id = *vpc_id;
        c._vni = static_cast<std::uint32_t>(vni->_first);
        c._block_association_id = *assoc;
        c._cidr = cidr;
        if (ipv6) {
            auto six = one_id(id_kind::vpc_cidr_association);
            if (!six) {
                return six.err();
            }
            c._ipv6 = ipv6_block{*six, vpc_ipv6_block(c._vni)};
        }
        c._main_table_id = *table;
        c._main_association_id = *main_assoc;
        c._default = is_default;
        c._tags = std::move(tags);
        auto r = submit(c);
        if (!r) {
            return r.err();
        }
        return c._vpc_id;
    }

    /// The VPC's /56: the region's /32 pool, then the 24-bit VNI.
    [[nodiscard]] auto vpc_ipv6_block(std::uint32_t vni) const -> ipv6_address {
        auto a = vpc_detail::parse6(_config._ipv6_pool).value_or(ipv6_address{});
        a.at(4) = static_cast<std::uint8_t>(vni >> 16U);
        a.at(5) = static_cast<std::uint8_t>(vni >> 8U);
        a.at(6) = static_cast<std::uint8_t>(vni);
        return a;
    }

    [[nodiscard]] auto zone_id(std::string_view name) const -> std::string {
        for (const auto& z : _region._zones) {
            if (z._name == name) {
                return z._id;
            }
        }
        return {};
    }

    /// The tags the request puts on what it creates, of `type`.
    static auto create_tags_of(const aws_ec2::params& p, std::string_view type)
        -> aws_ec2::result<tag_map> {
        auto all = tags_on_create(p, {type});
        if (!all) {
            return all.err();
        }
        const auto it = all->find(type);
        return it == all->end() ? tag_map{} : it->second;
    }

    template<class F> auto read_state(F&& f) const {
        using R = decltype(f(std::declval<const network_state_machine&>()));
        std::optional<R> out;
        _store.read([&](const network_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    // ---- prepare ------------------------------------------------------------------

    /// The plan check on an existing resource, with its tags (none when it
    /// does not exist: execute then answers NotFound).
    auto check_on(authz_plan& plan, std::string type, std::string id, tag_map tags)
        -> authz_check& {
        auto& c = plan.on(std::move(type), std::move(id));
        c._resource_tags = to_pairs(tags);
        return c;
    }

    [[nodiscard]] auto vpc_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_state([&](const network_state_machine& sm) {
            const auto* v = sm.find_vpc(id);
            return v != nullptr && v->_account == account ? v->_tags : tag_map{};
        });
    }
    [[nodiscard]] auto subnet_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_state([&](const network_state_machine& sm) {
            const auto* s = sm.find_subnet(id);
            return s != nullptr && s->_account == account ? s->_tags : tag_map{};
        });
    }
    [[nodiscard]] auto table_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_state([&](const network_state_machine& sm) {
            const auto* t = sm.find_table(id);
            return t != nullptr && t->_account == account ? t->_tags : tag_map{};
        });
    }
    [[nodiscard]] auto interface_tags(std::uint64_t id, std::string_view account) const -> tag_map {
        return read_state([&](const network_state_machine& sm) {
            const auto* i = sm.find_interface(id);
            return i != nullptr && i->_account == account ? i->_tags : tag_map{};
        });
    }

    auto prepare_create_vpc(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto cidr = vpc_detail::required(p, "CidrBlock");
        if (!cidr) {
            return cidr.err();
        }
        if (!vpc_detail::parse_cidr4(*cidr)) {
            return vpc_detail::invalid("Value (" + *cidr +
                                       ") for parameter cidrBlock is invalid. "
                                       "This is not a valid CIDR block.");
        }
        if (const auto t = p.get("InstanceTenancy"); t && *t != "default") {
            return vpc_detail::unsupported("Only the default instance tenancy is supported.");
        }
        for (const auto* name : {"Ipv6CidrBlock", "Ipv6Pool", "Ipv4IpamPoolId", "Ipv6IpamPoolId"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) +
                                               " is not supported; use "
                                               "AmazonProvidedIpv6CidrBlock.");
            }
        }
        if (auto b = p.boolean("AmazonProvidedIpv6CidrBlock"); !b) {
            return b.err();
        }
        auto tags = create_tags_of(p, "vpc");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("vpc", "*");
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "vpc", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_vpc(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "vpc", render_id(id_kind::vpc, *id), vpc_tags(*id, ctx._principal.account));
        return plan;
    }

    auto prepare_vpc_cidr_association(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "AssociationId", id_kind::vpc_cidr_association);
        if (!id) {
            return id.err();
        }
        const auto vpc = read_state([&](const network_state_machine& sm) -> std::uint64_t {
            for (const auto& [vid, v] : sm.vpcs()) {
                const bool has = std::ranges::any_of(
                    v._ipv4, [&](const auto& b) { return b._association_id == *id; });
                if (v._account == ctx._principal.account &&
                    (has || (v._ipv6 && v._ipv6->_association_id == *id))) {
                    return vid;
                }
            }
            return 0;
        });
        authz_plan plan;
        if (vpc == 0) {
            plan.on("vpc", "*");
        } else {
            check_on(plan, "vpc", render_id(id_kind::vpc, vpc),
                     vpc_tags(vpc, ctx._principal.account));
        }
        return plan;
    }

    auto prepare_create_subnet(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto vpc = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        if (!vpc) {
            return vpc.err();
        }
        if (auto e = subnet_inputs(p); !e) {
            return e.err();
        }
        auto tags = create_tags_of(p, "subnet");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("subnet", "*");
        check_on(plan, "vpc", render_id(id_kind::vpc, *vpc),
                 vpc_tags(*vpc, ctx._principal.account));
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "subnet", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_subnet(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "subnet", render_id(id_kind::subnet, *id),
                 subnet_tags(*id, ctx._principal.account));
        return plan;
    }

    auto prepare_subnet_cidr_association(call_context& ctx, const aws_ec2::params& p)
        -> plan_result {
        auto id = vpc_detail::required_id(p, "AssociationId", id_kind::subnet_cidr_association);
        if (!id) {
            return id.err();
        }
        const auto subnet = read_state([&](const network_state_machine& sm) -> std::uint64_t {
            for (const auto& [sid, s] : sm.subnets()) {
                if (s._account == ctx._principal.account && s._ipv6 &&
                    s._ipv6->_association_id == *id) {
                    return sid;
                }
            }
            return 0;
        });
        authz_plan plan;
        if (subnet == 0) {
            plan.on("subnet", "*");
        } else {
            check_on(plan, "subnet", render_id(id_kind::subnet, subnet),
                     subnet_tags(subnet, ctx._principal.account));
        }
        return plan;
    }

    auto prepare_create_route_table(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto vpc = vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        if (!vpc) {
            return vpc.err();
        }
        auto tags = create_tags_of(p, "route-table");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("route-table", "*");
        check_on(plan, "vpc", render_id(id_kind::vpc, *vpc),
                 vpc_tags(*vpc, ctx._principal.account));
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "route-table", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_table(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "RouteTableId", id_kind::route_table);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "route-table", render_id(id_kind::route_table, *id),
                 table_tags(*id, ctx._principal.account));
        return plan;
    }

    auto prepare_associate_table(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        if (p.has("GatewayId")) {
            return vpc_detail::unsupported(
                "Route tables can be associated with subnets only (no gateways yet).");
        }
        auto first = prepare_table(ctx, p);
        if (!first) {
            return first;
        }
        auto subnet = vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        if (!subnet) {
            return subnet.err();
        }
        auto plan = *first;
        check_on(plan, "subnet", render_id(id_kind::subnet, *subnet),
                 subnet_tags(*subnet, ctx._principal.account));
        return plan;
    }

    /// The table of an association (the main one included), or 0.
    [[nodiscard]] auto table_of_association(std::uint64_t id, std::string_view account) const
        -> std::uint64_t {
        return read_state([&](const network_state_machine& sm) -> std::uint64_t {
            if (const auto it = sm.associations().find(id); it != sm.associations().end()) {
                const auto* t = sm.find_table(it->second._table_id);
                return t != nullptr && t->_account == account ? t->_id : 0;
            }
            for (const auto& [_, v] : sm.vpcs()) {
                if (v._account == account && v._main_association_id == id) {
                    return v._main_table_id;
                }
            }
            return 0;
        });
    }

    auto prepare_table_association(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "AssociationId", id_kind::route_table_association);
        if (!id) {
            return id.err();
        }
        const auto table = table_of_association(*id, ctx._principal.account);
        authz_plan plan;
        if (table == 0) {
            plan.on("route-table", "*");
        } else {
            check_on(plan, "route-table", render_id(id_kind::route_table, table),
                     table_tags(table, ctx._principal.account));
        }
        return plan;
    }

    auto prepare_replace_association(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto first = prepare_table_association(ctx, p);
        if (!first) {
            return first;
        }
        auto table = vpc_detail::required_id(p, "RouteTableId", id_kind::route_table);
        if (!table) {
            return table.err();
        }
        auto plan = *first;
        check_on(plan, "route-table", render_id(id_kind::route_table, *table),
                 table_tags(*table, ctx._principal.account));
        return plan;
    }

    auto prepare_create_interface(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto subnet = vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        if (!subnet) {
            return subnet.err();
        }
        if (p.has("SecurityGroupId.1")) {
            return vpc_detail::unsupported("Security groups are not supported yet.");
        }
        for (const auto* name : {"InterfaceType", "Ipv4Prefix.1", "Ipv4PrefixCount", "Ipv6Prefix.1",
                                 "Ipv6PrefixCount", "EnablePrimaryIpv6"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) + " is not supported.");
            }
        }
        if (auto in = interface_inputs(p); !in) {
            return in.err();
        }
        auto tags = create_tags_of(p, "network-interface");
        if (!tags) {
            return tags.err();
        }
        authz_plan plan;
        plan.on("network-interface", "*");
        check_on(plan, "subnet", render_id(id_kind::subnet, *subnet),
                 subnet_tags(*subnet, ctx._principal.account));
        if (!tags->empty()) {
            plan.tag_on_create(ctx._operation, "network-interface", "*", to_pairs(*tags));
        }
        return plan;
    }

    auto prepare_interface(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        check_on(plan, "network-interface", render_id(id_kind::network_interface, *id),
                 interface_tags(*id, ctx._principal.account));
        return plan;
    }

    // ---- inputs ---------------------------------------------------------------------

    struct subnet_input {
        ipv4_cidr _cidr{};
        std::optional<ipv6_address> _ipv6{};
        std::string _zone{};
    };

    [[nodiscard]] auto subnet_inputs(const aws_ec2::params& p) const
        -> aws_ec2::result<subnet_input> {
        subnet_input in;
        auto cidr = vpc_detail::required(p, "CidrBlock");
        if (!cidr) {
            return cidr.err();
        }
        const auto c4 = vpc_detail::parse_cidr4(*cidr);
        if (!c4) {
            return vpc_detail::invalid("Value (" + *cidr +
                                       ") for parameter cidrBlock is invalid. "
                                       "This is not a valid CIDR block.");
        }
        in._cidr = *c4;
        if (const auto six = p.get("Ipv6CidrBlock")) {
            const auto c6 = vpc_detail::parse_cidr6(*six);
            if (!c6 || c6->_length != k_subnet_ipv6_length) {
                return vpc_detail::invalid("The IPv6 CIDR block of a subnet must be a /64.");
            }
            in._ipv6 = c6->_prefix;
        }
        const auto zone = p.get("AvailabilityZone");
        const auto zid = p.get("AvailabilityZoneId");
        if (zone && zid) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Only one of AvailabilityZone and AvailabilityZoneId may "
                                       "be given.");
        }
        if (zone || zid) {
            for (const auto& z : _region._zones) {
                if ((zone && z._name == *zone) || (zid && z._id == *zid)) {
                    in._zone = z._name;
                }
            }
            if (in._zone.empty()) {
                return vpc_detail::invalid("Value (" + std::string(zone ? *zone : *zid) +
                                           ") for parameter availabilityZone is invalid. "
                                           "Subnets can currently only be created in the "
                                           "region's availability zones.");
            }
        } else if (!_region._zones.empty()) {
            in._zone = _region._zones.front()._name;
        }
        for (const auto* name : {"Ipv6Native", "OutpostArn", "Ipv4IpamPoolId", "Ipv6IpamPoolId"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) + " is not supported.");
            }
        }
        return in;
    }

    struct interface_input {
        std::vector<std::uint32_t> _ipv4{};
        std::uint32_t _ipv4_count = 0;
        std::vector<ipv6_address> _ipv6{};
        std::uint32_t _ipv6_count = 0;
        bool _ipv6_given = false;
    };

    static auto interface_inputs(const aws_ec2::params& p) -> aws_ec2::result<interface_input> {
        interface_input in;
        std::optional<std::uint32_t> primary;
        if (const auto a = p.get("PrivateIpAddress")) {
            primary = vpc_detail::parse4(*a);
            if (!primary) {
                return vpc_detail::invalid("Invalid private IP address: " + std::string(*a));
            }
        }
        auto listed = p.structs("PrivateIpAddresses");
        if (!listed) {
            return listed.err();
        }
        std::vector<std::uint32_t> secondaries;
        for (const auto& s : *listed) {
            const auto a = s.get("PrivateIpAddress");
            const auto v = a ? vpc_detail::parse4(*a) : std::nullopt;
            if (!v) {
                return vpc_detail::invalid("Invalid private IP address.");
            }
            auto is_primary = s.boolean("Primary");
            if (!is_primary) {
                return is_primary.err();
            }
            if (is_primary->value_or(false)) {
                if (primary && *primary != *v) {
                    return vpc_detail::invalid("Only one primary private IP address may be given.");
                }
                primary = v;
            } else {
                secondaries.push_back(*v);
            }
        }
        if (!secondaries.empty() && !primary) {
            return vpc_detail::invalid(
                "A primary private IP address must be given with "
                "secondary addresses.");
        }
        if (primary) {
            in._ipv4.push_back(*primary);
            in._ipv4.insert(in._ipv4.end(), secondaries.begin(), secondaries.end());
        }
        auto count = p.integer("SecondaryPrivateIpAddressCount", 1,
                               static_cast<std::int64_t>(k_max_interface_addresses) - 1);
        if (!count) {
            return count.err();
        }
        if (*count && !secondaries.empty()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "SecondaryPrivateIpAddressCount cannot be given with "
                                       "secondary addresses.");
        }
        in._ipv4_count = static_cast<std::uint32_t>(count->value_or(0));
        auto six = p.structs("Ipv6Addresses");
        if (!six) {
            return six.err();
        }
        for (const auto& s : *six) {
            const auto a = s.get("Ipv6Address");
            const auto v = a ? vpc_detail::parse6(*a) : std::nullopt;
            if (!v) {
                return vpc_detail::invalid("Invalid IPv6 address.");
            }
            in._ipv6.push_back(*v);
        }
        auto six_count =
            p.integer("Ipv6AddressCount", 0, static_cast<std::int64_t>(k_max_interface_addresses));
        if (!six_count) {
            return six_count.err();
        }
        if (*six_count && !in._ipv6.empty()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Ipv6AddressCount cannot be given with Ipv6Addresses.");
        }
        in._ipv6_count = static_cast<std::uint32_t>(six_count->value_or(0));
        in._ipv6_given = six_count->has_value() || !in._ipv6.empty();
        return in;
    }

    // ---- rendering ---------------------------------------------------------------------

    auto write_vpc(aws_query::xml_writer& w, const network_state_machine& sm,
                   const vpc_record& v) const -> void {
        (void)sm;
        w.element("vpcId", render_id(id_kind::vpc, v._id))
            .element("ownerId", v._account)
            .element("state", "available")
            .element("cidrBlock", vpc_detail::text4(v._ipv4.front()._cidr));
        aws_ec2::item_list(
            w, "cidrBlockAssociationSet", v._ipv4, [](auto& x, const vpc_ipv4_block& b) {
                x.element("associationId",
                          render_id(id_kind::vpc_cidr_association, b._association_id))
                    .element("cidrBlock", vpc_detail::text4(b._cidr))
                    .open("cidrBlockState")
                    .element("state", "associated")
                    .close();
            });
        if (v._ipv6) {
            w.open("ipv6CidrBlockAssociationSet").open("item");
            write_vpc_ipv6(w, *v._ipv6, "associated");
            w.close().close();
        }
        w.element("dhcpOptionsId", "default")
            .element("instanceTenancy", "default")
            .boolean("isDefault", v._default);
        aws_ec2::tag_set(w, v._tags);
    }

    auto write_vpc_ipv6(aws_query::xml_writer& w, const ipv6_block& b, std::string_view state) const
        -> void {
        w.element("associationId", render_id(id_kind::vpc_cidr_association, b._association_id))
            .element("ipv6CidrBlock", vpc_detail::text6(b._prefix, k_vpc_ipv6_length))
            .open("ipv6CidrBlockState")
            .element("state", state)
            .close()
            .element("networkBorderGroup", _region._name)
            .element("ipv6Pool", "Amazon");
    }

    auto write_subnet(aws_query::xml_writer& w, const subnet_record& s) const -> void {
        const auto id = render_id(id_kind::subnet, s._id);
        w.element("subnetId", id)
            .element("subnetArn",
                     resource_arn("subnet", "aws", _region._name, s._account, id).value_or(""))
            .element("state", "available")
            .element("ownerId", s._account)
            .element("vpcId", render_id(id_kind::vpc, s._vpc_id))
            .element("cidrBlock", vpc_detail::text4(s._cidr));
        w.open("ipv6CidrBlockAssociationSet");
        if (s._ipv6) {
            w.open("item")
                .element("associationId",
                         render_id(id_kind::subnet_cidr_association, s._ipv6->_association_id))
                .element("ipv6CidrBlock", vpc_detail::text6(s._ipv6->_prefix, k_subnet_ipv6_length))
                .open("ipv6CidrBlockState")
                .element("state", "associated")
                .close()
                .close();
        }
        w.close()
            .element("availableIpAddressCount", std::to_string(s._free4))
            .element("availabilityZone", s._zone)
            .element("availabilityZoneId", zone_id(s._zone))
            .boolean("defaultForAz", s._default_for_az)
            .boolean("mapPublicIpOnLaunch", false)
            .boolean("mapCustomerOwnedIpOnLaunch", false)
            .boolean("assignIpv6AddressOnCreation", s._assign_ipv6_on_creation)
            .boolean("enableDns64", false)
            .boolean("ipv6Native", false)
            .open("privateDnsNameOptionsOnLaunch")
            .element("hostnameType", "ip-name")
            .boolean("enableResourceNameDnsARecord", false)
            .boolean("enableResourceNameDnsAAAARecord", false)
            .close();
        aws_ec2::tag_set(w, s._tags);
    }

    auto write_table(aws_query::xml_writer& w, const network_state_machine& sm,
                     const route_table_record& t) const -> void {
        const auto& v = sm.vpcs().at(t._vpc_id);
        w.element("routeTableId", render_id(id_kind::route_table, t._id))
            .element("vpcId", render_id(id_kind::vpc, t._vpc_id))
            .element("ownerId", t._account);
        aws_ec2::item_list(w, "routeSet", t._routes, [&](auto& x, const route_record& r) {
            x.element(r._family == 4 ? "destinationCidrBlock" : "destinationIpv6CidrBlock",
                      vpc_detail::route_destination(r));
            if (r._target == route_target::local) {
                x.element("gatewayId", "local");
            } else {
                if (r._instance_id != 0) {
                    x.element("instanceId", render_id(id_kind::instance, r._instance_id))
                        .element("instanceOwnerId", t._account);
                }
                x.element("networkInterfaceId",
                          render_id(id_kind::network_interface, r._interface_id));
            }
            x.element("state", sm.route_active(r) ? "active" : "blackhole")
                .element("origin", r._origin == route_origin::create_route_table
                                       ? "CreateRouteTable"
                                       : "CreateRoute");
        });
        w.open("associationSet");
        if (t._main) {
            w.open("item")
                .element("routeTableAssociationId",
                         render_id(id_kind::route_table_association, v._main_association_id))
                .element("routeTableId", render_id(id_kind::route_table, t._id))
                .boolean("main", true)
                .open("associationState")
                .element("state", "associated")
                .close()
                .close();
        }
        for (const auto& [aid, a] : sm.associations()) {
            if (a._table_id != t._id) {
                continue;
            }
            w.open("item")
                .element("routeTableAssociationId",
                         render_id(id_kind::route_table_association, aid))
                .element("routeTableId", render_id(id_kind::route_table, t._id))
                .element("subnetId", render_id(id_kind::subnet, a._subnet_id))
                .boolean("main", false)
                .open("associationState")
                .element("state", "associated")
                .close()
                .close();
        }
        w.close().raw("<propagatingVgwSet/>");
        aws_ec2::tag_set(w, t._tags);
    }

    [[nodiscard]] auto dns_name(std::uint32_t a) const -> std::string {
        auto t = vpc_detail::text4(a);
        std::ranges::replace(t, '.', '-');
        return "ip-" + t + "." +
               (_region._name == "us-east-1" ? std::string("ec2.internal")
                                             : _region._name + ".compute.internal");
    }

    auto write_interface(aws_query::xml_writer& w, const network_state_machine& sm,
                         const interface_record& i) const -> void {
        const auto& s = sm.subnets().at(i._subnet_id);
        w.element("networkInterfaceId", render_id(id_kind::network_interface, i._id))
            .element("subnetId", render_id(id_kind::subnet, i._subnet_id))
            .element("vpcId", render_id(id_kind::vpc, i._vpc_id))
            .element("availabilityZone", s._zone)
            .element("description", i._description)
            .element("ownerId", i._account)
            .boolean("requesterManaged", false)
            .element("status", i._attachment ? "in-use" : "available")
            .element("macAddress", vpc_detail::mac_text(i._mac))
            .element("privateIpAddress", vpc_detail::text4(i._ipv4.front()))
            .element("privateDnsName", dns_name(i._ipv4.front()))
            .boolean("sourceDestCheck", i._source_dest_check)
            .raw("<groupSet/>");
        if (i._attachment) {
            const auto& a = *i._attachment;
            w.open("attachment")
                .element("attachmentId",
                         render_id(id_kind::network_interface_attachment, a._attachment_id))
                .element("instanceId", render_id(id_kind::instance, a._instance_id))
                .element("instanceOwnerId", i._account)
                .element("deviceIndex", std::to_string(a._device_index))
                .element("networkCardIndex", "0")
                .element("status", "attached")
                .element("attachTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                           std::chrono::milliseconds(a._attached_ms))))
                .boolean("deleteOnTermination", a._delete_on_termination)
                .close();
        }
        aws_ec2::tag_set(w, i._tags);
        bool first = true;
        aws_ec2::item_list(w, "privateIpAddressesSet", i._ipv4, [&](auto& x, std::uint32_t a) {
            x.element("privateIpAddress", vpc_detail::text4(a))
                .element("privateDnsName", dns_name(a))
                .boolean("primary", first);
            first = false;
        });
        aws_ec2::item_list(w, "ipv6AddressesSet", i._ipv6, [](auto& x, const ipv6_address& a) {
            x.element("ipv6Address", vpc_detail::text6(a));
        });
        w.element("interfaceType", "interface");
    }

    // ---- describes ------------------------------------------------------------------------

    /// One describe: IDs asked for (each must exist), filters, paging.
    template<class Record, class Fields, class Write>
    auto describe(
        const call_context& ctx, const aws_ec2::params& p, std::string_view list_name, id_kind kind,
        std::string_view not_found, std::string_view set_name, const filter_names& supported,
        std::int64_t max_hi,
        const std::function<std::vector<const Record*>(const network_state_machine&)>& all,
        Fields fields, Write write) const -> result_xml {
        const auto fs = filter_set::read(p, supported);
        if (!fs) {
            return fs.err();
        }
        const auto wanted = vpc_detail::id_list(p, list_name, kind);
        if (!wanted) {
            return wanted.err();
        }
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, max_hi);
        if (!req) {
            return req.err();
        }
        if (req->_max && !wanted->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "MaxResults cannot be given with resource IDs.");
        }
        return read_state([&](const network_state_machine& sm) -> result_xml {
            std::vector<std::pair<std::string, std::string>> items;
            std::set<std::uint64_t> found;
            for (const auto* r : all(sm)) {
                if (r->_account != ctx._principal.account) {
                    continue;
                }
                if (!wanted->empty() && std::ranges::find(*wanted, r->_id) == wanted->end()) {
                    continue;
                }
                found.insert(r->_id);
                const auto lookup = [&](std::string_view n) { return fields(sm, *r, n); };
                if (!fs->matches(lookup, r->_tags)) {
                    continue;
                }
                aws_query::xml_writer x;
                x.open("item");
                write(x, sm, *r);
                x.close();
                items.emplace_back(render_id(kind, r->_id), x.str());
            }
            for (const auto id : *wanted) {
                if (!found.contains(id)) {
                    return aws_ec2::make_error(not_found, "The " + std::string(set_name) + " ID '" +
                                                              render_id(kind, id) +
                                                              "' does not exist");
                }
            }
            const auto pg = paginate(items, *req, *_sealer, context);
            std::string out = "<" + std::string(set_name) + "Set>";
            for (const auto& x : pg._items) {
                out += x;
            }
            out += "</" + std::string(set_name) + "Set>" + next_token_xml(pg._next_token);
            return out;
        });
    }

    auto describe_vpcs(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto fields = [](const network_state_machine&, const vpc_record& v,
                               std::string_view n) -> std::vector<std::string> {
            if (n == "vpc-id") {
                return {render_id(id_kind::vpc, v._id)};
            }
            if (n == "cidr" || n == "cidr-block-association.cidr-block") {
                std::vector<std::string> out;
                for (const auto& b : v._ipv4) {
                    out.push_back(vpc_detail::text4(b._cidr));
                }
                if (n == "cidr") {
                    out.resize(1);
                }
                return out;
            }
            if (n == "cidr-block-association.association-id") {
                std::vector<std::string> out;
                for (const auto& b : v._ipv4) {
                    out.push_back(render_id(id_kind::vpc_cidr_association, b._association_id));
                }
                return out;
            }
            if (n == "cidr-block-association.state") {
                return std::vector<std::string>(v._ipv4.size(), "associated");
            }
            if (n == "ipv6-cidr-block-association.ipv6-cidr-block") {
                return v._ipv6 ? std::vector<std::string>{vpc_detail::text6(v._ipv6->_prefix,
                                                                            k_vpc_ipv6_length)}
                               : std::vector<std::string>{};
            }
            if (n == "ipv6-cidr-block-association.association-id") {
                return v._ipv6 ? std::vector<std::string>{render_id(id_kind::vpc_cidr_association,
                                                                    v._ipv6->_association_id)}
                               : std::vector<std::string>{};
            }
            if (n == "is-default") {
                return {v._default ? "true" : "false"};
            }
            if (n == "owner-id") {
                return {v._account};
            }
            if (n == "dhcp-options-id") {
                return {"default"};
            }
            return {"available"};  // state
        };
        return describe<vpc_record>(
            ctx, p, "VpcId", id_kind::vpc, "InvalidVpcID.NotFound", "vpc",
            {"cidr", "cidr-block-association.association-id", "cidr-block-association.cidr-block",
             "cidr-block-association.state", "dhcp-options-id",
             "ipv6-cidr-block-association.association-id",
             "ipv6-cidr-block-association.ipv6-cidr-block", "is-default", "owner-id", "state",
             "tag:", "tag-key", "tag-value", "vpc-id"},
            1000,
            [](const network_state_machine& sm) {
                std::vector<const vpc_record*> out;
                for (const auto& [_, v] : sm.vpcs()) {
                    out.push_back(&v);
                }
                return out;
            },
            fields,
            [this](auto& w, const network_state_machine& sm, const vpc_record& v) {
                write_vpc(w, sm, v);
            });
    }

    auto describe_subnets(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto fields = [this](const network_state_machine&, const subnet_record& s,
                                   std::string_view n) -> std::vector<std::string> {
            if (n == "subnet-id") {
                return {render_id(id_kind::subnet, s._id)};
            }
            if (n == "vpc-id") {
                return {render_id(id_kind::vpc, s._vpc_id)};
            }
            if (n == "cidr-block" || n == "cidr" || n == "cidrBlock") {
                return {vpc_detail::text4(s._cidr)};
            }
            if (n == "availability-zone" || n == "availabilityZone") {
                return {s._zone};
            }
            if (n == "availability-zone-id") {
                return {zone_id(s._zone)};
            }
            if (n == "default-for-az" || n == "defaultForAz") {
                return {s._default_for_az ? "true" : "false"};
            }
            if (n == "owner-id") {
                return {s._account};
            }
            if (n == "available-ip-address-count") {
                return {std::to_string(s._free4)};
            }
            if (n == "ipv6-cidr-block-association.ipv6-cidr-block") {
                return s._ipv6 ? std::vector<std::string>{vpc_detail::text6(s._ipv6->_prefix,
                                                                            k_subnet_ipv6_length)}
                               : std::vector<std::string>{};
            }
            if (n == "assign-ipv6-address-on-creation") {
                return {s._assign_ipv6_on_creation ? "true" : "false"};
            }
            if (n == "map-public-ip-on-launch") {
                return {"false"};
            }
            if (n == "subnet-arn") {
                return {resource_arn("subnet", "aws", _region._name, s._account,
                                     render_id(id_kind::subnet, s._id))
                            .value_or("")};
            }
            return {"available"};  // state
        };
        return describe<subnet_record>(
            ctx, p, "SubnetId", id_kind::subnet, "InvalidSubnetID.NotFound", "subnet",
            {"assign-ipv6-address-on-creation",
             "availability-zone",
             "availability-zone-id",
             "availabilityZone",
             "available-ip-address-count",
             "cidr",
             "cidr-block",
             "cidrBlock",
             "default-for-az",
             "defaultForAz",
             "ipv6-cidr-block-association.ipv6-cidr-block",
             "map-public-ip-on-launch",
             "owner-id",
             "state",
             "subnet-arn",
             "subnet-id",
             "tag:",
             "tag-key",
             "tag-value",
             "vpc-id"},
            1000,
            [](const network_state_machine& sm) {
                std::vector<const subnet_record*> out;
                for (const auto& [_, s] : sm.subnets()) {
                    out.push_back(&s);
                }
                return out;
            },
            fields,
            [this](auto& w, const network_state_machine&, const subnet_record& s) {
                write_subnet(w, s);
            });
    }

    auto describe_route_tables(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto fields = [](const network_state_machine& sm, const route_table_record& t,
                               std::string_view n) -> std::vector<std::string> {
            std::vector<std::string> out;
            if (n == "route-table-id") {
                return {render_id(id_kind::route_table, t._id)};
            }
            if (n == "vpc-id") {
                return {render_id(id_kind::vpc, t._vpc_id)};
            }
            if (n == "owner-id") {
                return {t._account};
            }
            if (n == "association.main") {
                return {t._main ? "true" : "false"};
            }
            if (n.starts_with("association.")) {
                if (t._main && n == "association.route-table-association-id") {
                    out.push_back(render_id(id_kind::route_table_association,
                                            sm.vpcs().at(t._vpc_id)._main_association_id));
                }
                for (const auto& [aid, a] : sm.associations()) {
                    if (a._table_id != t._id) {
                        continue;
                    }
                    if (n == "association.route-table-association-id") {
                        out.push_back(render_id(id_kind::route_table_association, aid));
                    } else if (n == "association.subnet-id") {
                        out.push_back(render_id(id_kind::subnet, a._subnet_id));
                    } else if (n == "association.route-table-id") {
                        out.push_back(render_id(id_kind::route_table, t._id));
                    }
                }
                if (n == "association.route-table-id" && t._main) {
                    out.push_back(render_id(id_kind::route_table, t._id));
                }
                return out;
            }
            for (const auto& r : t._routes) {
                const bool destination =
                    (n == "route.destination-cidr-block" && r._family == 4) ||
                    (n == "route.destination-ipv6-cidr-block" && r._family == 6);
                if (destination) {
                    out.push_back(vpc_detail::route_destination(r));
                } else if (n == "route.network-interface-id" &&
                           r._target == route_target::network_interface) {
                    out.push_back(render_id(id_kind::network_interface, r._interface_id));
                } else if (n == "route.instance-id" && r._instance_id != 0) {
                    out.push_back(render_id(id_kind::instance, r._instance_id));
                } else if (n == "route.gateway-id" && r._target == route_target::local) {
                    out.emplace_back("local");
                } else if (n == "route.state") {
                    out.emplace_back(sm.route_active(r) ? "active" : "blackhole");
                } else if (n == "route.origin") {
                    out.emplace_back(r._origin == route_origin::create_route_table
                                         ? "CreateRouteTable"
                                         : "CreateRoute");
                }
            }
            return out;
        };
        return describe<route_table_record>(
            ctx, p, "RouteTableId", id_kind::route_table, "InvalidRouteTableID.NotFound",
            "routeTable",
            {"association.main", "association.route-table-association-id",
             "association.route-table-id", "association.subnet-id", "owner-id", "route-table-id",
             "route.destination-cidr-block", "route.destination-ipv6-cidr-block",
             "route.gateway-id", "route.instance-id", "route.network-interface-id", "route.origin",
             "route.state", "tag:", "tag-key", "tag-value", "vpc-id"},
            100,
            [](const network_state_machine& sm) {
                std::vector<const route_table_record*> out;
                for (const auto& [_, t] : sm.tables()) {
                    out.push_back(&t);
                }
                return out;
            },
            fields,
            [this](auto& w, const network_state_machine& sm, const route_table_record& t) {
                write_table(w, sm, t);
            });
    }

    auto describe_interfaces(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto fields = [](const network_state_machine& sm, const interface_record& i,
                               std::string_view n) -> std::vector<std::string> {
            if (n == "network-interface-id") {
                return {render_id(id_kind::network_interface, i._id)};
            }
            if (n == "subnet-id") {
                return {render_id(id_kind::subnet, i._subnet_id)};
            }
            if (n == "vpc-id") {
                return {render_id(id_kind::vpc, i._vpc_id)};
            }
            if (n == "availability-zone") {
                return {sm.subnets().at(i._subnet_id)._zone};
            }
            if (n == "status") {
                return {i._attachment ? "in-use" : "available"};
            }
            if (n == "mac-address") {
                return {vpc_detail::mac_text(i._mac)};
            }
            if (n == "private-ip-address") {
                return {vpc_detail::text4(i._ipv4.front())};
            }
            if (n == "addresses.private-ip-address") {
                std::vector<std::string> out;
                for (const auto a : i._ipv4) {
                    out.push_back(vpc_detail::text4(a));
                }
                return out;
            }
            if (n == "ipv6-addresses.ipv6-address") {
                std::vector<std::string> out;
                for (const auto& a : i._ipv6) {
                    out.push_back(vpc_detail::text6(a));
                }
                return out;
            }
            if (n == "description") {
                return {i._description};
            }
            if (n == "owner-id") {
                return {i._account};
            }
            if (n == "source-dest-check") {
                return {i._source_dest_check ? "true" : "false"};
            }
            if (n == "interface-type") {
                return {"interface"};
            }
            if (n == "requester-managed") {
                return {"false"};
            }
            if (!i._attachment) {
                return {};
            }
            if (n == "attachment.instance-id") {
                return {render_id(id_kind::instance, i._attachment->_instance_id)};
            }
            if (n == "attachment.attachment-id") {
                return {render_id(id_kind::network_interface_attachment,
                                  i._attachment->_attachment_id)};
            }
            if (n == "attachment.device-index") {
                return {std::to_string(i._attachment->_device_index)};
            }
            return {"attached"};  // attachment.status
        };
        return describe<interface_record>(
            ctx, p, "NetworkInterfaceId", id_kind::network_interface,
            "InvalidNetworkInterfaceID.NotFound", "networkInterface",
            {"addresses.private-ip-address",
             "attachment.attachment-id",
             "attachment.device-index",
             "attachment.instance-id",
             "attachment.status",
             "availability-zone",
             "description",
             "interface-type",
             "ipv6-addresses.ipv6-address",
             "mac-address",
             "network-interface-id",
             "owner-id",
             "private-ip-address",
             "requester-managed",
             "source-dest-check",
             "status",
             "subnet-id",
             "tag:",
             "tag-key",
             "tag-value",
             "vpc-id"},
            1000,
            [](const network_state_machine& sm) {
                std::vector<const interface_record*> out;
                for (const auto& [_, i] : sm.interfaces()) {
                    out.push_back(&i);
                }
                return out;
            },
            fields,
            [this](auto& w, const network_state_machine& sm, const interface_record& i) {
                write_interface(w, sm, i);
            });
    }

    // ---- VPCs -----------------------------------------------------------------------------

    [[nodiscard]] auto render_vpc(std::uint64_t id) const -> std::string {
        return read_state([&](const network_state_machine& sm) {
            aws_query::xml_writer w;
            if (const auto* v = sm.find_vpc(id)) {
                w.open("vpc");
                write_vpc(w, sm, *v);
                w.close();
            }
            return w.str();
        });
    }

    auto create_vpc(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto cidr = vpc_detail::parse_cidr4(*p.get("CidrBlock"));
        const auto six = p.boolean("AmazonProvidedIpv6CidrBlock");
        auto tags = create_tags_of(p, "vpc");
        auto id =
            create_vpc_record(ctx._principal.account, *cidr, six->value_or(false), false, *tags);
        if (!id) {
            return id.err();
        }
        return render_vpc(*id);
    }

    auto create_default_vpc(call_context& ctx, const aws_ec2::params&) -> result_xml {
        const auto& account = ctx._principal.account;
        auto current = ensure_default_vpc(account);
        if (!current) {
            return current.err();
        }
        const bool live = *current != 0 && read_state([&](const network_state_machine& sm) {
            return sm.find_vpc(*current) != nullptr;
        });
        if (live) {
            return aws_ec2::make_error("DefaultVpcAlreadyExists",
                                       "A Default VPC already exists for this account in this "
                                       "region.");
        }
        auto made = make_default_vpc(account, *current);
        if (!made) {
            return made.err();
        }
        return render_vpc(*made);
    }

    auto delete_vpc(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        auto r = submit(delete_vpc_command{ctx._principal.account, id});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto associate_vpc_cidr(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        auto six = p.boolean("AmazonProvidedIpv6CidrBlock");
        if (!six) {
            return six.err();
        }
        const auto cidr_text = p.get("CidrBlock");
        if (six->value_or(false) == cidr_text.has_value()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Exactly one of CidrBlock and AmazonProvidedIpv6CidrBlock "
                                       "must be given.");
        }
        for (const auto* name : {"Ipv6CidrBlock", "Ipv6Pool", "Ipv4IpamPoolId", "Ipv6IpamPoolId"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) + " is not supported.");
            }
        }
        auto assoc = one_id(id_kind::vpc_cidr_association);
        if (!assoc) {
            return assoc.err();
        }
        associate_vpc_cidr_command c{ctx._principal.account, vpc, *assoc};
        if (cidr_text) {
            const auto cidr = vpc_detail::parse_cidr4(*cidr_text);
            if (!cidr) {
                return vpc_detail::invalid("Value (" + std::string(*cidr_text) +
                                           ") for parameter cidrBlock is invalid.");
            }
            c._cidr = *cidr;
        } else {
            const auto vni = read_state([&](const network_state_machine& sm) -> std::uint32_t {
                const auto* v = sm.find_vpc(vpc);
                return v == nullptr ? 0 : v->_vni;
            });
            c._ipv6 = vpc_ipv6_block(vni);
        }
        auto r = submit(c);
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("vpcId", render_id(id_kind::vpc, vpc));
        if (c._ipv6) {
            w.open("ipv6CidrBlockAssociation");
            write_vpc_ipv6(w, ipv6_block{*assoc, *c._ipv6}, "associating");
            w.close();
        } else {
            w.open("cidrBlockAssociation")
                .element("associationId", render_id(id_kind::vpc_cidr_association, *assoc))
                .element("cidrBlock", vpc_detail::text4(c._cidr))
                .open("cidrBlockState")
                .element("state", "associating")
                .close()
                .close();
        }
        return w.str();
    }

    auto disassociate_vpc_cidr(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "AssociationId", id_kind::vpc_cidr_association);
        // What it was, for the answer.
        struct before {
            std::uint64_t _vpc = 0;
            std::optional<ipv4_cidr> _four;
            std::optional<ipv6_block> _six;
        };
        const auto b = read_state([&](const network_state_machine& sm) {
            before out;
            for (const auto& [vid, v] : sm.vpcs()) {
                if (v._account != ctx._principal.account) {
                    continue;
                }
                for (const auto& blk : v._ipv4) {
                    if (blk._association_id == id) {
                        out = {vid, blk._cidr, std::nullopt};
                    }
                }
                if (v._ipv6 && v._ipv6->_association_id == id) {
                    out = {vid, std::nullopt, v._ipv6};
                }
            }
            return out;
        });
        auto r = submit(disassociate_vpc_cidr_command{ctx._principal.account, id});
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("vpcId", render_id(id_kind::vpc, b._vpc));
        if (b._six) {
            w.open("ipv6CidrBlockAssociation");
            write_vpc_ipv6(w, *b._six, "disassociating");
            w.close();
        } else if (b._four) {
            w.open("cidrBlockAssociation")
                .element("associationId", render_id(id_kind::vpc_cidr_association, id))
                .element("cidrBlock", vpc_detail::text4(*b._four))
                .open("cidrBlockState")
                .element("state", "disassociating")
                .close()
                .close();
        }
        return w.str();
    }

    // ---- subnets ------------------------------------------------------------------------------

    [[nodiscard]] auto render_subnet(std::uint64_t id) const -> std::string {
        return read_state([&](const network_state_machine& sm) {
            aws_query::xml_writer w;
            if (const auto* s = sm.find_subnet(id)) {
                w.open("subnet");
                write_subnet(w, *s);
                w.close();
            }
            return w.str();
        });
    }

    auto create_subnet(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
        auto in = *subnet_inputs(p);
        auto tags = *create_tags_of(p, "subnet");
        auto sid = one_id(id_kind::subnet);
        if (!sid) {
            return sid.err();
        }
        create_subnet_command c{ctx._principal.account, *sid, vpc, in._zone, in._cidr};
        if (in._ipv6) {
            auto assoc = one_id(id_kind::subnet_cidr_association);
            if (!assoc) {
                return assoc.err();
            }
            c._ipv6 = ipv6_block{*assoc, *in._ipv6};
        }
        c._tags = std::move(tags);
        auto r = submit(c);
        if (!r) {
            return r.err();
        }
        return render_subnet(*sid);
    }

    auto create_default_subnet(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto vpc = ensure_default_vpc(ctx._principal.account);
        if (!vpc) {
            return vpc.err();
        }
        const auto zone = p.get("AvailabilityZone");
        const auto zid = p.get("AvailabilityZoneId");
        std::optional<std::size_t> index;
        for (std::size_t z = 0; z < _region._zones.size(); ++z) {
            if ((zone && _region._zones.at(z)._name == *zone) ||
                (zid && _region._zones.at(z)._id == *zid)) {
                index = z;
            }
        }
        if (!index) {
            return vpc_detail::invalid("The availability zone is invalid.");
        }
        const auto state = read_state([&](const network_state_machine& sm) {
            std::pair<bool, bool> out{false, false};  // VPC live, zone has a default subnet
            if (const auto* v = sm.find_vpc(*vpc)) {
                out.first = true;
                for (const auto s : v->_subnets) {
                    const auto& rec = sm.subnets().at(s);
                    if (rec._default_for_az && rec._zone == _region._zones.at(*index)._name) {
                        out.second = true;
                    }
                }
            }
            return out;
        });
        if (!state.first) {
            return aws_ec2::make_error("DefaultVpcDoesNotExist", "No default VPC for this user.");
        }
        if (state.second) {
            return aws_ec2::make_error("DefaultSubnetAlreadyExistsInAvailabilityZone",
                                       "A default subnet already exists in this availability "
                                       "zone.");
        }
        const auto cidr = *vpc_detail::parse_cidr4(_config._default_cidr);
        const auto block = static_cast<std::uint32_t>(*index)
                           << (32U - _config._default_subnet_length);
        auto sid = one_id(id_kind::subnet);
        if (!sid) {
            return sid.err();
        }
        auto r = submit(
            create_subnet_command{ctx._principal.account,
                                  *sid,
                                  *vpc,
                                  _region._zones.at(*index)._name,
                                  ipv4_cidr{cidr._prefix | block, _config._default_subnet_length},
                                  std::nullopt,
                                  true,
                                  {}});
        if (!r) {
            return r.err();
        }
        return render_subnet(*sid);
    }

    auto delete_subnet(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto r = submit(delete_subnet_command{
            ctx._principal.account, *vpc_detail::required_id(p, "SubnetId", id_kind::subnet)});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto modify_subnet(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        for (const auto& [k, v] : p.all()) {
            if (k == "Action" || k == "Version" || k == "SubnetId" ||
                k == "AssignIpv6AddressOnCreation.Value" ||
                (k == "MapPublicIpOnLaunch.Value" && v == "false")) {
                continue;
            }
            return vpc_detail::unsupported("The subnet attribute " + k.substr(0, k.find('.')) +
                                           " is not supported.");
        }
        const auto six = p.boolean("AssignIpv6AddressOnCreation.Value");
        if (!six) {
            return six.err();
        }
        if (!*six) {
            return std::string(aws_ec2::return_true);
        }
        auto r = submit(modify_subnet_command{ctx._principal.account, id, **six});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto associate_subnet_cidr(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id = *vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
        auto text = vpc_detail::required(p, "Ipv6CidrBlock");
        if (!text) {
            return text.err();
        }
        const auto c6 = vpc_detail::parse_cidr6(*text);
        if (!c6 || c6->_length != k_subnet_ipv6_length) {
            return vpc_detail::invalid("The IPv6 CIDR block of a subnet must be a /64.");
        }
        auto assoc = one_id(id_kind::subnet_cidr_association);
        if (!assoc) {
            return assoc.err();
        }
        auto r =
            submit(associate_subnet_cidr_command{ctx._principal.account, id, *assoc, c6->_prefix});
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("subnetId", render_id(id_kind::subnet, id))
            .open("ipv6CidrBlockAssociation")
            .element("associationId", render_id(id_kind::subnet_cidr_association, *assoc))
            .element("ipv6CidrBlock", vpc_detail::text6(c6->_prefix, k_subnet_ipv6_length))
            .open("ipv6CidrBlockState")
            .element("state", "associating")
            .close()
            .close();
        return w.str();
    }

    auto disassociate_subnet_cidr(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        const auto id =
            *vpc_detail::required_id(p, "AssociationId", id_kind::subnet_cidr_association);
        const auto before = read_state([&](const network_state_machine& sm) {
            std::pair<std::uint64_t, ipv6_address> out{0, {}};
            for (const auto& [sid, s] : sm.subnets()) {
                if (s._account == ctx._principal.account && s._ipv6 &&
                    s._ipv6->_association_id == id) {
                    out = {sid, s._ipv6->_prefix};
                }
            }
            return out;
        });
        auto r = submit(disassociate_subnet_cidr_command{ctx._principal.account, id});
        if (!r) {
            return r.err();
        }
        aws_query::xml_writer w;
        w.element("subnetId", render_id(id_kind::subnet, before.first))
            .open("ipv6CidrBlockAssociation")
            .element("associationId", render_id(id_kind::subnet_cidr_association, id))
            .element("ipv6CidrBlock", vpc_detail::text6(before.second, k_subnet_ipv6_length))
            .open("ipv6CidrBlockState")
            .element("state", "disassociating")
            .close()
            .close();
        return w.str();
    }

    // ---- route tables
    // ----------------------------------------------------------------------------

    auto create_route_table(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        return with_token(ctx, p, [&]() -> result_xml {
            const auto vpc = *vpc_detail::required_id(p, "VpcId", id_kind::vpc);
            auto tid = one_id(id_kind::route_table);
            if (!tid) {
                return tid.err();
            }
            auto r = submit(create_route_table_command{ctx._principal.account, *tid, vpc,
                                                       *create_tags_of(p, "route-table")});
            if (!r) {
                return r.err();
            }
            return read_state([&](const network_state_machine& sm) {
                aws_query::xml_writer w;
                w.open("routeTable");
                write_table(w, sm, *sm.find_table(*tid));
                w.close();
                if (const auto t = p.get("ClientToken")) {
                    w.element("clientToken", *t);
                }
                return w.str();
            });
        });
    }

    auto delete_table(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto r = submit(delete_route_table_command{
            ctx._principal.account,
            *vpc_detail::required_id(p, "RouteTableId", id_kind::route_table)});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    static auto association_answer(std::string_view name, std::uint64_t id) -> std::string {
        aws_query::xml_writer w;
        w.element(name, render_id(id_kind::route_table_association, id))
            .open("associationState")
            .element("state", "associated")
            .close();
        return w.str();
    }

    auto associate_table(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto assoc = one_id(id_kind::route_table_association);
        if (!assoc) {
            return assoc.err();
        }
        auto r = submit(associate_route_table_command{
            ctx._principal.account, *assoc,
            *vpc_detail::required_id(p, "RouteTableId", id_kind::route_table),
            *vpc_detail::required_id(p, "SubnetId", id_kind::subnet)});
        if (!r) {
            return r.err();
        }
        return association_answer("associationId", *assoc);
    }

    auto disassociate_table(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto r = submit(disassociate_route_table_command{
            ctx._principal.account,
            *vpc_detail::required_id(p, "AssociationId", id_kind::route_table_association)});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto replace_association(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto assoc = one_id(id_kind::route_table_association);
        if (!assoc) {
            return assoc.err();
        }
        auto r = submit(replace_route_table_association_command{
            ctx._principal.account,
            *vpc_detail::required_id(p, "AssociationId", id_kind::route_table_association), *assoc,
            *vpc_detail::required_id(p, "RouteTableId", id_kind::route_table)});
        if (!r) {
            return r.err();
        }
        return association_answer("newAssociationId", *assoc);
    }

    /// A route's destination and target from CreateRoute / ReplaceRoute /
    /// DeleteRoute parameters.
    auto route_inputs(const call_context& ctx, const aws_ec2::params& p, bool target)
        -> aws_ec2::result<put_route_command> {
        put_route_command c;
        c._account = ctx._principal.account;
        c._table_id = *vpc_detail::required_id(p, "RouteTableId", id_kind::route_table);
        const auto four = p.get("DestinationCidrBlock");
        const auto six = p.get("DestinationIpv6CidrBlock");
        if (p.has("DestinationPrefixListId")) {
            return vpc_detail::unsupported("Prefix list destinations are not supported.");
        }
        if (four.has_value() == six.has_value()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Exactly one of DestinationCidrBlock and "
                                       "DestinationIpv6CidrBlock must be given.");
        }
        if (four) {
            const auto d = vpc_detail::parse_cidr4(*four);
            if (!d) {
                return vpc_detail::invalid("Value (" + std::string(*four) +
                                           ") for parameter destinationCidrBlock is invalid.");
            }
            c._family = 4;
            c._prefix = vpc_detail::route_prefix4(d->_prefix);
            c._length = d->_length;
        } else {
            const auto d = vpc_detail::parse_cidr6(*six);
            if (!d) {
                return vpc_detail::invalid("Value (" + std::string(*six) +
                                           ") for parameter destinationIpv6CidrBlock is invalid.");
            }
            c._family = 6;
            c._prefix = d->_prefix;
            c._length = d->_length;
        }
        if (!target) {
            return c;
        }
        for (const auto* name :
             {"GatewayId", "NatGatewayId", "EgressOnlyInternetGatewayId", "TransitGatewayId",
              "LocalGatewayId", "CarrierGatewayId", "VpcPeeringConnectionId", "VpcEndpointId",
              "CoreNetworkArn", "OdbNetworkArn"}) {
            if (p.has(name)) {
                return vpc_detail::unsupported(std::string(name) +
                                               " route targets are not supported yet; route to "
                                               "a network interface or an instance.");
            }
        }
        const auto nic = p.get("NetworkInterfaceId");
        const auto inst = p.get("InstanceId");
        if (nic.has_value() == inst.has_value()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Exactly one of NetworkInterfaceId and InstanceId must be "
                                       "given.");
        }
        if (nic) {
            auto id = vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface);
            if (!id) {
                return id.err();
            }
            c._interface_id = *id;
        } else {
            auto id = vpc_detail::required_id(p, "InstanceId", id_kind::instance);
            if (!id) {
                return id.err();
            }
            c._instance_id = *id;
        }
        return c;
    }

    auto put_route(call_context& ctx, const aws_ec2::params& p, bool replace) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto in = route_inputs(ctx, p, true);
        if (!in) {
            return in.err();
        }
        auto c = *in;
        c._replace = replace;
        auto r = submit(c);
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    auto create_route(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return put_route(ctx, p, false);
    }
    auto replace_route(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return put_route(ctx, p, true);
    }

    auto delete_route(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto c = route_inputs(ctx, p, false);
        if (!c) {
            return c.err();
        }
        auto r = submit(
            delete_route_command{c->_account, c->_table_id, c->_family, c->_prefix, c->_length});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }

    // ---- network interfaces
    // ------------------------------------------------------------------------

    auto create_interface(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        return with_token(ctx, p, [&]() -> result_xml {
            const auto subnet = *vpc_detail::required_id(p, "SubnetId", id_kind::subnet);
            auto in = *interface_inputs(p);
            auto nid = one_id(id_kind::network_interface);
            if (!nid) {
                return nid.err();
            }
            const auto mac = _store.catalog(allocate_mac_command{});
            if (!mac) {
                return vpc_detail::unavailable();
            }
            if (mac->_status != catalog_status::ok) {
                return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                           "The region has run out of MAC addresses.");
            }
            create_interface_command c;
            c._account = ctx._principal.account;
            c._interface_id = *nid;
            c._subnet_id = subnet;
            c._mac = mac->_first;
            c._description = std::string(p.get("Description").value_or(""));
            c._ipv4 = in._ipv4;
            c._ipv4_count = in._ipv4_count;
            c._ipv6 = in._ipv6;
            c._ipv6_count = in._ipv6_count;
            c._ipv6_subnet_default = !in._ipv6_given;
            c._tags = *create_tags_of(p, "network-interface");
            auto r = submit(c);
            if (!r) {
                return r.err();
            }
            return read_state([&](const network_state_machine& sm) {
                aws_query::xml_writer w;
                w.open("networkInterface");
                write_interface(w, sm, *sm.find_interface(*nid));
                w.close();
                if (const auto t = p.get("ClientToken")) {
                    w.element("clientToken", *t);
                }
                return w.str();
            });
        });
    }

    auto delete_interface(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        if (auto e = ensure_default(ctx)) {
            return *e;
        }
        auto r = submit(delete_interface_command{
            ctx._principal.account,
            *vpc_detail::required_id(p, "NetworkInterfaceId", id_kind::network_interface)});
        if (!r) {
            return r.err();
        }
        return std::string(aws_ec2::return_true);
    }
};

}  // namespace kythira::ec2
