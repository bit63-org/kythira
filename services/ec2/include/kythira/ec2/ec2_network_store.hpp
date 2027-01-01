// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_network_store.hpp
/// @brief What the network operations need from the data layer
///        (`network_store`) and the parameter helpers they share
///        (`vpc_detail`): the VPC, subnet, route-table and interface
///        operations (`ec2_vpc_service.hpp`, task 10) and the security
///        group operations (`ec2_security_group_service.hpp`, task 17b).

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_client_token.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_edge_group.hpp>
#include <kythira/ec2/ec2_network_group.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// What the VPC operations need from the data layer: the catalog's
/// allocators, default VPCs and ClientToken index, and the network group.
/// A call that cannot be committed in time answers nullopt, which the
/// service turns into a retryable InternalError.
class network_store : public catalog_store {
public:
    [[nodiscard]] virtual auto default_vpc(std::string_view account) const -> std::uint64_t = 0;
    /// Proposes to the network group that holds (or will hold) `vpc_id`.
    virtual auto submit(const network_command& c) -> std::optional<network_result> = 0;
    /// Runs `read` over a consistent view of every network group.
    virtual auto read(const std::function<void(const network_state_machine&)>& read) const
        -> void = 0;
    /// The region's edge group (task 17a), or nullptr where it is not
    /// hosted yet; the gateway operations are then not served.
    virtual auto edge_group() -> edge_store* { return nullptr; }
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

[[nodiscard]] inline auto now_ms() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace vpc_detail

}  // namespace kythira::ec2
