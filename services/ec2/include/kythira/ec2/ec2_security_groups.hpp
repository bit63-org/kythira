// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_security_groups.hpp
/// @brief Security group records, rules and their EC2 normalisation, as the
///        network group stores them (`.kiro/specs/ec2-compatible-api/` task
///        17b, design "Security groups", Requirements 20.1-20.6).
///
/// ### Where groups live
///
/// A group belongs to one VPC and sits in that VPC's network group
/// (`ec2_network_group.hpp`), next to the interfaces that are its members,
/// so a rule change and the mapping change it may need commit together.
/// Nothing here relates two VPCs: a rule naming a group of another VPC is
/// refused before it reaches the group.
///
/// ### Rules
///
/// One stored rule is one EC2 security group rule (`sgr-`): a direction,
/// a protocol (or all), a port range or ICMP type and code, and one peer
/// (an IPv4 CIDR, an IPv6 CIDR or a group of the same VPC). An
/// `IpPermissions` entry with several peers is several rules. A rule's
/// identity is everything but its ID and description, in EC2's normalised
/// form, so the same permission given twice is a duplicate however it was
/// spelled (`6` and `tcp`, a protocol without ports and the same protocol
/// with `-1`). Rules keep that key order, which is also the order
/// antikythera's `SecurityPolicy` frame wants within a group's direction.
///
/// ### Limits
///
/// The quotas that depend on an account's settings (rules per group,
/// groups per interface) travel in the command, so every replica applies
/// the same numbers (Requirement 20.4).

#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace kythira::ec2 {

// ---- limits -----------------------------------------------------------------

/// EC2's default quotas (Requirement 20.4), settable per account.
struct security_group_limits {
    std::uint32_t _rules_per_group = 60;      ///< per direction
    std::uint32_t _groups_per_interface = 5;  ///< at most k_max_groups_per_interface
    friend auto operator==(const security_group_limits&, const security_group_limits&)
        -> bool = default;
};

inline constexpr std::uint32_t k_max_groups_per_interface = 16;
/// Rules per direction across one interface's groups.
inline constexpr std::size_t k_max_interface_rules = 1000;
/// The bounds of one server's `SecurityPolicy` frame (Requirement 20.10).
inline constexpr std::size_t k_max_policy_groups = 1024;
inline constexpr std::size_t k_max_policy_rules = 4096;
inline constexpr std::size_t k_max_policy_members = 4096;
inline constexpr std::size_t k_max_policy_memberships = 16384;
inline constexpr std::size_t k_max_policy_tracking = 1024;

inline constexpr std::size_t k_max_group_name = 255;
inline constexpr std::size_t k_max_group_description = 255;

// ---- connection tracking ----------------------------------------------------------

/// `ConnectionTrackingSpecification` (Requirement 20.6), in seconds.
struct connection_tracking {
    std::uint32_t _tcp_established = 432'000;
    std::uint16_t _udp_stream = 180;
    std::uint16_t _udp = 30;
    friend auto operator==(const connection_tracking&, const connection_tracking&)
        -> bool = default;
};

[[nodiscard]] inline auto check_tracking(const connection_tracking& t)
    -> std::optional<aws_ec2::error> {
    if (t._tcp_established < 60 || t._tcp_established > 432'000) {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                   "TcpEstablishedTimeout must be between 60 and 432000 seconds.");
    }
    if (t._udp_stream < 60 || t._udp_stream > 180) {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                   "UdpStreamTimeout must be between 60 and 180 seconds.");
    }
    if (t._udp < 30 || t._udp > 60) {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                   "UdpTimeout must be between 30 and 60 seconds.");
    }
    return std::nullopt;
}

// ---- rules ----------------------------------------------------------------------

enum class rule_direction : std::uint8_t {
    ingress,
    egress,
};
inline constexpr std::uint8_t k_max_rule_direction =
    static_cast<std::uint8_t>(rule_direction::egress);

inline constexpr std::uint8_t k_protocol_icmp = 1;
inline constexpr std::uint8_t k_protocol_tcp = 6;
inline constexpr std::uint8_t k_protocol_udp = 17;
inline constexpr std::uint8_t k_protocol_icmpv6 = 58;
/// A rule peer's family: an IPv4 or IPv6 CIDR, or a group.
inline constexpr std::uint8_t k_peer_group = 0;

struct security_group_rule {
    std::uint64_t _id = 0;  ///< sgr-
    rule_direction _direction = rule_direction::ingress;
    bool _all_protocols = false;  ///< `-1`
    std::uint8_t _protocol = 0;   ///< with `_all_protocols` false
    /// Ports (TCP, UDP) or ICMP type and code, -1 for any; -1 and -1 for
    /// every other protocol, as EC2 shows them.
    std::int32_t _from = -1;
    std::int32_t _to = -1;
    std::uint8_t _family = 4;                ///< 4, 6 or k_peer_group
    std::array<std::uint8_t, 16> _prefix{};  ///< IPv4 in the first four bytes
    std::uint8_t _length = 0;
    std::uint64_t _peer_group = 0;  ///< with k_peer_group
    std::string _description{};
    friend auto operator==(const security_group_rule&, const security_group_rule&)
        -> bool = default;

    /// Everything but the ID and description: what makes two rules the same.
    [[nodiscard]] auto key() const {
        return std::tuple(_direction, _all_protocols, _protocol, _from, _to, _family, _prefix,
                          _length, _peer_group);
    }
};

[[nodiscard]] inline auto same_rule(const security_group_rule& a, const security_group_rule& b)
    -> bool {
    return a.key() == b.key();
}

[[nodiscard]] inline auto rule_less(const security_group_rule& a, const security_group_rule& b)
    -> bool {
    return a.key() < b.key();
}

/// EC2's name for a protocol as `DescribeSecurityGroupRules` shows it.
[[nodiscard]] inline auto protocol_name(const security_group_rule& r) -> std::string {
    if (r._all_protocols) {
        return "-1";
    }
    switch (r._protocol) {
        case k_protocol_tcp:
            return "tcp";
        case k_protocol_udp:
            return "udp";
        case k_protocol_icmp:
            return "icmp";
        case k_protocol_icmpv6:
            return "icmpv6";
        default:
            return std::to_string(r._protocol);
    }
}

namespace security_detail {

[[nodiscard]] inline auto invalid(std::string message) -> aws_ec2::error {
    return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(message));
}

[[nodiscard]] inline auto bits_clear(const std::array<std::uint8_t, 16>& p, std::uint8_t length)
    -> bool {
    for (std::size_t i = 0; i < p.size(); ++i) {
        const std::size_t bit = i * 8;
        if (bit >= length) {
            if (p.at(i) != 0) {
                return false;
            }
        } else if (bit + 8 > length) {
            const auto keep = static_cast<std::uint8_t>(0xFFU << (8U - (length - bit)));
            if ((p.at(i) & static_cast<std::uint8_t>(~keep)) != 0) {
                return false;
            }
        }
    }
    return true;
}

}  // namespace security_detail

/// Parses an `IpProtocol` value into `r` (EC2 accepts the names, `-1` and
/// protocol numbers 0-255; `6`, `17`, `1` and `58` read as their names).
[[nodiscard]] inline auto parse_protocol(std::string_view text, security_group_rule& r)
    -> std::optional<aws_ec2::error> {
    r._all_protocols = false;
    if (text == "-1" || text == "all") {
        r._all_protocols = true;
        r._protocol = 0;
        return std::nullopt;
    }
    if (text == "tcp") {
        r._protocol = k_protocol_tcp;
        return std::nullopt;
    }
    if (text == "udp") {
        r._protocol = k_protocol_udp;
        return std::nullopt;
    }
    if (text == "icmp") {
        r._protocol = k_protocol_icmp;
        return std::nullopt;
    }
    if (text == "icmpv6") {
        r._protocol = k_protocol_icmpv6;
        return std::nullopt;
    }
    unsigned value = 0;
    bool digits = !text.empty() && text.size() <= 3;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            digits = false;
            break;
        }
        value = (value * 10) + static_cast<unsigned>(c - '0');
    }
    if (!digits || value > 255) {
        return security_detail::invalid("Invalid value '" + std::string(text) +
                                        "' for IP protocol. Unknown protocol.");
    }
    r._protocol = static_cast<std::uint8_t>(value);
    return std::nullopt;
}

/// Checks a rule's ports and ICMP fields against its protocol and peer and
/// brings it to EC2's normal form (Requirement 20.3): all protocols and
/// protocols without ports carry -1 and -1; TCP and UDP need both ports,
/// 0-65535 and in order; ICMP's type and code are -1 or 0-255, a code
/// needing a type. `from`/`to` are what the caller gave (nullopt when
/// absent). The peer is checked too: a CIDR without host bits, and ICMP
/// only with an IPv4 peer, ICMPv6 only with an IPv6 one, as antikythera's
/// frame requires.
[[nodiscard]] inline auto normalise_rule(security_group_rule& r, std::optional<std::int32_t> from,
                                         std::optional<std::int32_t> to)
    -> std::optional<aws_ec2::error> {
    using security_detail::invalid;
    if (r._family == 4 || r._family == 6) {
        const std::uint8_t max = r._family == 4 ? 32 : 128;
        if (r._length > max ||
            (r._family == 4 &&
             !std::all_of(r._prefix.begin() + 4, r._prefix.end(), [](auto b) { return b == 0; }))) {
            return invalid("The CIDR block is malformed.");
        }
        if (!security_detail::bits_clear(r._prefix, r._length)) {
            return invalid("The CIDR block is malformed: it has bits set past its prefix length.");
        }
    } else if (r._family == k_peer_group) {
        if (r._peer_group == 0) {
            return invalid("The rule names no group.");
        }
    } else {
        return invalid("The rule's peer is not a CIDR or a group.");
    }
    if (r._all_protocols) {
        r._protocol = 0;
        r._from = -1;
        r._to = -1;
        return std::nullopt;
    }
    if (r._protocol == k_protocol_tcp || r._protocol == k_protocol_udp) {
        if (!from || !to) {
            return invalid(
                "Invalid value 'Must specify both from and to ports with TCP/UDP.' for "
                "portRange");
        }
        // EC2 reads -1 to -1 on TCP or UDP as every port.
        if (*from == -1 && *to == -1) {
            r._from = 0;
            r._to = 65535;
            return std::nullopt;
        }
        if (*from < 0 || *from > 65535 || *to < 0 || *to > 65535) {
            return invalid("Invalid value for portRange. Must be between 0 and 65535.");
        }
        if (*from > *to) {
            return invalid(
                "Invalid value for portRange. The from port must not exceed the to "
                "port.");
        }
        r._from = *from;
        r._to = *to;
        return std::nullopt;
    }
    if (r._protocol == k_protocol_icmp || r._protocol == k_protocol_icmpv6) {
        const auto type = from.value_or(-1);
        const auto code = to.value_or(-1);
        if (type < -1 || type > 255 || code < -1 || code > 255) {
            return invalid("Invalid value for ICMP type or code. Must be -1 or 0-255.");
        }
        if (type == -1 && code != -1) {
            return invalid("Invalid value for ICMP code: a code needs a type.");
        }
        if (r._family == 4 && r._protocol == k_protocol_icmpv6) {
            return invalid("The protocol icmpv6 needs an IPv6 CIDR or a group.");
        }
        if (r._family == 6 && r._protocol == k_protocol_icmp) {
            return invalid("The protocol icmp needs an IPv4 CIDR or a group; use icmpv6.");
        }
        r._from = type;
        r._to = code;
        return std::nullopt;
    }
    // Every other protocol covers every port, whatever was given.
    r._from = -1;
    r._to = -1;
    return std::nullopt;
}

/// EC2's text for a rule in its duplicate and not-found messages.
[[nodiscard]] inline auto rule_text(const security_group_rule& r, std::string_view peer)
    -> std::string {
    std::string out = "peer: " + std::string(peer) + ", ";
    if (r._all_protocols) {
        out += "ALL";
    } else {
        auto name = protocol_name(r);
        std::ranges::transform(name, name.begin(),
                               [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        out += name;
        if (r._from != -1 || r._to != -1) {
            out +=
                ", from port: " + std::to_string(r._from) + ", to port: " + std::to_string(r._to);
        }
    }
    return out + ", ALLOW";
}

// ---- groups ------------------------------------------------------------------------

struct security_group_record {
    std::uint64_t _id = 0;
    std::uint64_t _vpc_id = 0;
    std::string _account{};
    std::string _name{};
    std::string _description{};
    bool _default = false;
    /// Ingress and egress together, in rule_less order (direction first).
    std::vector<security_group_rule> _rules{};
    tag_map _tags{};
    friend auto operator==(const security_group_record&, const security_group_record&)
        -> bool = default;

    [[nodiscard]] auto count(rule_direction d) const -> std::size_t {
        return static_cast<std::size_t>(
            std::ranges::count(_rules, d, &security_group_rule::_direction));
    }
    [[nodiscard]] auto find_rule(std::uint64_t id) const -> const security_group_rule* {
        const auto it = std::ranges::find(_rules, id, &security_group_rule::_id);
        return it == _rules.end() ? nullptr : &*it;
    }
    [[nodiscard]] auto find_same(const security_group_rule& r) const -> const security_group_rule* {
        const auto it = std::ranges::find_if(
            _rules, [&r](const security_group_rule& x) { return same_rule(x, r); });
        return it == _rules.end() ? nullptr : &*it;
    }
    auto insert(security_group_rule r) -> void {
        _rules.insert(std::ranges::upper_bound(_rules, r, rule_less), std::move(r));
    }
};

// ---- codec ---------------------------------------------------------------------------

namespace security_codec {

inline auto put(codec::writer& w, const security_group_rule& r) -> void {
    w.u64(r._id).u8(static_cast<std::uint8_t>(r._direction)).boolean(r._all_protocols);
    w.u8(r._protocol).i64(r._from).i64(r._to).u8(r._family);
    for (const auto b : r._prefix) {
        w.u8(b);
    }
    w.u8(r._length).u64(r._peer_group).str(r._description);
}

inline auto get_rule(codec::reader& r) -> security_group_rule {
    security_group_rule x;
    x._id = r.u64();
    x._direction = r.enumeration<rule_direction>(k_max_rule_direction);
    x._all_protocols = r.boolean();
    x._protocol = r.u8();
    x._from = static_cast<std::int32_t>(r.i64());
    x._to = static_cast<std::int32_t>(r.i64());
    x._family = r.u8();
    for (auto& b : x._prefix) {
        b = r.u8();
    }
    x._length = r.u8();
    x._peer_group = r.u64();
    x._description = r.str();
    if (x._family != 4 && x._family != 6 && x._family != k_peer_group) {
        throw ec2_codec_error("ec2 codec: bad security group rule family");
    }
    return x;
}

/// A rule's least encoded size, for count checks.
inline constexpr std::size_t k_rule_min_bytes = 8 + 1 + 1 + 1 + 8 + 8 + 1 + 16 + 1 + 8 + 4;

inline auto put(codec::writer& w, const std::vector<security_group_rule>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& r : v) {
        put(w, r);
    }
}

inline auto get_rules(codec::reader& r) -> std::vector<security_group_rule> {
    std::vector<security_group_rule> v;
    for (auto n = r.count(k_rule_min_bytes); n > 0; --n) {
        v.push_back(get_rule(r));
    }
    return v;
}

inline auto put(codec::writer& w, const std::optional<connection_tracking>& t) -> void {
    w.boolean(t.has_value());
    if (t) {
        w.u32(t->_tcp_established).u16(t->_udp_stream).u16(t->_udp);
    }
}

inline auto get_tracking(codec::reader& r) -> std::optional<connection_tracking> {
    if (!r.boolean()) {
        return std::nullopt;
    }
    connection_tracking t;
    t._tcp_established = r.u32();
    t._udp_stream = r.u16();
    t._udp = r.u16();
    return t;
}

inline auto put(codec::writer& w, const security_group_limits& l) -> void {
    w.u32(l._rules_per_group).u32(l._groups_per_interface);
}

inline auto get_limits(codec::reader& r) -> security_group_limits {
    security_group_limits l;
    l._rules_per_group = r.u32();
    l._groups_per_interface = r.u32();
    return l;
}

inline auto put_ids(codec::writer& w, const std::vector<std::uint64_t>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto x : v) {
        w.u64(x);
    }
}

inline auto get_ids(codec::reader& r) -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> v;
    for (auto n = r.count(8); n > 0; --n) {
        v.push_back(r.u64());
    }
    return v;
}

}  // namespace security_codec

}  // namespace kythira::ec2
