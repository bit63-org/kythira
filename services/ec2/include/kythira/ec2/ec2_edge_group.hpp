// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_edge_group.hpp
/// @brief The regional `edge` group's state machine
///        (`.kiro/specs/ec2-compatible-api/` task 17a, design "Internet
///        gateways, public addresses and NAT", Requirements 19.3 and 19.8).
///
/// One raft group per region holds what the edge fleet and the public side
/// of EC2 need region-wide: internet gateways (which exist unattached, so
/// no VPC's network group can hold them), and, as task 17a goes on, the
/// public pools, Elastic IPs and their associations, NAT gateways and
/// their port blocks. Every committed change bumps the edge-table
/// `sequence` (Requirement 19.8), which the deltas and snapshots sent to
/// edge servers will carry.
///
/// ### Internet gateways
///
/// A gateway is made detached, attached to at most one VPC and a VPC has
/// at most one (`Resource.AlreadyAssociated` either way), and is deleted
/// only while detached (`DependencyViolation`). Attaching commits here
/// first and then in the VPC's network group (`attach_internet_gateway_
/// command`); detaching runs the other way, so a route never names a
/// gateway the edge does not route for. The account's quota (5 a region
/// by default, `InternetGatewayLimitExceeded`) travels in the create.
///
/// Callers allocate IDs from the catalog; a create whose ID exists is a
/// retried proposal and changes nothing, as in the other groups.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_network_group.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

namespace edge_detail {

/// The EC2 form of an ID, for messages (as the network group renders it).
[[nodiscard]] inline auto id_text(std::string_view prefix, std::uint64_t id) -> std::string {
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out(prefix);
    out.push_back('0');
    for (int s = 60; s >= 0; s -= 4) {
        out.push_back(hex[(id >> static_cast<unsigned>(s)) & 0xFU]);
    }
    return out;
}

}  // namespace edge_detail

struct internet_gateway_record {
    std::uint64_t _id = 0;  ///< igw-
    std::string _account{};
    std::uint64_t _vpc_id = 0;  ///< the attached VPC; 0 when detached
    tag_map _tags{};
    friend auto operator==(const internet_gateway_record&, const internet_gateway_record&)
        -> bool = default;
};

// ---- commands ---------------------------------------------------------------

struct create_internet_gateway_command {
    std::string _account{};
    std::uint64_t _gateway_id = 0;
    tag_map _tags{};
    std::uint32_t _limit = 5;  ///< the account's internet gateways a region
};
struct delete_internet_gateway_command {
    std::string _account{};
    std::uint64_t _gateway_id = 0;
};
struct attach_gateway_to_vpc_command {
    std::string _account{};
    std::uint64_t _gateway_id = 0;
    std::uint64_t _vpc_id = 0;
};
struct detach_gateway_from_vpc_command {
    std::string _account{};
    std::uint64_t _gateway_id = 0;
    std::uint64_t _vpc_id = 0;
};

using edge_command = std::variant<create_internet_gateway_command, delete_internet_gateway_command,
                                  attach_gateway_to_vpc_command, detach_gateway_from_vpc_command>;

struct edge_result {
    std::string _code{};
    std::string _message{};
    bool _duplicate = false;      ///< a retried proposal: nothing changed
    std::uint64_t _sequence = 0;  ///< the edge-table sequence after the command
    friend auto operator==(const edge_result&, const edge_result&) -> bool = default;

    [[nodiscard]] auto ok() const -> bool { return _code.empty(); }
    [[nodiscard]] auto error() const -> aws_ec2::error {
        return aws_ec2::make_error(_code, _message);
    }
};

inline constexpr std::uint8_t k_edge_command_version = 1;

[[nodiscard]] inline auto encode_command(const edge_command& c) -> std::vector<std::byte> {
    using namespace network_codec;
    codec::writer w;
    w.u8(k_edge_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, create_internet_gateway_command>) {
                w.str(v._account).u64(v._gateway_id);
                put(w, v._tags);
                w.u32(v._limit);
            } else if constexpr (std::is_same_v<T, delete_internet_gateway_command>) {
                w.str(v._account).u64(v._gateway_id);
            } else {
                w.str(v._account).u64(v._gateway_id).u64(v._vpc_id);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_edge_command(std::span<const std::byte> bytes) -> edge_command {
    using namespace network_codec;
    codec::reader r(bytes);
    if (r.u8() != k_edge_command_version) {
        throw ec2_codec_error("ec2 codec: unknown edge command version");
    }
    edge_command out;
    switch (r.u8()) {
        case 0: {
            create_internet_gateway_command c;
            c._account = r.str();
            c._gateway_id = r.u64();
            c._tags = get_tags(r);
            c._limit = r.u32();
            out = std::move(c);
            break;
        }
        case 1: {
            delete_internet_gateway_command c;
            c._account = r.str();
            c._gateway_id = r.u64();
            out = std::move(c);
            break;
        }
        case 2: {
            attach_gateway_to_vpc_command c;
            c._account = r.str();
            c._gateway_id = r.u64();
            c._vpc_id = r.u64();
            out = std::move(c);
            break;
        }
        case 3: {
            detach_gateway_from_vpc_command c;
            c._account = r.str();
            c._gateway_id = r.u64();
            c._vpc_id = r.u64();
            out = std::move(c);
            break;
        }
        default:
            throw ec2_codec_error("ec2 codec: unknown edge command");
    }
    r.expect_end("edge command");
    return out;
}

[[nodiscard]] inline auto encode_edge_result(const edge_result& res) -> std::vector<std::byte> {
    codec::writer w;
    w.str(res._code).str(res._message).boolean(res._duplicate).u64(res._sequence);
    return w.take();
}

[[nodiscard]] inline auto decode_edge_result(std::span<const std::byte> bytes) -> edge_result {
    codec::reader r(bytes);
    edge_result out;
    out._code = r.str();
    out._message = r.str();
    out._duplicate = r.boolean();
    out._sequence = r.u64();
    r.expect_end("edge result");
    return out;
}

// ---- the state machine --------------------------------------------------------

class edge_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        edge_command c;
        try {
            c = decode_edge_command(command);
        } catch (const ec2_codec_error&) {
            return encode_edge_result(fail(std::string(aws_ec2::codes::invalid_parameter_value),
                                           "The command does not decode."));
        }
        return encode_edge_result(std::visit([this](const auto& v) { return apply_one(v); }, c));
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        using namespace network_codec;
        codec::writer w;
        w.u8(k_snapshot_version).u64(_sequence);
        w.u32(static_cast<std::uint32_t>(_gateways.size()));
        for (const auto& [_, g] : _gateways) {
            w.str(g._account).u64(g._id).u64(g._vpc_id);
            put(w, g._tags);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        using namespace network_codec;
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown edge snapshot version");
        }
        const auto sequence = r.u64();
        std::map<std::uint64_t, internet_gateway_record> gateways;
        for (auto n = r.count(24); n > 0; --n) {
            internet_gateway_record g;
            g._account = r.str();
            g._id = r.u64();
            g._vpc_id = r.u64();
            g._tags = get_tags(r);
            gateways.emplace(g._id, std::move(g));
        }
        r.expect_end("edge snapshot");
        _sequence = sequence;
        _gateways = std::move(gateways);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto sequence() const -> std::uint64_t { return _sequence; }

    // ---- queries --------------------------------------------------------------

    [[nodiscard]] auto internet_gateways() const
        -> const std::map<std::uint64_t, internet_gateway_record>& {
        return _gateways;
    }
    /// The account's gateway, or nullptr (another account's reads as absent).
    [[nodiscard]] auto find_internet_gateway(std::uint64_t id, std::string_view account) const
        -> const internet_gateway_record* {
        const auto it = _gateways.find(id);
        return it == _gateways.end() || it->second._account != account ? nullptr : &it->second;
    }
    /// The gateway attached to `vpc_id`, or nullptr.
    [[nodiscard]] auto gateway_of_vpc(std::uint64_t vpc_id) const
        -> const internet_gateway_record* {
        for (const auto& [_, g] : _gateways) {
            if (g._vpc_id == vpc_id && vpc_id != 0) {
                return &g;
            }
        }
        return nullptr;
    }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    std::map<std::uint64_t, internet_gateway_record> _gateways{};
    std::uint64_t _sequence = 0;
    std::uint64_t _last_applied = 0;

    [[nodiscard]] static auto fail(std::string code, std::string message) -> edge_result {
        return {._code = std::move(code), ._message = std::move(message)};
    }
    [[nodiscard]] auto unchanged(bool duplicate) const -> edge_result {
        return {._duplicate = duplicate, ._sequence = _sequence};
    }
    auto changed() -> edge_result { return {._sequence = ++_sequence}; }

    [[nodiscard]] static auto not_found(std::uint64_t id) -> edge_result {
        return fail(
            "InvalidInternetGatewayID.NotFound",
            "The internetGateway ID '" + edge_detail::id_text("igw-", id) + "' does not exist");
    }

    auto mine(std::uint64_t id, std::string_view account) -> internet_gateway_record* {
        const auto it = _gateways.find(id);
        return it == _gateways.end() || it->second._account != account ? nullptr : &it->second;
    }

    auto apply_one(const create_internet_gateway_command& c) -> edge_result {
        if (_gateways.contains(c._gateway_id)) {
            return unchanged(true);
        }
        if (c._gateway_id == 0) {
            return fail(std::string(aws_ec2::codes::invalid_parameter_value),
                        "The gateway is missing an ID.");
        }
        std::size_t held = 0;
        for (const auto& [_, g] : _gateways) {
            held += g._account == c._account ? 1 : 0;
        }
        if (held >= c._limit) {
            return fail("InternetGatewayLimitExceeded",
                        "The maximum number of internet gateways has been reached.");
        }
        _gateways.emplace(c._gateway_id,
                          internet_gateway_record{c._gateway_id, c._account, 0, c._tags});
        return changed();
    }

    auto apply_one(const delete_internet_gateway_command& c) -> edge_result {
        const auto* g = mine(c._gateway_id, c._account);
        if (g == nullptr) {
            return not_found(c._gateway_id);
        }
        if (g->_vpc_id != 0) {
            return fail("DependencyViolation", "The internetGateway '" +
                                                   edge_detail::id_text("igw-", g->_id) +
                                                   "' has dependencies and cannot be deleted.");
        }
        _gateways.erase(c._gateway_id);
        return changed();
    }

    auto apply_one(const attach_gateway_to_vpc_command& c) -> edge_result {
        auto* g = mine(c._gateway_id, c._account);
        if (g == nullptr) {
            return not_found(c._gateway_id);
        }
        if (c._vpc_id == 0) {
            return fail(std::string(aws_ec2::codes::invalid_parameter_value),
                        "The VPC is missing an ID.");
        }
        if (g->_vpc_id == c._vpc_id) {
            return unchanged(true);  // the retried proposal
        }
        if (g->_vpc_id != 0) {
            return fail("Resource.AlreadyAssociated", "resource " +
                                                          edge_detail::id_text("igw-", g->_id) +
                                                          " is already attached to network " +
                                                          edge_detail::id_text("vpc-", g->_vpc_id));
        }
        if (const auto* other = gateway_of_vpc(c._vpc_id)) {
            return fail("Resource.AlreadyAssociated",
                        "network " + edge_detail::id_text("vpc-", c._vpc_id) +
                            " already has an internet gateway attached (" +
                            edge_detail::id_text("igw-", other->_id) + ")");
        }
        g->_vpc_id = c._vpc_id;
        return changed();
    }

    auto apply_one(const detach_gateway_from_vpc_command& c) -> edge_result {
        auto* g = mine(c._gateway_id, c._account);
        if (g == nullptr) {
            return not_found(c._gateway_id);
        }
        if (c._vpc_id == 0 || g->_vpc_id != c._vpc_id) {
            return fail("Gateway.NotAttached", "resource " + edge_detail::id_text("igw-", g->_id) +
                                                   " is not attached to network " +
                                                   edge_detail::id_text("vpc-", c._vpc_id));
        }
        g->_vpc_id = 0;
        return changed();
    }
};

/// Where the edge group's commands go: the local in-process group, or the
/// replicated one once `ec2_node` hosts it. A call that cannot be
/// committed in time answers nullopt.
class edge_store {
public:
    edge_store() = default;
    edge_store(const edge_store&) = delete;
    edge_store(edge_store&&) = delete;
    auto operator=(const edge_store&) -> edge_store& = delete;
    auto operator=(edge_store&&) -> edge_store& = delete;
    virtual ~edge_store() = default;

    virtual auto edge(const edge_command& c) -> std::optional<edge_result> = 0;
    virtual auto read_edge(const std::function<void(const edge_state_machine&)>& read) const
        -> void = 0;
};

}  // namespace kythira::ec2
