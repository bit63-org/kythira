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
#include <set>
#include <algorithm>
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

/// An Elastic IP address's association with one private address of one
/// interface.
struct address_association {
    std::uint64_t _id = 0;  ///< eipassoc-
    std::uint64_t _interface_id = 0;
    std::uint64_t _vpc_id = 0;
    std::uint32_t _private_ip = 0;
    std::uint64_t _instance_id = 0;  ///< the interface's instance when made, for display
    friend auto operator==(const address_association&, const address_association&)
        -> bool = default;
};

/// An Elastic IP address (domain `vpc`) from the region's public pool.
struct address_record {
    std::uint64_t _id = 0;  ///< eipalloc-
    std::string _account{};
    std::uint32_t _public_ip = 0;
    tag_map _tags{};
    std::optional<address_association> _association{};
    friend auto operator==(const address_record&, const address_record&) -> bool = default;
};

/// A NAT gateway's life as `DescribeNatGateways` shows it.
enum class nat_state : std::uint8_t {
    pending,
    available,
    deleting,
    deleted,
    failed
};
inline constexpr std::uint8_t k_max_nat_state = static_cast<std::uint8_t>(nat_state::failed);

[[nodiscard]] inline auto nat_state_name(nat_state s) -> std::string_view {
    switch (s) {
        case nat_state::pending:
            return "pending";
        case nat_state::available:
            return "available";
        case nat_state::deleting:
            return "deleting";
        case nat_state::deleted:
            return "deleted";
        case nat_state::failed:
            return "failed";
    }
    return "failed";
}

/// A public NAT gateway (task 17a, Requirement 19.6). Its interface and
/// the entry routes name are in its VPC's network group; this record holds
/// what outlives the VPC's view: its state, its Elastic IP and tags. A
/// deleted or failed gateway stays visible for an hour, as EC2 shows it.
struct nat_gateway_record {
    std::uint64_t _id = 0;  ///< nat-
    std::string _account{};
    std::uint64_t _vpc_id = 0;
    std::uint64_t _subnet_id = 0;
    std::string _zone{};
    std::uint64_t _allocation_id = 0;
    std::uint64_t _association_id = 0;
    std::uint64_t _interface_id = 0;
    std::uint32_t _private_ip = 0;
    std::uint32_t _public_ip = 0;
    nat_state _state = nat_state::pending;
    std::string _failure_code{};
    std::string _failure_message{};
    std::int64_t _created_ms = 0;
    std::int64_t _deleted_ms = 0;  ///< when it went deleted or failed
    tag_map _tags{};
    friend auto operator==(const nat_gateway_record&, const nat_gateway_record&) -> bool = default;
};

/// How long a deleted or failed NAT gateway stays in the describes.
inline constexpr std::int64_t k_nat_retention_ms = 3'600'000;

namespace edge_detail {

inline auto put(codec::writer& w, const address_association& a) -> void {
    w.u64(a._id).u64(a._interface_id).u64(a._vpc_id).u32(a._private_ip).u64(a._instance_id);
}

inline auto get_association(codec::reader& r) -> address_association {
    address_association a;
    a._id = r.u64();
    a._interface_id = r.u64();
    a._vpc_id = r.u64();
    a._private_ip = r.u32();
    a._instance_id = r.u64();
    return a;
}

}  // namespace edge_detail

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

/// AllocateAddress: the lowest free address of the pools (region
/// configuration, carried in the command so every replica picks the
/// same one), or `_address` when the caller asks for one.
struct allocate_address_command {
    std::string _account{};
    std::uint64_t _allocation_id = 0;
    std::vector<ipv4_cidr> _pools{};
    std::uint32_t _address = 0;  ///< 0: any
    tag_map _tags{};
    std::uint32_t _limit = 5;  ///< the account's Elastic IPs a region
};
struct release_address_command {
    std::string _account{};
    std::uint64_t _allocation_id = 0;
};
/// AssociateAddress: the interface, its VPC and private address as the
/// VPC's network group holds them (the caller reads them first).
struct associate_address_command {
    std::string _account{};
    std::uint64_t _allocation_id = 0;
    address_association _association{};
    bool _allow_reassociation = false;
};
/// DisassociateAddress, by association ID; `_interface_id` non-zero drops
/// every association of that interface instead (its deletion).
struct disassociate_address_command {
    std::string _account{};
    std::uint64_t _association_id = 0;
    std::uint64_t _interface_id = 0;
};

/// CreateNatGateway's edge half, after its VPC half made the interface:
/// the record, and its Elastic IP associated with that interface. Without
/// the VPC's internet gateway the record is made `failed`
/// (`Gateway.NotAttached`), as EC2 does, and the caller undoes the VPC
/// half.
struct create_nat_record_command {
    std::string _account{};
    std::uint64_t _nat_id = 0;
    std::uint64_t _subnet_id = 0;
    std::string _zone{};
    std::uint64_t _allocation_id = 0;
    address_association _association{};  ///< the gateway's interface
    std::int64_t _created_ms = 0;
    tag_map _tags{};
    std::uint32_t _limit = 5;  ///< NAT gateways an account may run in a zone
};
/// DeleteNatGateway's edge half: the record goes `deleted` and its
/// address is free again (its VPC half runs next).
struct delete_nat_record_command {
    std::string _account{};
    std::uint64_t _nat_id = 0;
    std::int64_t _now_ms = 0;
};

using edge_command = std::variant<create_internet_gateway_command, delete_internet_gateway_command,
                                  attach_gateway_to_vpc_command, detach_gateway_from_vpc_command,
                                  allocate_address_command, release_address_command,
                                  associate_address_command, disassociate_address_command,
                                  create_nat_record_command, delete_nat_record_command>;

struct edge_result {
    std::string _code{};
    std::string _message{};
    bool _duplicate = false;      ///< a retried proposal: nothing changed
    std::uint64_t _sequence = 0;  ///< the edge-table sequence after the command
    /// allocate_address: the public address given out.
    std::uint32_t _public_ip = 0;
    /// associate_address: the association it replaced, if any.
    std::uint64_t _replaced = 0;
    /// create_nat_record: the gateway was made `failed`.
    bool _failed = false;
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
            } else if constexpr (std::is_same_v<T, attach_gateway_to_vpc_command> ||
                                 std::is_same_v<T, detach_gateway_from_vpc_command>) {
                w.str(v._account).u64(v._gateway_id).u64(v._vpc_id);
            } else if constexpr (std::is_same_v<T, allocate_address_command>) {
                w.str(v._account).u64(v._allocation_id);
                w.u32(static_cast<std::uint32_t>(v._pools.size()));
                for (const auto& c : v._pools) {
                    put(w, c);
                }
                w.u32(v._address);
                put(w, v._tags);
                w.u32(v._limit);
            } else if constexpr (std::is_same_v<T, release_address_command>) {
                w.str(v._account).u64(v._allocation_id);
            } else if constexpr (std::is_same_v<T, associate_address_command>) {
                w.str(v._account).u64(v._allocation_id);
                edge_detail::put(w, v._association);
                w.boolean(v._allow_reassociation);
            } else if constexpr (std::is_same_v<T, disassociate_address_command>) {
                w.str(v._account).u64(v._association_id).u64(v._interface_id);
            } else if constexpr (std::is_same_v<T, create_nat_record_command>) {
                w.str(v._account).u64(v._nat_id).u64(v._subnet_id).str(v._zone);
                w.u64(v._allocation_id);
                edge_detail::put(w, v._association);
                w.i64(v._created_ms);
                put(w, v._tags);
                w.u32(v._limit);
            } else {
                w.str(v._account).u64(v._nat_id).i64(v._now_ms);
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
        case 4: {
            allocate_address_command c;
            c._account = r.str();
            c._allocation_id = r.u64();
            for (auto n = r.count(5); n > 0; --n) {
                c._pools.push_back(get4(r));
            }
            c._address = r.u32();
            c._tags = get_tags(r);
            c._limit = r.u32();
            out = std::move(c);
            break;
        }
        case 5: {
            release_address_command c;
            c._account = r.str();
            c._allocation_id = r.u64();
            out = std::move(c);
            break;
        }
        case 6: {
            associate_address_command c;
            c._account = r.str();
            c._allocation_id = r.u64();
            c._association = edge_detail::get_association(r);
            c._allow_reassociation = r.boolean();
            out = std::move(c);
            break;
        }
        case 7: {
            disassociate_address_command c;
            c._account = r.str();
            c._association_id = r.u64();
            c._interface_id = r.u64();
            out = std::move(c);
            break;
        }
        case 8: {
            create_nat_record_command c;
            c._account = r.str();
            c._nat_id = r.u64();
            c._subnet_id = r.u64();
            c._zone = r.str();
            c._allocation_id = r.u64();
            c._association = edge_detail::get_association(r);
            c._created_ms = r.i64();
            c._tags = get_tags(r);
            c._limit = r.u32();
            out = std::move(c);
            break;
        }
        case 9: {
            delete_nat_record_command c;
            c._account = r.str();
            c._nat_id = r.u64();
            c._now_ms = r.i64();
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
    w.u32(res._public_ip).u64(res._replaced).boolean(res._failed);
    return w.take();
}

[[nodiscard]] inline auto decode_edge_result(std::span<const std::byte> bytes) -> edge_result {
    codec::reader r(bytes);
    edge_result out;
    out._code = r.str();
    out._message = r.str();
    out._duplicate = r.boolean();
    out._sequence = r.u64();
    out._public_ip = r.u32();
    out._replaced = r.u64();
    out._failed = r.boolean();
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
        // Version 2: Elastic IPs.
        w.u32(static_cast<std::uint32_t>(_addresses.size()));
        for (const auto& [_, a] : _addresses) {
            w.str(a._account).u64(a._id).u32(a._public_ip);
            put(w, a._tags);
            w.boolean(a._association.has_value());
            if (a._association) {
                edge_detail::put(w, *a._association);
            }
        }
        // Version 3: NAT gateways.
        w.u32(static_cast<std::uint32_t>(_nats.size()));
        for (const auto& [_, n] : _nats) {
            w.u64(n._id).str(n._account).u64(n._vpc_id).u64(n._subnet_id).str(n._zone);
            w.u64(n._allocation_id).u64(n._association_id).u64(n._interface_id);
            w.u32(n._private_ip).u32(n._public_ip).u8(static_cast<std::uint8_t>(n._state));
            w.str(n._failure_code).str(n._failure_message).i64(n._created_ms).i64(n._deleted_ms);
            put(w, n._tags);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        using namespace network_codec;
        codec::reader r(data);
        const auto version = r.u8();
        if (version < 1 || version > k_snapshot_version) {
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
        std::map<std::uint64_t, address_record> addresses;
        if (version >= 2) {
            for (auto n = r.count(25); n > 0; --n) {
                address_record a;
                a._account = r.str();
                a._id = r.u64();
                a._public_ip = r.u32();
                a._tags = get_tags(r);
                if (r.boolean()) {
                    a._association = edge_detail::get_association(r);
                }
                addresses.emplace(a._id, std::move(a));
            }
        }
        std::map<std::uint64_t, nat_gateway_record> nats;
        if (version >= 3) {
            for (auto n = r.count(60); n > 0; --n) {
                nat_gateway_record x;
                x._id = r.u64();
                x._account = r.str();
                x._vpc_id = r.u64();
                x._subnet_id = r.u64();
                x._zone = r.str();
                x._allocation_id = r.u64();
                x._association_id = r.u64();
                x._interface_id = r.u64();
                x._private_ip = r.u32();
                x._public_ip = r.u32();
                x._state = r.enumeration<nat_state>(k_max_nat_state);
                x._failure_code = r.str();
                x._failure_message = r.str();
                x._created_ms = r.i64();
                x._deleted_ms = r.i64();
                x._tags = get_tags(r);
                nats.emplace(x._id, std::move(x));
            }
        }
        r.expect_end("edge snapshot");
        _sequence = sequence;
        _gateways = std::move(gateways);
        _addresses = std::move(addresses);
        _nats = std::move(nats);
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
    [[nodiscard]] auto addresses() const -> const std::map<std::uint64_t, address_record>& {
        return _addresses;
    }
    [[nodiscard]] auto find_address(std::uint64_t id, std::string_view account) const
        -> const address_record* {
        const auto it = _addresses.find(id);
        return it == _addresses.end() || it->second._account != account ? nullptr : &it->second;
    }
    [[nodiscard]] auto nat_gateways() const -> const std::map<std::uint64_t, nat_gateway_record>& {
        return _nats;
    }
    [[nodiscard]] auto find_nat_gateway(std::uint64_t id, std::string_view account) const
        -> const nat_gateway_record* {
        const auto it = _nats.find(id);
        return it == _nats.end() || it->second._account != account ? nullptr : &it->second;
    }
    /// The live NAT gateway whose interface `interface_id` is, or nullptr.
    [[nodiscard]] auto nat_on(std::uint64_t interface_id) const -> const nat_gateway_record* {
        for (const auto& [_, n] : _nats) {
            if (n._interface_id == interface_id && n._state != nat_state::deleted &&
                n._state != nat_state::failed) {
                return &n;
            }
        }
        return nullptr;
    }
    /// The address associated with `interface_id`'s `private_ip`, or nullptr.
    [[nodiscard]] auto address_on(std::uint64_t interface_id, std::uint32_t private_ip) const
        -> const address_record* {
        for (const auto& [_, a] : _addresses) {
            if (a._association && a._association->_interface_id == interface_id &&
                a._association->_private_ip == private_ip) {
                return &a;
            }
        }
        return nullptr;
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
    /// Version 2 added Elastic IPs, version 3 NAT gateways.
    static constexpr std::uint8_t k_snapshot_version = 3;

    std::map<std::uint64_t, internet_gateway_record> _gateways{};
    std::map<std::uint64_t, address_record> _addresses{};
    std::map<std::uint64_t, nat_gateway_record> _nats{};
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
        if (c._vpc_id != 0 && g->_vpc_id == c._vpc_id &&
            std::ranges::any_of(_addresses, [&](const auto& kv) {
                return kv.second._association && kv.second._association->_vpc_id == c._vpc_id;
            })) {
            // Requirement 19.3: not while the VPC has public addresses.
            return fail("DependencyViolation",
                        "Network " + edge_detail::id_text("vpc-", c._vpc_id) +
                            " has some mapped public address(es). Please unmap those public "
                            "address(es) before detaching the gateway.");
        }
        if (c._vpc_id == 0 || g->_vpc_id != c._vpc_id) {
            return fail("Gateway.NotAttached", "resource " + edge_detail::id_text("igw-", g->_id) +
                                                   " is not attached to network " +
                                                   edge_detail::id_text("vpc-", c._vpc_id));
        }
        g->_vpc_id = 0;
        return changed();
    }

    // ---- NAT gateways ---------------------------------------------------------------

    /// Forgets deleted and failed gateways past their hour.
    auto prune_nats(std::int64_t now_ms) -> void {
        std::erase_if(_nats, [&](const auto& kv) {
            const auto& n = kv.second;
            return (n._state == nat_state::deleted || n._state == nat_state::failed) &&
                   now_ms - n._deleted_ms > k_nat_retention_ms;
        });
    }

    auto apply_one(const create_nat_record_command& c) -> edge_result {
        if (const auto it = _nats.find(c._nat_id); it != _nats.end()) {
            auto r = unchanged(true);
            r._failed = it->second._state == nat_state::failed;
            return r;
        }
        if (c._nat_id == 0 || c._association._id == 0 || c._association._interface_id == 0) {
            return fail(std::string(aws_ec2::codes::invalid_parameter_value),
                        "The NAT gateway is missing an ID.");
        }
        prune_nats(c._created_ms);
        const auto live = std::ranges::count_if(_nats, [&](const auto& kv) {
            const auto& n = kv.second;
            return n._account == c._account && n._zone == c._zone &&
                   n._state != nat_state::deleted && n._state != nat_state::failed;
        });
        if (static_cast<std::size_t>(live) >= c._limit) {
            return fail("NatGatewayLimitExceeded",
                        "The maximum number of NAT gateways in " + c._zone + " has been reached.");
        }
        const auto it = _addresses.find(c._allocation_id);
        if (it == _addresses.end() || it->second._account != c._account) {
            return address_not_found(c._allocation_id);
        }
        auto& a = it->second;
        if (a._association) {
            return fail("Resource.AlreadyAssociated",
                        "Elastic IP address [" +
                            edge_detail::id_text("eipalloc-", c._allocation_id) +
                            "] is already associated");
        }
        nat_gateway_record n{._id = c._nat_id,
                             ._account = c._account,
                             ._vpc_id = c._association._vpc_id,
                             ._subnet_id = c._subnet_id,
                             ._zone = c._zone,
                             ._allocation_id = c._allocation_id,
                             ._association_id = c._association._id,
                             ._interface_id = c._association._interface_id,
                             ._private_ip = c._association._private_ip,
                             ._public_ip = a._public_ip,
                             ._created_ms = c._created_ms,
                             ._tags = c._tags};
        if (gateway_of_vpc(n._vpc_id) == nullptr) {
            n._state = nat_state::failed;
            n._failure_code = "Gateway.NotAttached";
            n._failure_message = "Network " + edge_detail::id_text("vpc-", n._vpc_id) +
                                 " has no Internet gateway attached";
            n._deleted_ms = c._created_ms;
            _nats.emplace(n._id, std::move(n));
            auto r = changed();
            r._failed = true;
            return r;
        }
        // Available at once: the wait for every edge server to apply the
        // association (edge_applied) joins with the edge table's deltas.
        n._state = nat_state::available;
        a._association = c._association;
        _nats.emplace(n._id, std::move(n));
        return changed();
    }

    auto apply_one(const delete_nat_record_command& c) -> edge_result {
        const auto it = _nats.find(c._nat_id);
        if (it == _nats.end() || it->second._account != c._account) {
            return fail(
                "NatGatewayNotFound",
                "The NAT gateway '" + edge_detail::id_text("nat-", c._nat_id) + "' does not exist");
        }
        auto& n = it->second;
        if (n._state == nat_state::deleted || n._state == nat_state::failed) {
            return unchanged(true);
        }
        if (const auto a = _addresses.find(n._allocation_id);
            a != _addresses.end() && a->second._association &&
            a->second._association->_id == n._association_id) {
            a->second._association.reset();
        }
        n._state = nat_state::deleted;
        n._deleted_ms = c._now_ms;
        prune_nats(c._now_ms);
        return changed();
    }

    // ---- Elastic IPs ----------------------------------------------------------------

    [[nodiscard]] static auto address_not_found(std::uint64_t id) -> edge_result {
        return fail(
            "InvalidAllocationID.NotFound",
            "The allocation ID '" + edge_detail::id_text("eipalloc-", id) + "' does not exist");
    }

    [[nodiscard]] auto address_taken(std::uint32_t a) const -> bool {
        return std::ranges::any_of(_addresses,
                                   [a](const auto& kv) { return kv.second._public_ip == a; });
    }

    auto apply_one(const allocate_address_command& c) -> edge_result {
        if (const auto it = _addresses.find(c._allocation_id); it != _addresses.end()) {
            auto r = unchanged(true);
            r._public_ip = it->second._public_ip;
            return r;
        }
        if (c._allocation_id == 0) {
            return fail(std::string(aws_ec2::codes::invalid_parameter_value),
                        "The address is missing an ID.");
        }
        const auto held = std::ranges::count_if(
            _addresses, [&](const auto& kv) { return kv.second._account == c._account; });
        if (static_cast<std::size_t>(held) >= c._limit) {
            return fail("AddressLimitExceeded",
                        "The maximum number of addresses has been reached.");
        }
        // Each pool's usable addresses skip the network and broadcast ones
        // of blocks shorter than /31.
        const auto usable = [](const ipv4_cidr& pool) {
            const std::uint64_t size = std::uint64_t{1} << (32U - pool._length);
            const std::uint64_t skip = size > 2 ? 1 : 0;
            return std::pair{std::uint64_t{pool._prefix} + skip,
                             std::uint64_t{pool._prefix} + size - skip};
        };
        std::uint32_t chosen = 0;
        if (c._address != 0) {
            const bool in_pool = std::ranges::any_of(c._pools, [&](const ipv4_cidr& pool) {
                const auto [lo, hi] = usable(pool);
                return c._address >= lo && c._address < hi;
            });
            if (!in_pool) {
                return fail("InvalidAddress.NotFound",
                            "The address is not in the region's public pool.");
            }
            if (address_taken(c._address)) {
                return fail("InvalidIPAddress.InUse", "The address is already allocated.");
            }
            chosen = c._address;
        } else {
            std::set<std::uint32_t> used;
            for (const auto& [_, a] : _addresses) {
                used.insert(a._public_ip);
            }
            for (const auto& pool : c._pools) {
                const auto [lo, hi] = usable(pool);
                for (auto a = lo; a < hi && chosen == 0; ++a) {
                    if (!used.contains(static_cast<std::uint32_t>(a))) {
                        chosen = static_cast<std::uint32_t>(a);
                    }
                }
                if (chosen != 0) {
                    break;
                }
            }
        }
        if (chosen == 0) {
            return fail("AddressLimitExceeded",
                        c._pools.empty() ? "The region has no public address pool."
                                         : "The region's public address pool is exhausted.");
        }
        _addresses.emplace(c._allocation_id,
                           address_record{c._allocation_id, c._account, chosen, c._tags, {}});
        auto r = changed();
        r._public_ip = chosen;
        return r;
    }

    auto apply_one(const release_address_command& c) -> edge_result {
        const auto it = _addresses.find(c._allocation_id);
        if (it == _addresses.end() || it->second._account != c._account) {
            return address_not_found(c._allocation_id);
        }
        if (it->second._association) {
            return fail(
                "InvalidIPAddress.InUse",
                "Address " + edge_detail::id_text("eipalloc-", c._allocation_id) + " is in use.");
        }
        _addresses.erase(it);
        return changed();
    }

    auto apply_one(const associate_address_command& c) -> edge_result {
        const auto it = _addresses.find(c._allocation_id);
        if (it == _addresses.end() || it->second._account != c._account) {
            return address_not_found(c._allocation_id);
        }
        auto& a = it->second;
        const auto& want = c._association;
        if (want._id == 0 || want._interface_id == 0 || want._vpc_id == 0) {
            return fail(std::string(aws_ec2::codes::invalid_parameter_value),
                        "The association is missing an ID.");
        }
        if (a._association && a._association->_id == want._id) {
            return unchanged(true);  // the retried proposal
        }
        if (a._association && nat_on(a._association->_interface_id) != nullptr) {
            return fail(
                "Resource.AlreadyAssociated",
                "Address " + edge_detail::id_text("eipalloc-", a._id) +
                    " is in use by NAT gateway " +
                    edge_detail::id_text("nat-", nat_on(a._association->_interface_id)->_id) + ".");
        }
        // An association needs the VPC's internet gateway (Requirement 19.5).
        if (gateway_of_vpc(want._vpc_id) == nullptr) {
            return fail("Gateway.NotAttached", "Network " +
                                                   edge_detail::id_text("vpc-", want._vpc_id) +
                                                   " is not attached to any internet gateway");
        }
        address_record* other = nullptr;
        for (auto& [_, x] : _addresses) {
            if (x._association && x._association->_interface_id == want._interface_id &&
                x._association->_private_ip == want._private_ip) {
                other = &x;
            }
        }
        if (!c._allow_reassociation && (a._association || (other != nullptr && other != &a))) {
            return fail(
                "Resource.AlreadyAssociated",
                "resource " + edge_detail::id_text("eipalloc-", a._id) +
                    " is already associated with associate-id " +
                    edge_detail::id_text("eipassoc-", a._association ? a._association->_id
                                                                     : other->_association->_id));
        }
        std::uint64_t replaced = 0;
        if (a._association) {
            replaced = a._association->_id;
        }
        if (other != nullptr && other != &a) {
            replaced = replaced == 0 ? other->_association->_id : replaced;
            other->_association.reset();
        }
        a._association = want;
        auto r = changed();
        r._replaced = replaced;
        return r;
    }

    auto apply_one(const disassociate_address_command& c) -> edge_result {
        if (c._interface_id != 0) {
            bool any = false;
            for (auto& [_, a] : _addresses) {
                if (a._account == c._account && a._association &&
                    a._association->_interface_id == c._interface_id) {
                    a._association.reset();
                    any = true;
                }
            }
            return any ? changed() : unchanged(false);
        }
        for (auto& [_, a] : _addresses) {
            if (a._account == c._account && a._association &&
                a._association->_id == c._association_id) {
                if (const auto* n = nat_on(a._association->_interface_id)) {
                    // Guessed code: it goes when its gateway is deleted.
                    return fail("OperationNotPermitted", "The association belongs to NAT gateway " +
                                                             edge_detail::id_text("nat-", n->_id) +
                                                             ".");
                }
                a._association.reset();
                return changed();
            }
        }
        return fail("InvalidAssociationID.NotFound",
                    "The association ID '" + edge_detail::id_text("eipassoc-", c._association_id) +
                        "' does not exist");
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
