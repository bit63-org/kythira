// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_listener.hpp
/// @brief The EC2 API over core's Beast HTTPS server
///        (`.kiro/specs/ec2-compatible-api/` task 4, Requirement 2.4).
///
/// `ec2_http_handler` is the `https::handler` an EC2 listener runs: it
/// turns a Beast request into the transport-free `front_end_request` (the
/// target split into path and query, every header, the peer address for
/// `aws:SourceIp`, whether TLS carried it) and the front end's answer back.
///
/// `ec2_region_stack` is what `ec2_node` serves: the static-key authorizer
/// with EC2's static roles, the front end, the region service
/// (DescribeRegions, DescribeAvailabilityZones, DescribeInstanceTypes) and
/// the services over the stores it is given, either the data groups'
/// replicated stores or in-process ones; every other modelled operation is
/// `UnsupportedOperation`.

#include <kythira/ec2/ec2_account_settings.hpp>
#include <kythira/ec2/ec2_actions.hpp>
#include <kythira/ec2/ec2_empty_describes.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_key_pairs.hpp>
#include <kythira/ec2/ec2_local_network.hpp>
#include <kythira/ec2/ec2_node_options.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_vpc_service.hpp>

#include <raft/aws_query_protocol.hpp>
#include <raft/beast_https_server.hpp>
#include <raft/static_key_authorizer.hpp>

#include <openssl/rand.h>

#include <array>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

namespace listener_detail {

[[nodiscard]] inline auto to_front_end_request(const https::request& req,
                                               const https::request_context& ctx)
    -> front_end_request {
    front_end_request out;
    out._method = std::string(req.method_string());
    const std::string_view target = req.target();
    const auto q = target.find('?');
    out._path = std::string(target.substr(0, q));
    if (q != std::string_view::npos) {
        out._query = std::string(target.substr(q + 1));
    }
    for (const auto& field : req) {
        out._headers.emplace_back(std::string(field.name_string()), std::string(field.value()));
    }
    out._body = req.body();
    out._source_ip = ctx.peer_address;
    out._secure = ctx.tls;
    return out;
}

[[nodiscard]] inline auto to_beast(const front_end_response& r, unsigned version)
    -> https::response {
    https::response out{static_cast<boost::beast::http::status>(r._status), version};
    for (const auto& [k, v] : r._headers) {
        out.set(k, v);
    }
    out.body() = r._body;
    out.prepare_payload();
    return out;
}

}  // namespace listener_detail

/// The handler of an EC2 listener. `FrontEnd` is `front_end<A>`, which
/// outlives the handler.
template<typename FrontEnd> class ec2_http_handler {
public:
    explicit ec2_http_handler(FrontEnd& front_end) : _front_end(front_end) {}

    auto operator()(const https::request& req, const https::request_context& ctx)
        -> https::response {
        return listener_detail::to_beast(
            _front_end.handle(listener_detail::to_front_end_request(req, ctx)), req.version());
    }

private:
    FrontEnd& _front_end;
};

/// The key page tokens are sealed with.
using page_token_key = std::array<unsigned char, 32>;

/// The stores the services write through: the in-process ones
/// (`ec2_local_network.hpp`, `ec2_key_pairs.hpp`, `ec2_account_settings.hpp`)
/// on a node without a data layer, the data groups'
/// (`ec2_data_groups.hpp`) on one that hosts it.
struct ec2_stores {
    network_store& _network;
    key_pair_store& _key_pairs;
    settings_store& _settings;
};

/// The in-process stores, for `ec2_region_stack` without a data layer.
struct ec2_local_stores {
    local_network_store _network;
    local_key_pair_store _key_pairs;
    local_settings_store _settings;

    [[nodiscard]] auto stores() -> ec2_stores { return {_network, _key_pairs, _settings}; }
};

/// The region describes and the VPC operations behind the full front end,
/// as `ec2_node` serves them. `endpoint` is the host DescribeRegions
/// reports. VPCs, key pairs and account settings live in `stores`: the
/// data groups where the node hosts them, else in-process stores the
/// stack owns.
class ec2_region_stack {
public:
    using clock_fn = std::function<std::chrono::system_clock::time_point()>;

    ec2_region_stack(
        const ec2_node_options& o, std::vector<aws_auth::static_key> keys,
        instance_type_catalog types, std::string endpoint,
        clock_fn clock = [] { return std::chrono::system_clock::now(); })
        : ec2_region_stack(std::make_unique<ec2_local_stores>(), o, std::move(keys),
                           std::move(types), std::move(endpoint), std::move(clock)) {}

    /// `page_key` seals page tokens: every member of a data layer derives
    /// the same one, so a NextToken one member gave pages on another. Without
    /// it each process makes its own.
    ec2_region_stack(
        ec2_stores stores, const ec2_node_options& o, std::vector<aws_auth::static_key> keys,
        instance_type_catalog types, std::string endpoint,
        clock_fn clock = [] { return std::chrono::system_clock::now(); },
        std::optional<page_token_key> page_key = std::nullopt)
        : _auth(std::move(keys), o._partition, std::move(clock)),
          _front_end(front_end_config{._region = o._region,
                                      ._partition = o._partition,
                                      ._max_body = static_cast<std::size_t>(o._max_body_bytes)},
                     _auth),
          _region(
              region_config{
                  ._name = o._region, ._endpoint = std::move(endpoint), ._zones = o._zones},
              std::move(types), make_sealer(page_key)),
          _vpc(stores._network,
               region_config{._name = o._region, ._endpoint = {}, ._zones = o._zones},
               make_sealer(page_key)),
          _key_pairs(stores._key_pairs),
          _ebs_defaults(stores._settings),
          _handler(_front_end) {
        _auth.register_service(ec2_static_roles());
        _region.register_with(_front_end);
        _vpc.register_with(_front_end);
        _key_pairs.register_with(_front_end);
        _ebs_defaults.register_with(_front_end);
        _empty.register_with(_front_end);
    }

    ec2_region_stack(const ec2_region_stack&) = delete;
    auto operator=(const ec2_region_stack&) -> ec2_region_stack& = delete;
    ec2_region_stack(ec2_region_stack&&) = delete;
    auto operator=(ec2_region_stack&&) -> ec2_region_stack& = delete;
    ~ec2_region_stack() = default;

    auto operator()(const https::request& req, const https::request_context& ctx)
        -> https::response {
        return _handler(req, ctx);
    }
    [[nodiscard]] auto front_end() -> kythira::ec2::front_end<aws_auth::static_key_authorizer>& {
        return _front_end;
    }
    /// The account settings' EBS defaults, for the volume operations a
    /// data layer adds (their default KMS key).
    [[nodiscard]] auto ebs_defaults() const -> const ebs_defaults_service& { return _ebs_defaults; }

    /// Page tokens sealed with `page_key`, or else with a key of this
    /// process, in which case a token outlives neither a restart nor
    /// another node.
    [[nodiscard]] static auto make_sealer(const std::optional<page_token_key>& page_key)
        -> std::shared_ptr<const aws_query::marker_sealer> {
        if (page_key) {
            return std::make_shared<const aws_query::marker_sealer>(*page_key);
        }
        std::array<unsigned char, 32> key{};
        if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
            throw std::runtime_error("ec2: no randomness for the page-token key");
        }
        return std::make_shared<const aws_query::marker_sealer>(key);
    }

private:
    ec2_region_stack(std::unique_ptr<ec2_local_stores> local, const ec2_node_options& o,
                     std::vector<aws_auth::static_key> keys, instance_type_catalog types,
                     std::string endpoint, clock_fn clock)
        : ec2_region_stack(local->stores(), o, std::move(keys), std::move(types),
                           std::move(endpoint), std::move(clock)) {
        _local = std::move(local);
    }

    /// The in-process stores, when the stack owns them (the delegating
    /// constructor moves them in once the services hold references).
    /// First, so they are destroyed after every service that uses them.
    std::unique_ptr<ec2_local_stores> _local;
    aws_auth::static_key_authorizer _auth;
    kythira::ec2::front_end<aws_auth::static_key_authorizer> _front_end;
    region_service _region;
    vpc_service _vpc;
    key_pair_service _key_pairs;
    ebs_defaults_service _ebs_defaults;
    empty_describe_service _empty;  ///< Requirement 14.2
    ec2_http_handler<kythira::ec2::front_end<aws_auth::static_key_authorizer>> _handler;
};

}  // namespace kythira::ec2
