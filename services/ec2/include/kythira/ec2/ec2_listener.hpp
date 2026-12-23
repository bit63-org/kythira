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
/// `ec2_region_stack` is what `ec2_node` serves until the data layer is
/// hosted: the static-key authorizer with EC2's static roles, the front end
/// and the region service (DescribeRegions, DescribeAvailabilityZones,
/// DescribeInstanceTypes); every other modelled operation is
/// `UnsupportedOperation`.

#include <kythira/ec2/ec2_account_settings.hpp>
#include <kythira/ec2/ec2_actions.hpp>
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

/// The region describes and the VPC operations behind the full front end,
/// as `ec2_node` serves them. `endpoint` is the host DescribeRegions
/// reports. VPCs, key pairs and account settings live in in-process
/// stores (`ec2_local_network.hpp`, `ec2_key_pairs.hpp`,
/// `ec2_account_settings.hpp`) until the node hosts their groups.
class ec2_region_stack {
public:
    using clock_fn = std::function<std::chrono::system_clock::time_point()>;

    ec2_region_stack(
        const ec2_node_options& o, std::vector<aws_auth::static_key> keys,
        instance_type_catalog types, std::string endpoint,
        clock_fn clock = [] { return std::chrono::system_clock::now(); })
        : _auth(std::move(keys), o._partition, std::move(clock)),
          _front_end(front_end_config{._region = o._region,
                                      ._partition = o._partition,
                                      ._max_body = static_cast<std::size_t>(o._max_body_bytes)},
                     _auth),
          _region(
              region_config{
                  ._name = o._region, ._endpoint = std::move(endpoint), ._zones = o._zones},
              std::move(types), make_sealer()),
          _vpc(_network, region_config{._name = o._region, ._endpoint = {}, ._zones = o._zones},
               make_sealer()),
          _key_pairs(_key_pair_store),
          _ebs_defaults(_settings),
          _handler(_front_end) {
        _auth.register_service(ec2_static_roles());
        _region.register_with(_front_end);
        _vpc.register_with(_front_end);
        _key_pairs.register_with(_front_end);
        _ebs_defaults.register_with(_front_end);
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

private:
    /// Page tokens sealed with a key of this process: a token outlives
    /// neither a restart nor another node, which DescribeInstanceTypes's
    /// one-region catalog never needs.
    [[nodiscard]] static auto make_sealer() -> std::shared_ptr<const aws_query::marker_sealer> {
        std::array<unsigned char, 32> key{};
        if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
            throw std::runtime_error("ec2: no randomness for the page-token key");
        }
        return std::make_shared<const aws_query::marker_sealer>(key);
    }

    aws_auth::static_key_authorizer _auth;
    kythira::ec2::front_end<aws_auth::static_key_authorizer> _front_end;
    region_service _region;
    local_network_store _network;
    vpc_service _vpc;
    local_key_pair_store _key_pair_store;
    key_pair_service _key_pairs;
    local_settings_store _settings;
    ebs_defaults_service _ebs_defaults;
    ec2_http_handler<kythira::ec2::front_end<aws_auth::static_key_authorizer>> _handler;
};

}  // namespace kythira::ec2
