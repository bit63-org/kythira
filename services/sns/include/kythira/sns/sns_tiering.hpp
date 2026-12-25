// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_tiering.hpp
/// @brief A FIFO topic's archive in object storage
///        (`.kiro/specs/sns-compatible-notifications/` task 8,
///        Requirement 8.1), as Kinesis tiers sealed segments.
///
/// Under an `ArchivePolicy` a FIFO topic keeps its publish log for up to
/// 365 days after every subscription has passed it, for replays. Those
/// segments are read again only by a replay, so once their newest record
/// is older than `SNS_TIER_AFTER_HOURS` (an idle one's active segment is
/// sealed first, `seal_log_command`) the topic group's leader uploads
/// each to object storage and proposes `tier_segment_command`, on whose
/// apply every replica drops its local copy. A read that needs a tiered
/// segment (`read_publish_log`) fetches it back into the local store, and
/// every node drops such a copy again once no read has wanted it for
/// `_keep_fetched_ms`. When a trim or a topic deletion drops a tiered
/// segment, the state keeps its descriptor (`untiered()`) until the leader
/// has deleted the object and proposed `forget_tiered_command`, so an
/// object outlives its segment only while a leader is not running.
///
/// A segment's object key is a function of its descriptor alone:
///
///     <prefix>sns/segments/<stream hex>/<first sequence>-<SHA-256 hex>
///
/// with the first sequence in twenty decimal digits, so a listing sorts in
/// log order. The SHA-256 in the name gives an object one content only: a
/// retried upload (a leader that died before proposing the tier entry, and
/// its successor uploading again) writes the same bytes, and a fetch
/// checks them against the descriptor anyway (`install_segment`).
///
/// `tier_store` is put, get and delete with the bucket and prefix bound.
/// `s3_tier_client` gives one over any S3-compatible endpoint (AWS S3,
/// Kythira S3, MinIO), signed with SigV4 by this node's `SNS_TIER_*`
/// credentials and sent over core's `https_peer::peer_client`, so the
/// daemon needs no AWS SDK; `make_tier_store` adapts any core
/// `key_object_store` client (Azure Blob, GCS, OCI, OSS) the same way.

#include <kythira/sns/sns_topic_state_machine.hpp>
#include <kythira/sns/sns_transports.hpp>

#include <raft/https_peer_client.hpp>
#include <raft/key_object_store.hpp>
#include <raft/segment_store.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/beast/http/verb.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::sns {

/// An object store with the bucket and key prefix bound. `_get` answers
/// nullopt for an absent object; every function throws `tier_error` when
/// the store cannot be reached or refuses.
struct tier_store {
    std::function<void(const std::string& key, std::string_view bytes)> _put;
    std::function<std::optional<std::string>(const std::string& key)> _get;
    std::function<void(const std::string& key)> _remove;
    /// Prepended to every object key; empty or ending in `/`.
    std::string _prefix;

    [[nodiscard]] auto configured() const -> bool { return static_cast<bool>(_put); }
};

class tier_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// `prefix` as a key prefix: empty, or ending in `/`.
[[nodiscard]] inline auto tier_prefix(std::string prefix) -> std::string {
    if (!prefix.empty() && prefix.back() != '/') {
        prefix.push_back('/');
    }
    return prefix;
}

/// `store` (shared, since the functions outlive the call) under `bucket`,
/// with keys under `prefix`. Its failures come through as it throws them.
template<key_object_store Store>
[[nodiscard]] auto make_tier_store(std::shared_ptr<const Store> store, std::string bucket,
                                   std::string prefix) -> tier_store {
    tier_store t;
    t._prefix = tier_prefix(std::move(prefix));
    t._put = [store, bucket](const std::string& key, std::string_view bytes) {
        static_cast<void>(store->put_object(bucket, key, bytes));
    };
    t._get = [store, bucket](const std::string& key) -> std::optional<std::string> {
        auto got = store->get_object(bucket, key);
        if (!got) {
            return std::nullopt;
        }
        return std::move(got->body);
    };
    t._remove = [store, bucket](const std::string& key) { store->delete_object(bucket, key); };
    return t;
}

[[nodiscard]] inline auto tier_hex(std::span<const std::byte> bytes) -> std::string {
    static constexpr std::string_view k_digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        const auto v = static_cast<unsigned>(b);
        out.push_back(k_digits[v >> 4U]);
        out.push_back(k_digits[v & 0xfU]);
    }
    return out;
}

/// Where segment `d` lives under `prefix`.
[[nodiscard]] inline auto segment_object_key(std::string_view prefix,
                                             const record_segment_descriptor& d) -> std::string {
    std::array<char, 24> first{};
    std::snprintf(first.data(), first.size(), "%020llu",
                  static_cast<unsigned long long>(d._first_seq));
    return std::string(prefix) + "sns/segments/" +
           tier_hex(std::as_bytes(std::span{d._stream.data(), d._stream.size()})) + "/" +
           first.data() + "-" + tier_hex(d._sha256);
}

/// When this node last installed a tiered segment for a read, so the
/// eviction keeps that copy while reads still want it.
class fetched_segments {
public:
    void note(const std::string& stream, std::uint64_t first, std::int64_t now_ms) {
        const std::scoped_lock lock(_mutex);
        _when[{stream, first}] = now_ms;
    }

    /// Whether the copy was fetched within `keep_ms` of `now_ms`. A copy
    /// this node did not fetch since it started counts as stale.
    [[nodiscard]] auto recent(const std::string& stream, std::uint64_t first, std::int64_t now_ms,
                              std::int64_t keep_ms) const -> bool {
        const std::scoped_lock lock(_mutex);
        const auto it = _when.find({stream, first});
        return it != _when.end() && now_ms - it->second < keep_ms;
    }

    void forget(const std::string& stream, std::uint64_t first) {
        const std::scoped_lock lock(_mutex);
        _when.erase({stream, first});
    }

private:
    mutable std::mutex _mutex;
    std::map<std::pair<std::string, std::uint64_t>, std::int64_t> _when;
};

/// Fetch `d` from object storage into `store`. False when the object is
/// absent, its bytes do not match `d` (never installed then), or the store
/// cannot be reached.
inline auto fetch_from_tier(segment_store& store, const tier_store& tier,
                            const record_segment_descriptor& d) -> bool {
    if (!tier.configured()) {
        return false;
    }
    try {
        auto body = tier._get(segment_object_key(tier._prefix, d));
        if (!body) {
            return false;
        }
        static_cast<void>(
            store.install_segment(d, std::as_bytes(std::span{body->data(), body->size()})));
        return store.has_segment(d);
    } catch (const std::exception&) {
        return false;
    }
}

// ---- an S3-compatible object store over SigV4 --------------------------------

struct s3_tier_config {
    /// `https://host[:port]` (or `http://` where plaintext is allowed);
    /// empty is AWS S3 in `_region`. Path-style requests, which every
    /// S3-compatible store takes.
    std::string _endpoint{};
    std::string _region = "us-east-1";
    std::string _bucket{};
    std::string _access_key_id{};
    std::string _secret_access_key{};
    std::string _session_token{};
    /// CA bundle for the endpoint; empty uses the system store.
    std::string _ca_path{};
    std::chrono::milliseconds _timeout{30'000};
    /// The signing clock; the system clock when empty (tests pin it).
    std::function<std::chrono::system_clock::time_point()> _now{};
};

/// One request: (method, URL, headers, body) to the answer, nullopt when
/// nothing answered. The default is `peer_client`; tests put a fake here.
using s3_tier_transport = std::function<std::optional<https_peer::peer_response>(
    boost::beast::http::verb method, const parsed_url& url,
    const https_peer::peer_client::headers& headers, std::string body)>;

class s3_tier_client {
public:
    explicit s3_tier_client(s3_tier_config config, s3_tier_transport transport = {})
        : _config(std::move(config)), _transport(std::move(transport)) {
        if (_config._endpoint.empty()) {
            _config._endpoint = "https://s3." + _config._region + ".amazonaws.com";
        }
        while (_config._endpoint.ends_with('/')) {
            _config._endpoint.pop_back();
        }
        if (!parse_url(_config._endpoint + "/")) {
            throw std::invalid_argument("sns tier: endpoint '" + _config._endpoint +
                                        "' is not an http(s) URL");
        }
        if (!_transport) {
            _transport = [ca = _config._ca_path, timeout = _config._timeout](
                             boost::beast::http::verb method, const parsed_url& url,
                             const https_peer::peer_client::headers& headers,
                             std::string body) -> std::optional<https_peer::peer_response> {
                https_peer::peer_client_config c;
                c._tls = url._tls;
                c._ca_path = ca;
                c._timeout = timeout;
                c._max_body_bytes = std::uint64_t{1} << 30U;
                c._user_agent = "kythira-sns";
                return https_peer::peer_client(c).request(url._host_port, method, url._target,
                                                          headers, std::move(body));
            };
        }
    }

    void put(const std::string& key, std::string_view bytes) const {
        const auto res = call(boost::beast::http::verb::put, key, std::string(bytes));
        if (res._status < 200 || res._status >= 300) {
            throw tier_error("sns tier: PUT " + key + " answered " + std::to_string(res._status));
        }
    }

    [[nodiscard]] auto get(const std::string& key) const -> std::optional<std::string> {
        auto res = call(boost::beast::http::verb::get, key, {});
        if (res._status == 404) {
            return std::nullopt;
        }
        if (res._status < 200 || res._status >= 300) {
            throw tier_error("sns tier: GET " + key + " answered " + std::to_string(res._status));
        }
        return std::move(res._body);
    }

    void remove(const std::string& key) const {
        const auto res = call(boost::beast::http::verb::delete_, key, {});
        if ((res._status < 200 || res._status >= 300) && res._status != 404) {
            throw tier_error("sns tier: DELETE " + key + " answered " +
                             std::to_string(res._status));
        }
    }

    /// The signed headers of a request for `key`: exposed for tests.
    [[nodiscard]] auto signed_request(std::string_view method, const std::string& key,
                                      std::string_view body) const
        -> std::pair<parsed_url, https_peer::peer_client::headers> {
        const auto url = parse_url(_config._endpoint + "/" + _config._bucket + "/" + key);
        if (!url) {
            throw tier_error("sns tier: cannot address " + key);
        }
        const auto t = std::chrono::floor<std::chrono::seconds>(
            _config._now ? _config._now() : std::chrono::system_clock::now());
        const auto date = sigv4::detail::format_amz_date(t);
        https_peer::peer_client::headers h{
            {"Host", url->_host_header},
            {"X-Amz-Content-Sha256", sigv4::detail::sha256_hex(body)},
            {"X-Amz-Date", date},
        };
        std::string names = "host;x-amz-content-sha256;x-amz-date";
        if (!_config._session_token.empty()) {
            h.emplace_back("X-Amz-Security-Token", _config._session_token);
            names += ";x-amz-security-token";
        }
        const sigv4::credential_scope scope{date.substr(0, 8), _config._region, "s3"};
        h.emplace_back("Authorization", "AWS4-HMAC-SHA256 Credential=" + _config._access_key_id +
                                            "/" + scope.text() + ", SignedHeaders=" + names +
                                            ", Signature=" + std::string(64, '0'));
        // The verifier's own canonical request, so what is signed here is
        // what a SigV4 verifier (Kythira S3's among them) checks.
        sigv4::service_rules rules;
        rules.service = "s3";
        rules.protocol = sigv4::error_protocol::s3;
        rules.s3_path_rules = true;
        const auto parsed =
            sigv4::parse(sigv4::request{method, url->_target, "", h, body}, rules, t);
        if (!parsed) {
            throw tier_error("sns tier: cannot sign a request for " + key);
        }
        const auto sig = sigv4::compute_signature(
            *parsed, sigv4::derive_signing_key(_config._secret_access_key, scope));
        auto& auth = h.back().second;
        auth.replace(auth.size() - 64, 64, sig);
        return {*url, std::move(h)};
    }

private:
    s3_tier_config _config;
    s3_tier_transport _transport;

    [[nodiscard]] auto call(boost::beast::http::verb method, const std::string& key,
                            std::string body) const -> https_peer::peer_response {
        auto [url, headers] = signed_request(boost::beast::http::to_string(method), key, body);
        auto res = _transport(method, url, headers, std::move(body));
        if (!res) {
            throw tier_error("sns tier: " + std::string(boost::beast::http::to_string(method)) +
                             " " + key + ": the object store did not answer");
        }
        return std::move(*res);
    }
};

/// `client` (shared, since the functions outlive the call) as a tier
/// store with keys under `prefix`.
[[nodiscard]] inline auto make_tier_store(std::shared_ptr<const s3_tier_client> client,
                                          std::string prefix) -> tier_store {
    tier_store t;
    t._prefix = tier_prefix(std::move(prefix));
    t._put = [client](const std::string& key, std::string_view bytes) { client->put(key, bytes); };
    t._get = [client](const std::string& key) { return client->get(key); };
    t._remove = [client](const std::string& key) { client->remove(key); };
    return t;
}

// ---- the pass ----------------------------------------------------------------

struct tiering_config {
    /// Tier sealed segments whose newest record is this old; 0 never tiers
    /// (objects of dropped tiered segments are still deleted).
    std::int64_t _tier_after_ms = 0;
    /// Keep a fetched-back copy this long after the read that fetched it.
    std::int64_t _keep_fetched_ms = std::int64_t{10} * 60 * 1000;
};

struct tiering_stats {
    std::uint64_t _sealed = 0;
    std::uint64_t _tiered = 0;
    std::uint64_t _deleted = 0;
    std::uint64_t _evicted = 0;
    std::uint64_t _failures = 0;

    auto operator+=(const tiering_stats& o) -> tiering_stats& {
        _sealed += o._sealed;
        _tiered += o._tiered;
        _deleted += o._deleted;
        _evicted += o._evicted;
        _failures += o._failures;
        return *this;
    }
};

/// What the pass reads from the topic group and how it proposes. Each
/// read is taken under whatever lock guards the state machine.
struct tiering_group {
    std::function<std::vector<tier_candidate>(std::int64_t sealed_before_ms)> _candidates;
    std::function<std::vector<seal_log_command>(std::int64_t sealed_before_ms)> _to_seal;
    std::function<std::vector<record_segment_descriptor>()> _tiered;
    std::function<std::vector<record_segment_descriptor>()> _untiered;
    /// Proposes and waits for the apply; true when it applied ok.
    std::function<bool(const topic_command&)> _propose;
};

/// One pass. `leader` says whether this node leads the topic group: only
/// the leader uploads and deletes objects; every node evicts the copies it
/// fetched once reads stopped wanting them.
inline auto tiering_pass(const tiering_group& group, segment_store& store, const tier_store& tier,
                         fetched_segments& fetched, const tiering_config& config, bool leader,
                         std::int64_t now_ms) -> tiering_stats {
    tiering_stats stats;
    if (!tier.configured()) {
        return stats;
    }
    if (leader) {
        for (const auto& d : group._untiered()) {
            try {
                tier._remove(segment_object_key(tier._prefix, d));
                if (group._propose(forget_tiered_command{d._stream, d._first_seq, d._sha256})) {
                    ++stats._deleted;
                }
            } catch (const std::exception&) {
                ++stats._failures;
            }
        }
        if (config._tier_after_ms > 0) {
            // An idle archive's active segment is sealed first, so this
            // same pass can tier it.
            for (const auto& c : group._to_seal(now_ms - config._tier_after_ms)) {
                try {
                    if (group._propose(c)) {
                        ++stats._sealed;
                    }
                } catch (const std::exception&) {
                    ++stats._failures;
                }
            }
            for (const auto& c : group._candidates(now_ms - config._tier_after_ms)) {
                const auto& d = c._segment;
                // Not here, or not intact: a later leader tiers it.
                if (!store.has_segment(d)) {
                    continue;
                }
                try {
                    const auto bytes = store.read_segment_bytes(d._stream, d._first_seq, d._bytes);
                    if (!bytes || bytes->size() != d._bytes) {
                        continue;
                    }
                    tier._put(segment_object_key(tier._prefix, d),
                              std::string_view(reinterpret_cast<const char*>(bytes->data()),
                                               bytes->size()));
                    if (group._propose(tier_segment_command{c._topic_id, c._partition, d._first_seq,
                                                            d._sha256})) {
                        ++stats._tiered;
                    }
                } catch (const std::exception&) {
                    ++stats._failures;
                }
            }
        }
    }
    for (const auto& d : group._tiered()) {
        if (!store.has_segment(d) ||
            fetched.recent(d._stream, d._first_seq, now_ms, config._keep_fetched_ms)) {
            continue;
        }
        if (store.remove_segment(d._stream, d._first_seq)) {
            fetched.forget(d._stream, d._first_seq);
            ++stats._evicted;
        }
    }
    return stats;
}

}  // namespace kythira::sns
