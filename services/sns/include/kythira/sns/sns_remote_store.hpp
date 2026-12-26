// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_remote_store.hpp
/// @brief The topic state over the network, for a node without the data
///        role (`.kiro/specs/sns-compatible-notifications/` task 9,
///        Requirement 10.2).
///
/// `remote_topic_store` is the `topic_store` and `delivery_state` of a
/// front end (or, later, a delivery node) that holds no replica. It knows
/// the data nodes' SNS listeners by URL:
///
/// - A command goes to `POST /_kythira/sns/v1/propose` on each data node in
///   turn, starting with the one that last committed: only the group's
///   leader commits it (a follower answers 503 and the next is tried), so
///   it is never proposed twice by this store. What it committed and at
///   which index comes back.
/// - A read goes to `POST /_kythira/sns/v1/query` (`sns_data_access.hpp`),
///   asking for at least the highest index this store has seen committed,
///   so the handler that just created a topic reads it back. A data node
///   whose replica is behind answers 503, and the next one is asked.
///
/// A call that fails everywhere answers as a local store with no replica
/// would: nullopt for a commit (the client retries) and the read's empty
/// value. Every call is signed with the cluster's forwarding secret by the
/// transport the module supplies.

#include <kythira/sns/sns_data_access.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::sns {

/// What a peer answered: its status and body.
struct peer_answer {
    unsigned _status = 0;
    std::string _body;
};

/// Posts a signed internal call to `base_url` + `path`; nullopt when the
/// peer could not be reached.
using peer_call = std::function<std::optional<peer_answer>(
    const std::string& base_url, std::string_view path, const std::string& body)>;

class remote_topic_store final : public topic_store, public delivery_state {
public:
    /// @throws std::invalid_argument without a data node or a transport.
    /// `group` of `groups` is the topic group this store reads
    /// (`sns_topic_groups.hpp`); 0 groups, an unrouted store, reads as
    /// callers did before there were several.
    remote_topic_store(std::vector<std::string> data_endpoints, peer_call call,
                       std::uint32_t group = 0, std::uint32_t groups = 0)
        : _endpoints(std::move(data_endpoints)),
          _call(std::move(call)),
          _group(group),
          _groups(groups) {
        if (_endpoints.empty() || !_call) {
            throw std::invalid_argument("remote_topic_store: no data node, or no transport");
        }
    }

    // ---- commits ----------------------------------------------------------

    auto submit(const topic_command& c) -> std::optional<apply_result> override {
        const auto bytes = encode_command(c);
        const std::string body(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto n = _endpoints.size();
        const auto first = _leader.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < n; ++i) {
            const auto at = (first + i) % n;
            const auto r = _call(_endpoints[at], forward::k_propose_path, body);
            if (!r || r->_status != 200) {
                continue;
            }
            const auto committed = forward::decode_committed(r->_body);
            if (!committed) {
                continue;
            }
            _leader.store(at, std::memory_order_relaxed);
            raise_index(committed->_applied_index);
            ++_commits;
            try {
                return decode_result(committed->_result);
            } catch (const sns_codec_error&) {
                return std::nullopt;
            }
        }
        ++_failures;
        return std::nullopt;
    }

    // ---- the handlers' reads (topic_store) ----------------------------------

    [[nodiscard]] auto find_topic(std::string_view account, std::string_view name) const
        -> std::optional<topic_record> override {
        data_read q{._kind = data_read::kind::find_topic};
        q._account = std::string(account);
        q._name = std::string(name);
        return ask(q, std::optional<topic_record>{}, [](codec::reader& r) {
            return data_wire::get_optional(r, data_wire::get_topic);
        });
    }

    [[nodiscard]] auto list_topics(std::string_view account, std::string_view start_after,
                                   std::size_t limit) const -> std::vector<topic_record> override {
        data_read q{._kind = data_read::kind::list_topics};
        q._account = std::string(account);
        q._name = std::string(start_after);
        q._limit = limit;
        return ask(q, std::vector<topic_record>{}, [](codec::reader& r) {
            return data_wire::get_list(r, 40, data_wire::get_topic);
        });
    }

    [[nodiscard]] auto subscriptions_of(std::uint64_t topic_id) const
        -> std::vector<subscription_record> override {
        data_read q{._kind = data_read::kind::subscriptions_of, ._id = topic_id};
        return ask(q, std::vector<subscription_record>{}, subscriptions);
    }

    [[nodiscard]] auto find_subscription(std::uint64_t id) const
        -> std::optional<subscription_record> override {
        data_read q{._kind = data_read::kind::find_subscription, ._id = id};
        return ask(q, std::optional<subscription_record>{}, [](codec::reader& r) {
            return data_wire::get_optional(r, data_wire::get_subscription);
        });
    }

    [[nodiscard]] auto topic_by_id(std::uint64_t id) const -> std::optional<topic_record> override {
        data_read q{._kind = data_read::kind::topic_by_id, ._id = id};
        return ask(q, std::optional<topic_record>{}, [](codec::reader& r) {
            return data_wire::get_optional(r, data_wire::get_topic);
        });
    }

    [[nodiscard]] auto subscriptions_after(std::uint64_t after_id, std::size_t limit) const
        -> std::vector<subscription_record> override {
        data_read q{._kind = data_read::kind::subscriptions_after, ._id = after_id};
        q._limit = limit;
        return ask(q, std::vector<subscription_record>{}, subscriptions);
    }

    [[nodiscard]] auto replays_of(std::uint64_t subscription_id) const
        -> std::vector<replay_record> override {
        data_read q{._kind = data_read::kind::replays_of, ._id = subscription_id};
        return ask(q, std::vector<replay_record>{}, [](codec::reader& r) {
            return data_wire::get_list(r, 25, data_wire::get_replay);
        });
    }

    // ---- the delivery workers' reads (delivery_state) -----------------------

    [[nodiscard]] auto topic_ids() const -> std::vector<std::uint64_t> override {
        data_read q{._kind = data_read::kind::topic_ids};
        return ask(q, std::vector<std::uint64_t>{}, [](codec::reader& r) {
            return data_wire::get_list(r, 8, [](codec::reader& i) { return i.u64(); });
        });
    }

    [[nodiscard]] auto subscriptions_in(const delivery_partition& p) const
        -> std::vector<subscription_record> override {
        data_read q{._kind = data_read::kind::subscriptions_in, ._id = p._topic_id};
        q._partition = p._partition;
        q._bucket = p._bucket;
        return ask(q, std::vector<subscription_record>{}, subscriptions);
    }

    [[nodiscard]] auto cursor(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::uint64_t override {
        data_read q{._kind = data_read::kind::cursor, ._id = subscription_id};
        q._partition = partition;
        return ask(q, std::uint64_t{0}, [](codec::reader& r) { return r.u64(); });
    }

    [[nodiscard]] auto retries_of(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::vector<std::pair<std::uint64_t, retry_record>> override {
        data_read q{._kind = data_read::kind::retries_of, ._id = subscription_id};
        q._partition = partition;
        return ask(q, std::vector<std::pair<std::uint64_t, retry_record>>{}, [](codec::reader& r) {
            return data_wire::get_list(r, 20, [](codec::reader& i) {
                const auto seq = i.u64();
                retry_record rec;
                rec._attempt = i.u32();
                rec._next_ms = i.i64();
                return std::pair{seq, rec};
            });
        });
    }

    [[nodiscard]] auto last_seq(std::uint64_t topic_id, std::uint32_t partition) const
        -> std::uint64_t override {
        data_read q{._kind = data_read::kind::last_seq, ._id = topic_id};
        q._partition = partition;
        return ask(q, std::uint64_t{0}, [](codec::reader& r) { return r.u64(); });
    }

    [[nodiscard]] auto read(std::uint64_t topic_id, std::uint32_t partition, std::uint64_t from_seq,
                            std::size_t max_records) const -> std::vector<segment_record> override {
        data_read q{._kind = data_read::kind::read_log, ._id = topic_id};
        q._partition = partition;
        q._from = from_seq;
        q._limit = max_records;
        return ask(q, std::vector<segment_record>{}, [](codec::reader& r) {
            return data_wire::get_list(r, 20, [](codec::reader& i) {
                segment_record rec;
                rec._seq = i.u64();
                rec._timestamp_ms = i.i64();
                rec._data = i.bytes();
                return rec;
            });
        });
    }

    [[nodiscard]] auto replay(std::uint64_t subscription_id, std::uint32_t partition) const
        -> std::optional<replay_record> override {
        data_read q{._kind = data_read::kind::replay, ._id = subscription_id};
        q._partition = partition;
        return ask(q, std::optional<replay_record>{}, [](codec::reader& r) {
            return data_wire::get_optional(r, data_wire::get_replay);
        });
    }

    [[nodiscard]] auto first_seq_at(std::uint64_t topic_id, std::uint32_t partition,
                                    std::int64_t timestamp_ms) const -> std::uint64_t override {
        data_read q{._kind = data_read::kind::first_seq_at, ._id = topic_id};
        q._partition = partition;
        q._timestamp_ms = timestamp_ms;
        return ask(q, std::uint64_t{1}, [](codec::reader& r) { return r.u64(); });
    }

    [[nodiscard]] auto lease_of(const delivery_partition& p) const
        -> std::optional<lease_record> override {
        data_read q{._kind = data_read::kind::lease_of, ._id = p._topic_id};
        q._partition = p._partition;
        q._bucket = p._bucket;
        return ask(q, std::optional<lease_record>{}, [](codec::reader& r) {
            return data_wire::get_optional(r, [](codec::reader& i) {
                lease_record l;
                l._owner = i.str();
                l._token = i.u64();
                l._expires_ms = i.i64();
                return l;
            });
        });
    }

    [[nodiscard]] auto layer_members() const -> std::vector<layers::layer_member> override {
        const data_read q{._kind = data_read::kind::layer_members};
        return ask(q, std::vector<layers::layer_member>{}, [](codec::reader& r) {
            std::vector<layers::layer_member> out;
            try {
                // Held by name: a range-for over `parse(...).as_array()`
                // would loop over a destroyed temporary before C++23's
                // lifetime extension (not in GCC 13).
                const auto parsed = boost::json::parse(r.str());
                for (const auto& m : parsed.as_array()) {
                    out.push_back(layers::layer_membership_core::member_from_json(m.as_object()));
                }
            } catch (const std::exception& e) {
                throw sns_codec_error(std::string("sns data read: bad member list: ") + e.what());
            }
            return out;
        });
    }

    [[nodiscard]] auto signing_keys() const -> signing_key_list override {
        const data_read q{._kind = data_read::kind::signing_keys};
        return ask(q, signing_key_list{}, [](codec::reader& r) {
            signing_key_list out;
            out._adds = r.u64();
            out._keys = data_wire::get_list(r, 12, [](codec::reader& i) {
                shared_signing_key k;
                k._id = i.str();
                k._added_ms = i.i64();
                k._sealed = i.bytes();
                return k;
            });
            return out;
        });
    }

    // ---- counters -----------------------------------------------------------

    [[nodiscard]] auto commits() const -> std::uint64_t { return _commits.load(); }
    [[nodiscard]] auto failures() const -> std::uint64_t { return _failures.load(); }
    /// The highest applied index a commit answered.
    [[nodiscard]] auto seen_index() const -> std::uint64_t { return _index.load(); }

    /// Raises the index every later read asks for to at least `index`: a
    /// commit made elsewhere (a front end's, handed to a delivery node)
    /// that this store's reads must see.
    void observe(std::uint64_t index) { raise_index(index); }

private:
    std::vector<std::string> _endpoints;
    peer_call _call;
    std::uint32_t _group = 0;
    std::uint32_t _groups = 0;
    std::atomic<std::size_t> _leader{0};
    mutable std::atomic<std::size_t> _reader{0};
    std::atomic<std::uint64_t> _index{0};
    std::atomic<std::uint64_t> _commits{0};
    mutable std::atomic<std::uint64_t> _failures{0};

    static auto subscriptions(codec::reader& r) -> std::vector<subscription_record> {
        return data_wire::get_list(r, 50, data_wire::get_subscription);
    }

    void raise_index(std::uint64_t index) {
        auto cur = _index.load(std::memory_order_relaxed);
        while (cur < index && !_index.compare_exchange_weak(cur, index)) {
        }
    }

    /// `q` at the first data node that answers it, starting with the last
    /// that did; `fallback` when none does.
    template<typename R, typename Decode>
    [[nodiscard]] auto ask(data_read q, R fallback, Decode decode) const -> R {
        q._min_index = _index.load(std::memory_order_relaxed);
        q._group = _group;
        q._groups = _groups;
        const auto bytes = encode_read(q);
        const std::string body(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto n = _endpoints.size();
        const auto first = _reader.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < n; ++i) {
            const auto at = (first + i) % n;
            const auto r = _call(_endpoints[at], data_wire::k_query_path, body);
            if (!r || r->_status != 200) {
                continue;
            }
            try {
                const auto* p = reinterpret_cast<const std::byte*>(r->_body.data());
                codec::reader in(std::span<const std::byte>(p, r->_body.size()));
                auto out = decode(in);
                in.expect_end("data answer");
                _reader.store(at, std::memory_order_relaxed);
                return out;
            } catch (const sns_codec_error&) {
                continue;
            }
        }
        ++_failures;
        return fallback;
    }
};

}  // namespace kythira::sns
