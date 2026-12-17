// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_confirm_handoff.hpp
/// @brief A front end without the delivery role hands Subscribe's
///        confirmations to a delivery node
///        (`.kiro/specs/sns-compatible-notifications/` task 9,
///        Requirements 10.3 and 10.5).
///
/// A confirmation goes to the subscriber's endpoint, so sending it can need
/// the credentials for real SQS, Kythira SQS or SMTP, which only delivery
/// nodes hold. A front end apart therefore sends nothing itself: it posts
/// the subscription's id and the index its commit reached to a delivery
/// node of `SNS_DELIVERY_ENDPOINTS` at `/_kythira/sns/v1/confirm`. The
/// delivery node reads the subscription and its topic back from the data
/// layer at or after that index (so it sees the commit the front end just
/// made) and, if it is still pending, sends the confirmation with the token
/// the topic state holds. The answer is 202 once the job is queued.
///
/// `confirmation_handoff` is the front end's half: a queue and one thread,
/// so Subscribe answers without waiting, as on SNS. Each hand-off tries the
/// delivery nodes in turn, starting after the one that last took a job, for
/// a few rounds with backoff, and is dropped with a count after that: the
/// subscriber can ask again (Subscribe with the same arguments sends a new
/// confirmation), which is what SNS leaves it to do when a confirmation is
/// lost.

#include <kythira/sns/sns_codec.hpp>
#include <kythira/sns/sns_remote_store.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_topic_state_machine.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace kythira::sns {

inline constexpr std::string_view k_confirm_path = "/_kythira/sns/v1/confirm";

/// One confirmation to send: which subscription, and the applied index the
/// delivery node's read must reach to see it.
struct confirm_request {
    std::uint64_t _subscription_id = 0;
    std::uint64_t _min_index = 0;

    friend auto operator==(const confirm_request&, const confirm_request&) -> bool = default;
};

[[nodiscard]] inline auto encode_confirm(const confirm_request& c) -> std::string {
    codec::writer w;
    w.u8(1).u64(c._subscription_id).u64(c._min_index);
    const auto b = w.take();
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

/// @throws sns_codec_error for anything but one whole version-1 request.
[[nodiscard]] inline auto decode_confirm(std::string_view in) -> confirm_request {
    codec::reader r(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(in.data()), in.size()));
    if (r.u8() != 1) {
        throw sns_codec_error("sns confirm: unknown version");
    }
    confirm_request c;
    c._subscription_id = r.u64();
    c._min_index = r.u64();
    r.expect_end("confirm");
    if (c._subscription_id == 0) {
        throw sns_codec_error("sns confirm: no subscription");
    }
    return c;
}

/// The topic and subscription a confirmation is for, read from `store`;
/// nullopt when the subscription is gone, already confirmed or carries no
/// token (nothing to send).
[[nodiscard]] inline auto pending_confirmation(const topic_store& store,
                                               std::uint64_t subscription_id)
    -> std::optional<std::pair<topic_record, subscription_record>> {
    auto s = store.find_subscription(subscription_id);
    if (!s || s->_confirmed || s->_token.empty()) {
        return std::nullopt;
    }
    auto t = store.topic_by_id(s->_topic_id);
    if (!t) {
        return std::nullopt;
    }
    return std::pair{std::move(*t), std::move(*s)};
}

/// The front end's half: hands each confirmation to a delivery node on a
/// thread of its own.
class confirmation_handoff {
public:
    struct options {
        /// Rounds over every delivery node before a hand-off is dropped.
        std::size_t _rounds = 5;
        /// The wait after the first failed round; doubled each round.
        std::chrono::milliseconds _backoff{100};
    };

    /// @throws std::invalid_argument without a delivery node or transport.
    confirmation_handoff(std::vector<std::string> delivery_endpoints, peer_call call)
        : confirmation_handoff(std::move(delivery_endpoints), std::move(call), options{}) {}
    confirmation_handoff(std::vector<std::string> delivery_endpoints, peer_call call, options o)
        : _endpoints(std::move(delivery_endpoints)), _call(std::move(call)), _opt(o) {
        if (_endpoints.empty() || !_call) {
            throw std::invalid_argument("confirmation_handoff: no delivery node, or no transport");
        }
        _thread = std::thread([this] { loop(); });
    }
    confirmation_handoff(const confirmation_handoff&) = delete;
    auto operator=(const confirmation_handoff&) -> confirmation_handoff& = delete;
    confirmation_handoff(confirmation_handoff&&) = delete;
    auto operator=(confirmation_handoff&&) -> confirmation_handoff& = delete;
    /// Stops at once: what is queued is dropped (and counted).
    ~confirmation_handoff() {
        {
            const std::scoped_lock lock(_mu);
            _stopping = true;
        }
        _cv.notify_all();
        _thread.join();
    }

    void post(confirm_request c) {
        {
            const std::scoped_lock lock(_mu);
            _queue.push_back(c);
        }
        _cv.notify_all();
    }

    /// Hand-offs a delivery node took, and ones dropped after every round.
    [[nodiscard]] auto handed() const -> std::uint64_t { return _handed.load(); }
    [[nodiscard]] auto dropped() const -> std::uint64_t { return _dropped.load(); }

private:
    std::vector<std::string> _endpoints;
    peer_call _call;
    options _opt;
    std::mutex _mu;
    std::condition_variable _cv;
    std::deque<confirm_request> _queue;
    bool _stopping = false;
    std::size_t _next = 0;
    std::atomic<std::uint64_t> _handed{0};
    std::atomic<std::uint64_t> _dropped{0};
    std::thread _thread;

    void loop() {
        std::unique_lock lock(_mu);
        for (;;) {
            _cv.wait(lock, [this] { return _stopping || !_queue.empty(); });
            if (_stopping) {
                _dropped += _queue.size();
                return;
            }
            const auto c = _queue.front();
            _queue.pop_front();
            lock.unlock();
            const bool ok = hand(c);
            lock.lock();
            if (ok) {
                ++_handed;
            } else {
                ++_dropped;
            }
        }
    }

    /// Every delivery node in turn, for `_rounds` rounds; false once the
    /// handoff is stopping or every round failed.
    auto hand(const confirm_request& c) -> bool {
        const auto body = encode_confirm(c);
        auto wait = _opt._backoff;
        for (std::size_t round = 0; round < _opt._rounds; ++round) {
            for (std::size_t i = 0; i < _endpoints.size(); ++i) {
                const auto at = (_next + i) % _endpoints.size();
                const auto r = _call(_endpoints[at], k_confirm_path, body);
                if (r && r->_status == 202) {
                    _next = (at + 1) % _endpoints.size();
                    return true;
                }
            }
            std::unique_lock lock(_mu);
            if (_cv.wait_for(lock, wait, [this] { return _stopping; })) {
                return false;
            }
            wait *= 2;
        }
        return false;
    }
};

}  // namespace kythira::sns
