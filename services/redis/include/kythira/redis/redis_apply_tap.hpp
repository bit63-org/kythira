// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_apply_tap.hpp
/// @brief The hook a Redis KV state machine calls around each write it
///        applies, for the change feed (.kiro/specs/redis-migration-tooling/
///        task 6, design Component 4, Requirements 6.2 and 6.7).
///
/// A state machine holds an optional tap. With none installed, which is
/// the normal case, each apply pays one null check (Requirement 6.7). With
/// one installed, the state machine calls, all under the group's lock:
///
/// - `on_write(command, reader)` before it applies each write of an entry
///   (a plain entry has one; a transaction's commit applies one per key it
///   wrote, all at the commit's index). The tap names the keys the write
///   may change and reads their values before it through `reader`.
/// - `on_applied(index, reader)` once the entry's writes are in the store:
///   the tap reads the keys' values after it and records the effects.
/// - `on_discard()` when staged writes were thrown away (an entry that
///   failed to apply); the next `on_write` starts a new entry.
/// - `on_reset(index)` when the store was replaced or cut other than by an
///   entry (a snapshot install, a split, a merge, a drop): the effects
///   before `index` cannot be told apart from it, so a consumer that relied
///   on them starts again.
///
/// This header only declares the interface and the reader adaptor, so the
/// state machines can include it; the change feed (redis_change_feed.hpp)
/// implements it.

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace kythira {

struct redis_kv_value_entry;

/// What a tap may read of the store it is installed in, at the moment it
/// is called.
class redis_apply_tap_reader {
public:
    using entry_handle = std::shared_ptr<const redis_kv_value_entry>;

    redis_apply_tap_reader() = default;
    redis_apply_tap_reader(const redis_apply_tap_reader&) = delete;
    auto operator=(const redis_apply_tap_reader&) -> redis_apply_tap_reader& = delete;
    redis_apply_tap_reader(redis_apply_tap_reader&&) = delete;
    auto operator=(redis_apply_tap_reader&&) -> redis_apply_tap_reader& = delete;
    virtual ~redis_apply_tap_reader() = default;

    /// The key's entry, expired or not; null when absent.
    [[nodiscard]] virtual auto find(std::string_view key) const -> entry_handle = 0;

    /// Every key in the byte range `[from, to)` of the keys themselves (a
    /// range delete's range), until `f` returns false.
    virtual auto keys_in(std::string_view from, const std::optional<std::string>& to,
                         const std::function<bool(const std::string&)>& f) const -> void = 0;
};

/// The reader over a state machine with the in-memory machine's read API.
template<typename SM> class redis_apply_tap_reader_of final : public redis_apply_tap_reader {
public:
    explicit redis_apply_tap_reader_of(const SM& sm) noexcept : _sm(sm) {}

    [[nodiscard]] auto find(std::string_view key) const -> entry_handle override {
        return _sm.lookup(key);
    }

    auto keys_in(std::string_view from, const std::optional<std::string>& to,
                 const std::function<bool(const std::string&)>& f) const -> void override {
        if constexpr (requires(const SM& m, std::string_view a,
                               const std::optional<std::string>& b) {
                          m.scan_user_range(a, b,
                                            [](const std::string&, auto&&...) { return true; });
                      }) {
            _sm.scan_user_range(from, to,
                                [&f](const std::string& key, auto&&...) { return f(key); });
        } else {
            // The engine store's range deletes walk `scan_keys`, which is
            // byte order there.
            _sm.scan_keys(from, to, [&f](const std::string& key, auto&&...) { return f(key); });
        }
    }

private:
    const SM& _sm;
};

/// The hook itself (see the file comment).
class redis_apply_tap {
public:
    redis_apply_tap() = default;
    redis_apply_tap(const redis_apply_tap&) = delete;
    auto operator=(const redis_apply_tap&) -> redis_apply_tap& = delete;
    redis_apply_tap(redis_apply_tap&&) = delete;
    auto operator=(redis_apply_tap&&) -> redis_apply_tap& = delete;
    virtual ~redis_apply_tap() = default;

    virtual auto on_write(std::span<const std::byte> command, const redis_apply_tap_reader& reader)
        -> void = 0;
    virtual auto on_applied(std::uint64_t index, const redis_apply_tap_reader& reader) -> void = 0;
    virtual auto on_discard() noexcept -> void = 0;
    virtual auto on_reset(std::uint64_t index) noexcept -> void = 0;
};

/// One write applied under a tap: `on_write` now, and `on_applied` when
/// the scope ends normally or `on_discard` when it ends by an exception.
/// For state machines that apply and store each write in one call.
template<typename SM> class redis_apply_tap_scope {
public:
    redis_apply_tap_scope(redis_apply_tap* tap, const SM& sm, std::span<const std::byte> command,
                          std::uint64_t index)
        : _tap(tap), _sm(sm), _index(index), _exceptions(std::uncaught_exceptions()) {
        if (_tap != nullptr) {
            try {
                _tap->on_write(command, redis_apply_tap_reader_of<SM>(_sm));
            } catch (...) {
                // A tap never fails the apply: the feed marks its own gap.
                _tap->on_reset(index);
            }
        }
    }

    redis_apply_tap_scope(const redis_apply_tap_scope&) = delete;
    auto operator=(const redis_apply_tap_scope&) -> redis_apply_tap_scope& = delete;
    redis_apply_tap_scope(redis_apply_tap_scope&&) = delete;
    auto operator=(redis_apply_tap_scope&&) -> redis_apply_tap_scope& = delete;

    ~redis_apply_tap_scope() {
        if (_tap == nullptr) {
            return;
        }
        try {
            if (std::uncaught_exceptions() > _exceptions) {
                _tap->on_discard();
            } else {
                _tap->on_applied(_index, redis_apply_tap_reader_of<SM>(_sm));
            }
        } catch (...) {
            // A tap never fails the apply: the feed marks its own gap.
            _tap->on_reset(_index);
        }
    }

private:
    redis_apply_tap* _tap;
    const SM& _sm;
    std::uint64_t _index;
    int _exceptions;
};

}  // namespace kythira
