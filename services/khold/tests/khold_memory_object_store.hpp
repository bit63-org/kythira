// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// An antikythera object store in memory, for the snapshot tests (task 27e):
// every request is served from a map under one lock, and `fail_next` makes
// that many requests fail with `io` first, which a retry can fix.

#include "objstore/object_store.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace khold_test {

namespace objstore = ak::objstore;

// An object store in memory. `fail_next` makes that many requests fail
// with `io` first (a retry can fix them).
class MemoryStore final : public objstore::ObjectStore {
public:
    std::map<std::string, std::vector<std::byte>> objects;
    std::vector<std::string> puts;
    int fail_next{0};

    // An object's bytes, under the lock (for tests racing an uploader).
    [[nodiscard]] auto copy(std::string_view key) -> std::optional<std::vector<std::byte>> {
        const std::lock_guard lock{_mu};
        const auto it = objects.find(std::string(key));
        if (it == objects.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    auto get_range(std::string_view key, std::uint64_t offset, std::span<std::byte> out,
                   Clock::time_point) -> std::expected<void, objstore::FetchError> override {
        const std::lock_guard lock{_mu};
        const auto it = objects.find(std::string(key));
        if (it == objects.end() || offset + out.size() > it->second.size()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        std::copy_n(it->second.begin() + static_cast<std::ptrdiff_t>(offset), out.size(),
                    out.begin());
        return {};
    }
    auto get(std::string_view key, std::size_t max_bytes, Clock::time_point)
        -> std::expected<std::vector<std::byte>, objstore::FetchError> override {
        const std::lock_guard lock{_mu};
        if (auto f = failing()) {
            return std::unexpected(*f);
        }
        const auto it = objects.find(std::string(key));
        if (it == objects.end()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        if (it->second.size() > max_bytes) {
            return std::unexpected(objstore::FetchError::too_large);
        }
        return it->second;
    }
    auto head(std::string_view key, Clock::time_point)
        -> std::expected<std::uint64_t, objstore::FetchError> override {
        const std::lock_guard lock{_mu};
        if (auto f = failing()) {
            return std::unexpected(*f);
        }
        const auto it = objects.find(std::string(key));
        if (it == objects.end()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        return it->second.size();
    }
    auto put(std::string_view key, std::span<const std::byte> bytes, Clock::time_point)
        -> std::expected<void, objstore::FetchError> override {
        const std::lock_guard lock{_mu};
        if (auto f = failing()) {
            return std::unexpected(*f);
        }
        objects[std::string(key)].assign(bytes.begin(), bytes.end());
        puts.emplace_back(key);
        return {};
    }

private:
    auto failing() -> std::optional<objstore::FetchError> {
        if (fail_next > 0) {
            --fail_next;
            return objstore::FetchError::io;
        }
        return std::nullopt;
    }
    std::mutex _mu;
};

}  // namespace khold_test
