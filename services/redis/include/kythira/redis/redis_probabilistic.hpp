// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// One door to the probabilistic types' commands (redis-general-data-types
/// task 50): the front end, scripts and tests ask here, and each call goes
/// to the type the command id belongs to (redis_bloom_exec.hpp,
/// redis_cuckoo_exec.hpp).

#include <kythira/redis/redis_bloom_cmd.hpp>
#include <kythira/redis/redis_bloom_exec.hpp>
#include <kythira/redis/redis_command_ids.hpp>
#include <kythira/redis/redis_cuckoo_cmd.hpp>
#include <kythira/redis/redis_cuckoo_exec.hpp>
#include <kythira/redis/redis_reply.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace kythira::redis_probabilistic {

[[nodiscard]] constexpr auto is_write(redis_command_id id) noexcept -> bool {
    return redis_bloom_cmd::is_write(id) || redis_cuckoo_cmd::is_write(id);
}

/// The refusal a command gives before its key is read.
[[nodiscard]] inline auto precheck(redis_command_id id, std::span<const std::string> argv)
    -> std::optional<redis_reply> {
    if (redis_cuckoo_cmd::owns(id)) {
        return redis_cuckoo_cmd::precheck(id, argv);
    }
    return redis_bloom_cmd::precheck(id, argv);
}

/// A write's record arguments, or the refusal.
[[nodiscard]] inline auto write_args(redis_command_id id, const std::vector<std::string>& argv,
                                     std::uint64_t max_bytes)
    -> std::variant<std::vector<std::string>, redis_reply> {
    if (redis_cuckoo_cmd::owns(id)) {
        return redis_cuckoo_detail::write_args(id, argv, max_bytes);
    }
    return redis_bloom_detail::write_args(id, argv, max_bytes);
}

/// A local read's answer in RESP `version`'s shape.
[[nodiscard]] inline auto shaped(redis_command_id id, std::span<const std::string> argv,
                                 redis_reply reply, int version) -> redis_reply {
    if (redis_cuckoo_cmd::owns(id)) {
        return redis_cuckoo_cmd::shaped(id, std::move(reply), version);
    }
    return redis_bloom_cmd::shaped(id, argv, std::move(reply), version);
}

/// A RESP2 answer from another node in RESP3's shapes.
[[nodiscard]] inline auto from_resp2(redis_command_id id, std::span<const std::string> argv,
                                     redis_reply tree) -> redis_reply {
    if (redis_cuckoo_cmd::owns(id)) {
        return redis_cuckoo_cmd::from_resp2(id, std::move(tree));
    }
    return redis_bloom_cmd::from_resp2(id, argv, std::move(tree));
}

}  // namespace kythira::redis_probabilistic
