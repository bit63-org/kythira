// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_info_fields.hpp
/// @brief Every field of Redis 7.4's `INFO everything`, section by section,
///        with the value Kythira reports where it has none of its own
///        (.kiro/specs/redis-general-data-types/ task 45, Requirement
///        45.6: "every section Redis has, with Kythira's values or Redis's
///        zero values where a field has no meaning").
///
/// The front end writes the fields it knows; `fill_info` then appends,
/// at the end of each section, every Redis field that section still
/// lacks, in Redis's order, with the value below: Redis's own value on an
/// idle server with nothing configured (0, `ok`, `-1`, `noeviction`).
/// Tools that index INFO fields unconditionally then find them all.

#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::redis_info_fields {

struct field {
    std::string_view name;
    std::string_view value;
};

struct section {
    std::string_view title;
    std::vector<field> fields;
};

/// Redis 7.4.12's sections and fields (`INFO everything` on an idle
/// server), less the per-command, per-error and per-database lines.
inline auto sections() -> const std::vector<section>& {
    static const std::vector<section> k_sections = {
        {"Server",
         {{"redis_git_sha1", "00000000"},
          {"redis_git_dirty", "0"},
          {"redis_build_id", "0000000000000000"},
          {"os", "0"},
          {"monotonic_clock", "POSIX clock_gettime"},
          {"multiplexing_api", "epoll"},
          {"atomicvar_api", "c11-builtin"},
          {"gcc_version", "0"},
          {"process_id", "0"},
          {"process_supervised", "no"},
          {"run_id", "0"},
          {"tcp_port", "0"},
          {"server_time_usec", "0"},
          {"uptime_in_days", "0"},
          {"hz", "10"},
          {"configured_hz", "10"},
          {"lru_clock", "0"},
          {"executable", "0"},
          {"config_file", ""},
          {"io_threads_active", "0"},
          {"listener0", "name=tcp,bind=*,port=0"}}},
        {"Clients",
         {{"connected_clients", "0"},
          {"cluster_connections", "0"},
          {"maxclients", "0"},
          {"client_recent_max_input_buffer", "0"},
          {"client_recent_max_output_buffer", "0"},
          {"blocked_clients", "0"},
          {"tracking_clients", "0"},
          {"pubsub_clients", "0"},
          {"watching_clients", "0"},
          {"clients_in_timeout_table", "0"},
          {"total_watched_keys", "0"},
          {"total_blocking_keys", "0"},
          {"total_blocking_keys_on_nokey", "0"}}},
        {"Memory",
         {{"used_memory", "0"},
          {"used_memory_human", "0B"},
          {"used_memory_rss", "0"},
          {"used_memory_rss_human", "0B"},
          {"used_memory_peak", "0"},
          {"used_memory_peak_human", "0B"},
          {"used_memory_peak_perc", "0.00%"},
          {"used_memory_overhead", "0"},
          {"used_memory_startup", "0"},
          {"used_memory_dataset", "0"},
          {"used_memory_dataset_perc", "0.00%"},
          {"allocator_allocated", "0"},
          {"allocator_active", "0"},
          {"allocator_resident", "0"},
          {"allocator_muzzy", "0"},
          {"total_system_memory", "0"},
          {"total_system_memory_human", "0B"},
          {"used_memory_lua", "0"},
          {"used_memory_vm_eval", "0"},
          {"used_memory_lua_human", "0B"},
          {"used_memory_scripts_eval", "0"},
          {"number_of_cached_scripts", "0"},
          {"number_of_functions", "0"},
          {"number_of_libraries", "0"},
          {"used_memory_vm_functions", "0"},
          {"used_memory_vm_total", "0"},
          {"used_memory_vm_total_human", "0B"},
          {"used_memory_functions", "0"},
          {"used_memory_scripts", "0"},
          {"used_memory_scripts_human", "0B"},
          {"maxmemory", "0"},
          {"maxmemory_human", "0B"},
          {"maxmemory_policy", "noeviction"},
          {"allocator_frag_ratio", "1.00"},
          {"allocator_frag_bytes", "0"},
          {"allocator_rss_ratio", "1.00"},
          {"allocator_rss_bytes", "0"},
          {"rss_overhead_ratio", "1.00"},
          {"rss_overhead_bytes", "0"},
          {"mem_fragmentation_ratio", "1.00"},
          {"mem_fragmentation_bytes", "0"},
          {"mem_not_counted_for_evict", "0"},
          {"mem_replication_backlog", "0"},
          {"mem_total_replication_buffers", "0"},
          {"mem_clients_slaves", "0"},
          {"mem_clients_normal", "0"},
          {"mem_cluster_links", "0"},
          {"mem_aof_buffer", "0"},
          {"mem_allocator", "libc"},
          {"mem_overhead_db_hashtable_rehashing", "0"},
          {"active_defrag_running", "0"},
          {"lazyfree_pending_objects", "0"},
          {"lazyfreed_objects", "0"}}},
        {"Persistence",
         {{"loading", "0"},
          {"async_loading", "0"},
          {"current_cow_peak", "0"},
          {"current_cow_size", "0"},
          {"current_cow_size_age", "0"},
          {"current_fork_perc", "0.00"},
          {"current_save_keys_processed", "0"},
          {"current_save_keys_total", "0"},
          {"rdb_changes_since_last_save", "0"},
          {"rdb_bgsave_in_progress", "0"},
          {"rdb_last_save_time", "0"},
          {"rdb_last_bgsave_status", "ok"},
          {"rdb_last_bgsave_time_sec", "-1"},
          {"rdb_current_bgsave_time_sec", "-1"},
          {"rdb_saves", "0"},
          {"rdb_last_cow_size", "0"},
          {"rdb_last_load_keys_expired", "0"},
          {"rdb_last_load_keys_loaded", "0"},
          {"aof_enabled", "0"},
          {"aof_rewrite_in_progress", "0"},
          {"aof_rewrite_scheduled", "0"},
          {"aof_last_rewrite_time_sec", "-1"},
          {"aof_current_rewrite_time_sec", "-1"},
          {"aof_last_bgrewrite_status", "ok"},
          {"aof_rewrites", "0"},
          {"aof_rewrites_consecutive_failures", "0"},
          {"aof_last_write_status", "ok"},
          {"aof_last_cow_size", "0"},
          {"module_fork_in_progress", "0"},
          {"module_fork_last_cow_size", "0"}}},
        {"Stats",
         {{"total_connections_received", "0"},
          {"total_commands_processed", "0"},
          {"instantaneous_ops_per_sec", "0"},
          {"total_net_input_bytes", "0"},
          {"total_net_output_bytes", "0"},
          {"total_net_repl_input_bytes", "0"},
          {"total_net_repl_output_bytes", "0"},
          {"instantaneous_input_kbps", "0.00"},
          {"instantaneous_output_kbps", "0.00"},
          {"instantaneous_input_repl_kbps", "0.00"},
          {"instantaneous_output_repl_kbps", "0.00"},
          {"rejected_connections", "0"},
          {"sync_full", "0"},
          {"sync_partial_ok", "0"},
          {"sync_partial_err", "0"},
          {"expired_subkeys", "0"},
          {"expired_keys", "0"},
          {"expired_stale_perc", "0.00"},
          {"expired_time_cap_reached_count", "0"},
          {"expire_cycle_cpu_milliseconds", "0"},
          {"evicted_keys", "0"},
          {"evicted_clients", "0"},
          {"evicted_scripts", "0"},
          {"total_eviction_exceeded_time", "0"},
          {"current_eviction_exceeded_time", "0"},
          {"keyspace_hits", "0"},
          {"keyspace_misses", "0"},
          {"pubsub_channels", "0"},
          {"pubsub_patterns", "0"},
          {"pubsubshard_channels", "0"},
          {"latest_fork_usec", "0"},
          {"total_forks", "0"},
          {"migrate_cached_sockets", "0"},
          {"slave_expires_tracked_keys", "0"},
          {"active_defrag_hits", "0"},
          {"active_defrag_misses", "0"},
          {"active_defrag_key_hits", "0"},
          {"active_defrag_key_misses", "0"},
          {"total_active_defrag_time", "0"},
          {"current_active_defrag_time", "0"},
          {"tracking_total_keys", "0"},
          {"tracking_total_items", "0"},
          {"tracking_total_prefixes", "0"},
          {"unexpected_error_replies", "0"},
          {"total_error_replies", "0"},
          {"dump_payload_sanitizations", "0"},
          {"total_reads_processed", "0"},
          {"total_writes_processed", "0"},
          {"io_threaded_reads_processed", "0"},
          {"io_threaded_writes_processed", "0"},
          {"client_query_buffer_limit_disconnections", "0"},
          {"client_output_buffer_limit_disconnections", "0"},
          {"reply_buffer_shrinks", "0"},
          {"reply_buffer_expands", "0"},
          {"eventloop_cycles", "0"},
          {"eventloop_duration_sum", "0"},
          {"eventloop_duration_cmd_sum", "0"},
          {"instantaneous_eventloop_cycles_per_sec", "0"},
          {"instantaneous_eventloop_duration_usec", "0"},
          {"acl_access_denied_auth", "0"},
          {"acl_access_denied_cmd", "0"},
          {"acl_access_denied_key", "0"},
          {"acl_access_denied_channel", "0"}}},
        {"Replication",
         {{"role", "master"},
          {"connected_slaves", "0"},
          {"master_failover_state", "no-failover"},
          {"master_replid", "0000000000000000000000000000000000000000"},
          {"master_replid2", "0000000000000000000000000000000000000000"},
          {"master_repl_offset", "0"},
          {"second_repl_offset", "-1"},
          {"repl_backlog_active", "0"},
          {"repl_backlog_size", "1048576"},
          {"repl_backlog_first_byte_offset", "0"},
          {"repl_backlog_histlen", "0"}}},
        {"CPU",
         {{"used_cpu_sys", "0.000000"},
          {"used_cpu_user", "0.000000"},
          {"used_cpu_sys_children", "0.000000"},
          {"used_cpu_user_children", "0.000000"},
          {"used_cpu_sys_main_thread", "0.000000"},
          {"used_cpu_user_main_thread", "0.000000"}}},
    };
    return k_sections;
}

/// `text`, an INFO reply body (`# Title` headers and `name:value` lines,
/// each ending in CRLF, a blank line between sections), with each
/// section's missing Redis fields appended to it, before its blank line.
[[nodiscard]] inline auto fill_info(std::string_view text) -> std::string {
    std::string out;
    const section* open = nullptr;
    std::set<std::string_view> present;
    const auto close = [&] {
        if (open != nullptr) {
            for (const auto& f : open->fields) {
                if (!present.contains(f.name)) {
                    out += f.name;
                    out += ':';
                    out += f.value;
                    out += "\r\n";
                }
            }
        }
        open = nullptr;
        present.clear();
    };
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto eol = text.find("\r\n", pos);
        const auto line =
            text.substr(pos, eol == std::string_view::npos ? std::string_view::npos : eol - pos);
        pos = eol == std::string_view::npos ? text.size() : eol + 2;
        if (line.starts_with("# ")) {
            close();
            for (const auto& s : sections()) {
                if (s.title == line.substr(2)) {
                    open = &s;
                }
            }
        } else if (line.empty()) {
            close();
        } else if (auto colon = line.find(':'); colon != std::string_view::npos) {
            present.insert(line.substr(0, colon));
        }
        out += line;
        out += "\r\n";
    }
    close();
    return out;
}

}  // namespace kythira::redis_info_fields
