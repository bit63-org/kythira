// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "concepts.hpp"
#include "types.hpp"
#include "exceptions.hpp"
#include "connection_pool.hpp"
#include "listener_manager.hpp"
#include "connection_tracker.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <random>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include <raft/async_scope.hpp>

namespace network_simulator {

// Forward declarations
template<typename Types> class NetworkNode;

template<typename Types> class Connection;

template<typename Types> class Listener;

template<typename Types> class ConnectionPool;

template<typename Types> class ListenerManager;

template<typename Types> class ConnectionTracker;

// NetworkSimulator Class Template
template<typename Types> class NetworkSimulator {
public:
    // Type aliases from Types template argument
    using address_type = typename Types::address_type;
    using port_type = typename Types::port_type;
    using message_type = typename Types::message_type;
    using connection_type = typename Types::connection_type;
    using listener_type = typename Types::listener_type;
    using node_type = typename Types::node_type;
    using endpoint_type = Endpoint<Types>;
    using connection_id_type = ConnectionId<Types>;

    // Future type aliases
    using future_bool_type = typename Types::future_bool_type;
    using future_message_type = typename Types::future_message_type;
    using future_connection_type = typename Types::future_connection_type;
    using future_listener_type = typename Types::future_listener_type;
    using future_bytes_type = typename Types::future_bytes_type;

    // Connection management configuration
    struct ConnectionConfig {
        std::chrono::milliseconds default_connect_timeout{30000};  // 30 seconds
        std::chrono::milliseconds default_accept_timeout{60000};   // 60 seconds
        bool enable_connection_pooling = true;
        bool enable_connection_tracking = true;
        bool enable_keep_alive = false;

        // Keep-alive: probe a connection quiet for `keep_alive_interval`; close
        // it after `keep_alive_max_missed` consecutive unanswered probes. A
        // probe answers when both directions are routable, every hop passes its
        // reliability roll, and the peer's end is still open. Probes draw from
        // the simulator RNG, so enabling them shifts seeded drop patterns.
        std::chrono::milliseconds keep_alive_interval{30000};  // 30 seconds
        std::size_t keep_alive_max_missed = 3;

        // Idle timeout: close a connection that has moved no data for
        // `idle_timeout`. Keep-alive probes do not reset it.
        bool enable_idle_timeout = false;
        std::chrono::milliseconds idle_timeout{300000};  // 5 minutes

        // Background maintenance, run every `cleanup_interval` while started:
        // expire timed-out connection requests, drop stale pooled connections,
        // and run keep-alive and idle timeouts when they are enabled.
        bool enable_background_cleanup = true;
        std::chrono::milliseconds cleanup_interval{1000};

        // Connection pool configuration
        typename ConnectionPool<Types>::PoolConfig pool_config;
    };

    NetworkSimulator()
        : _rng(std::random_device{}()),
          _started(false),
          _connection_pool(std::make_unique<ConnectionPool<Types>>()),
          _listener_manager(std::make_unique<ListenerManager<Types>>()),
          _connection_tracker(std::make_unique<ConnectionTracker<Types>>()) {
        _connection_tracker->set_keep_alive_probe(
            [this](const endpoint_type& local, const endpoint_type& remote) {
                return probe_keep_alive(local, remote);
            });
    }

    /// Drains before any member is destroyed. `NetworkNode` holds a raw
    /// back-pointer here, and roughly 130 call sites construct this on the
    /// stack, so a node call already in flight would otherwise read freed
    /// members -- observed as an AddressSanitizer heap-use-after-free in
    /// `retrieve_message`'s very first line, `std::unique_lock lock(_mutex)`.
    ///
    /// Declared out-of-line rather than `= default` purely so this can run.
    ~NetworkSimulator();

    // Topology configuration
    auto add_node(address_type address) -> void;
    auto remove_node(address_type address) -> void;
    auto add_edge(address_type from, address_type to, NetworkEdge edge) -> void;
    auto remove_edge(address_type from, address_type to) -> void;

    // Node creation
    auto create_node(address_type address) -> std::shared_ptr<node_type>;

    // Simulation control
    auto start() -> void;
    auto stop() -> void;
    auto reset() -> void;

    // Query methods for testing
    auto has_node(address_type address) const -> bool;
    auto has_edge(address_type from, address_type to) const -> bool;
    auto get_edge(address_type from, address_type to) const -> NetworkEdge;

    // RNG seeding for reproducible tests
    auto seed_rng(std::uint32_t seed) -> void;

    // Connection management configuration
    auto configure_connection_management(ConnectionConfig config) -> void;
    auto get_connection_pool() -> ConnectionPool<Types>&;
    auto get_listener_manager() -> ListenerManager<Types>&;
    auto get_connection_tracker() -> ConnectionTracker<Types>&;

    /// Runs one background-maintenance pass now: the same work the
    /// maintenance thread does every `cleanup_interval`. Lets tests drive
    /// cleanup deterministically instead of waiting on the timer.
    auto run_maintenance() -> void;

    // Cancellation of in-progress connection establishment (Req 15.5).
    //
    // A cancelled `establish_connection` / `connect` fails with
    // `ConnectionCancelledException` without creating either end of the
    // connection or queueing anything on the listener. Each call returns how
    // many attempts it cancelled; an attempt that has already finished its
    // simulated handshake is past the point of cancellation and not counted.
    auto cancel_pending_connections(endpoint_type destination) -> std::size_t;
    auto cancel_pending_connections(endpoint_type source, endpoint_type destination) -> std::size_t;
    auto cancel_all_pending_connections() -> std::size_t;
    auto pending_connection_count() const -> std::size_t;

    // Internal methods (used by NetworkNode, Connection, Listener)
    auto route_message(message_type msg) -> future_bool_type;
    auto deliver_message(message_type msg) -> void;
    auto apply_latency(address_type from, address_type to) -> std::chrono::milliseconds;
    auto check_reliability(address_type from, address_type to) -> bool;
    auto retrieve_message(address_type address) -> future_message_type;
    auto retrieve_message(address_type address, std::chrono::milliseconds timeout)
        -> future_message_type;
    // Port-filtered variant: only returns a message whose destination_port == port.
    // Use this to prevent server threads from stealing client response messages.
    auto retrieve_message(address_type address, port_type port, std::chrono::milliseconds timeout)
        -> future_message_type;

    // Connection establishment
    auto establish_connection(address_type src_addr, port_type src_port, address_type dst_addr,
                              port_type dst_port) -> future_connection_type;
    auto establish_connection_internal(address_type src_addr, port_type src_port,
                                       address_type dst_addr, port_type dst_port)
        -> future_connection_type;
    auto establish_connection_with_timeout(address_type src_addr, port_type src_port,
                                           address_type dst_addr, port_type dst_port,
                                           std::chrono::milliseconds timeout)
        -> future_connection_type;

    // Listener establishment
    auto create_listener(address_type addr, port_type port) -> future_listener_type;
    auto create_listener(address_type addr) -> future_listener_type;  // Random port
    auto create_listener(address_type addr, port_type port, std::chrono::milliseconds timeout)
        -> future_listener_type;

    // Connection data routing
    auto route_connection_data(connection_id_type conn_id, std::vector<std::byte> data)
        -> future_bool_type;

    // Connection state updates (called by Connection objects)
    auto notify_connection_closed(endpoint_type local_endpoint) -> void;

    // Called by a Listener the first time it closes. Takes only the
    // ListenerManager's lock, never `_mutex`: stop() and reset() close
    // listeners while holding `_mutex`.
    auto notify_listener_closed(endpoint_type local_endpoint, const listener_type* listener)
        -> void;

    // Whether a message may cross intermediate nodes (true, the default)
    // or needs a direct edge. Direct-only routing is what a partial
    // partition test wants: with multi-hop on, cutting a<->b still lets a
    // reach b through any node both reach.
    auto set_multi_hop(bool on) -> void { _multi_hop.store(on); }

private:
    // Path finding for multi-hop routing
    auto find_path(address_type from, address_type to) -> std::vector<address_type>;

    // Timer and scheduling methods
    auto timer_thread_main() -> void;
    auto schedule_message_delivery(message_type msg, std::chrono::milliseconds delay) -> void;
    auto schedule_connection_data_delivery(connection_id_type conn_id, std::vector<std::byte> data,
                                           std::chrono::milliseconds delay) -> void;
    auto schedule_connection_establishment(std::shared_ptr<listener_type> listener,
                                           std::shared_ptr<connection_type> connection,
                                           std::chrono::milliseconds delay) -> void;
    auto process_scheduled_deliveries() -> void;

    // Connection request tracking for timeout handling and cancellation.
    // Shared between the pending list and the establishing thread, which waits
    // on `_connection_requests_cv` for `outcome` to change.
    struct ConnectionRequest {
        enum class Outcome : std::uint8_t {
            PENDING,    // still in progress
            CANCELLED,  // cancelled by a caller, stop() or reset()
            TIMED_OUT,  // its timeout passed before the handshake finished
            COMMITTED   // handshake finished; no longer cancellable
        };

        endpoint_type source;
        endpoint_type destination;
        std::chrono::steady_clock::time_point start_time;
        std::optional<std::chrono::milliseconds> timeout;  // nullopt: no timeout
        Outcome outcome{Outcome::PENDING};

        [[nodiscard]] bool is_expired(std::chrono::steady_clock::time_point now) const {
            return timeout && now - start_time > *timeout;
        }
    };
    using connection_request_ptr = std::shared_ptr<ConnectionRequest>;

    auto establish_connection_tracked(address_type src_addr, port_type src_port,
                                      address_type dst_addr, port_type dst_port,
                                      std::optional<std::chrono::milliseconds> timeout)
        -> future_connection_type;
    auto establish_connection_attempt(address_type src_addr, port_type src_port,
                                      address_type dst_addr, port_type dst_port,
                                      const connection_request_ptr& request)
        -> future_connection_type;
    auto register_connection_request(endpoint_type source, endpoint_type destination,
                                     std::optional<std::chrono::milliseconds> timeout)
        -> connection_request_ptr;
    auto unregister_connection_request(const connection_request_ptr& request) -> void;
    // Waits out the simulated handshake latency; returns early on cancellation
    // or timeout. On a full wait the request becomes COMMITTED.
    auto await_establishment(const connection_request_ptr& request, std::chrono::milliseconds delay)
        -> typename ConnectionRequest::Outcome;
    template<typename Predicate> auto cancel_pending_if(Predicate predicate) -> std::size_t;

    auto process_connection_timeouts() -> void;
    auto cancel_expired_connections() -> void;

    // Background maintenance
    auto probe_keep_alive(const endpoint_type& local, const endpoint_type& remote) -> bool;
    auto start_maintenance_thread() -> void;
    auto stop_maintenance_thread() -> void;
    auto maintenance_thread_main() -> void;

    // Scheduled message delivery structure
    struct ScheduledMessage {
        std::chrono::steady_clock::time_point delivery_time;
        message_type message;

        // For priority queue (earliest delivery time has highest priority)
        bool operator<(const ScheduledMessage& other) const {
            return delivery_time > other.delivery_time;  // Reverse for min-heap
        }
    };

    // Scheduled connection data delivery structure
    struct ScheduledConnectionData {
        std::chrono::steady_clock::time_point delivery_time;
        connection_id_type connection_id;
        std::vector<std::byte> data;

        // For priority queue (earliest delivery time has highest priority)
        bool operator<(const ScheduledConnectionData& other) const {
            return delivery_time > other.delivery_time;  // Reverse for min-heap
        }
    };

    // Scheduled connection establishment structure
    struct ScheduledConnectionEstablishment {
        std::chrono::steady_clock::time_point delivery_time;
        std::shared_ptr<listener_type> listener;
        std::shared_ptr<connection_type> connection;

        // For priority queue (earliest delivery time has highest priority)
        bool operator<(const ScheduledConnectionEstablishment& other) const {
            return delivery_time > other.delivery_time;  // Reverse for min-heap
        }
    };

    // Directed graph: adjacency list representation
    std::unordered_map<address_type, std::unordered_map<address_type, NetworkEdge>> _topology;
    std::atomic<bool> _multi_hop{true};

    // Active nodes
    std::unordered_map<address_type, std::shared_ptr<node_type>> _nodes;

    /// Admission barrier for node calls that dereference this simulator. Held
    /// by `shared_ptr` so a node outliving it still has something valid to ask.
    std::shared_ptr<kythira::async_scope> _scope{std::make_shared<kythira::async_scope>()};

    // Message queues per node, keyed by destination address.
    // Using deque instead of queue to allow port-filtered linear scan.
    std::unordered_map<address_type, std::deque<message_type>> _message_queues;

    // Connection state - use ConnectionId as key
    std::unordered_map<connection_id_type, std::shared_ptr<connection_type>> _connections;

    // Listeners
    std::unordered_map<endpoint_type, std::shared_ptr<listener_type>> _listeners;

    // Random number generator for reliability simulation
    std::mt19937 _rng;

    // Timer and scheduling infrastructure
    std::priority_queue<ScheduledMessage> _scheduled_messages;
    std::priority_queue<ScheduledConnectionData> _scheduled_connection_data;
    std::priority_queue<ScheduledConnectionEstablishment> _scheduled_connection_establishments;
    std::thread _timer_thread;
    std::condition_variable _timer_cv;
    mutable std::mutex _timer_mutex;

    // Connection management components
    std::unique_ptr<ConnectionPool<Types>> _connection_pool;
    std::unique_ptr<ListenerManager<Types>> _listener_manager;
    std::unique_ptr<ConnectionTracker<Types>> _connection_tracker;
    ConnectionConfig _connection_config;

    // Pending connection requests with timeout tracking
    std::vector<connection_request_ptr> _pending_connections;
    mutable std::mutex _connection_requests_mutex;
    std::condition_variable _connection_requests_cv;

    // Background maintenance thread, running between start() and stop().
    // `_maintenance_lifecycle_mutex` serialises starting and joining it;
    // `_maintenance_mutex` guards the stop flag the thread waits on.
    std::thread _maintenance_thread;
    std::mutex _maintenance_lifecycle_mutex;
    std::mutex _maintenance_mutex;
    std::condition_variable _maintenance_cv;
    bool _maintenance_stop{false};

    // Simulation state
    std::atomic<bool> _started;

    // Mutex for thread safety
    mutable std::shared_mutex _mutex;

    // Signalled by deliver_message whenever a new message is enqueued.
    // Allows retrieve_message(address, timeout) to block instead of busy-poll.
    std::condition_variable_any _msg_available;

    /// Set by the destructor, before the drain, so a `retrieve_message` already
    /// blocked in `_msg_available.wait_for` gives up *now* instead of sitting
    /// out its caller-supplied timeout. It holds a scope ticket while it waits,
    /// so without this the drain below is as slow as the longest receive
    /// timeout in flight -- which is what made the first version of this fix
    /// too expensive to merge. Guarded by `_mutex`, like the queues it is
    /// waited on alongside.
    bool _closing{false};
};

}  // namespace network_simulator

#include "simulator_impl.hpp"
#include "connection_pool_impl.hpp"
#include "listener_manager_impl.hpp"
#include "connection_tracker_impl.hpp"
