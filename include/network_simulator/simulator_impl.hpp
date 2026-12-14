// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "simulator.hpp"
#include "node.hpp"
#include "connection.hpp"
#include "listener.hpp"
#include <raft/future_default.hpp>
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <future>
#include <random>
#include <sstream>
#include <queue>
#include <thread>
#include <unordered_set>
#include <unordered_map>
#include <arpa/inet.h>

namespace network_simulator {

// Helper function to convert address to string
template<typename AddressType>
inline auto address_to_string(const AddressType& addr) -> std::string {
    if constexpr (std::is_same_v<AddressType, std::string>) {
        return addr;
    } else if constexpr (std::is_same_v<AddressType, IPv4Address>) {
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr.get(), buf, INET_ADDRSTRLEN);
        return {buf};
    } else if constexpr (std::is_same_v<AddressType, IPv6Address>) {
        char buf[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &addr.get(), buf, INET6_ADDRSTRLEN);
        return {buf};
    } else {
        // For other types, try to use std::to_string
        return std::to_string(addr);
    }
}

// Helper function to convert port to string
template<typename PortType> inline auto port_to_string(const PortType& port) -> std::string {
    if constexpr (std::is_same_v<PortType, std::string>) {
        return port;
    } else {
        return std::to_string(port);
    }
}

// NetworkSimulator Implementation

template<typename Types> auto NetworkSimulator<Types>::add_node(address_type address) -> void {
    std::unique_lock lock(_mutex);

    // Add node to topology if not already present
    if (_topology.find(address) == _topology.end()) {
        _topology[address] = std::unordered_map<address_type, NetworkEdge>{};
    }

    // Initialize message queue for this node
    if (_message_queues.find(address) == _message_queues.end()) {
        _message_queues[address] = std::deque<message_type>{};
    }
}

template<typename Types> auto NetworkSimulator<Types>::remove_node(address_type address) -> void {
    std::unique_lock lock(_mutex);

    // Remove node from topology
    _topology.erase(address);

    // Remove all edges pointing to this node
    for (auto& [from_addr, edges] : _topology) {
        edges.erase(address);
    }

    // Remove from active nodes
    _nodes.erase(address);

    // Clear message queue
    _message_queues.erase(address);

    // Remove connections involving this node
    auto conn_it = _connections.begin();
    while (conn_it != _connections.end()) {
        const auto& conn_id = conn_it->first;
        if (conn_id.src_addr == address || conn_id.dst_addr == address) {
            conn_it = _connections.erase(conn_it);
        } else {
            ++conn_it;
        }
    }

    // Remove listeners on this node
    auto listener_it = _listeners.begin();
    while (listener_it != _listeners.end()) {
        const auto& endpoint = listener_it->first;
        if (endpoint.address == address) {
            listener_it = _listeners.erase(listener_it);
        } else {
            ++listener_it;
        }
    }
}

template<typename Types>
auto NetworkSimulator<Types>::add_edge(address_type from, address_type to, NetworkEdge edge)
    -> void {
    std::unique_lock lock(_mutex);

    // Ensure both nodes exist in topology
    if (_topology.find(from) == _topology.end()) {
        _topology[from] = std::unordered_map<address_type, NetworkEdge>{};
    }
    if (_topology.find(to) == _topology.end()) {
        _topology[to] = std::unordered_map<address_type, NetworkEdge>{};
    }

    // Add the directed edge
    _topology[from][to] = edge;
}

template<typename Types>
auto NetworkSimulator<Types>::remove_edge(address_type from, address_type to) -> void {
    std::unique_lock lock(_mutex);

    auto from_it = _topology.find(from);
    if (from_it != _topology.end()) {
        from_it->second.erase(to);
    }
}

template<typename Types>
auto NetworkSimulator<Types>::create_node(address_type address) -> std::shared_ptr<node_type> {
    std::unique_lock lock(_mutex);

    // Check if node already exists
    auto it = _nodes.find(address);
    if (it != _nodes.end()) {
        return it->second;
    }

    // Ensure node exists in topology (without calling add_node to avoid deadlock)
    if (_topology.find(address) == _topology.end()) {
        _topology[address] = std::unordered_map<address_type, NetworkEdge>{};
    }

    // Initialize message queue for this node
    if (_message_queues.find(address) == _message_queues.end()) {
        _message_queues[address] = std::deque<message_type>{};
    }

    auto node = std::make_shared<node_type>(address, this, _scope);
    _nodes[address] = node;
    return node;
}

template<typename Types>
auto NetworkSimulator<Types>::has_node(address_type address) const -> bool {
    std::shared_lock lock(_mutex);
    return _topology.find(address) != _topology.end();
}

template<typename Types>
auto NetworkSimulator<Types>::has_edge(address_type from, address_type to) const -> bool {
    std::shared_lock lock(_mutex);

    auto from_it = _topology.find(from);
    if (from_it == _topology.end()) {
        return false;
    }

    return from_it->second.find(to) != from_it->second.end();
}

template<typename Types>
auto NetworkSimulator<Types>::get_edge(address_type from, address_type to) const -> NetworkEdge {
    std::shared_lock lock(_mutex);

    auto from_it = _topology.find(from);
    if (from_it == _topology.end()) {
        throw NodeNotFoundException(address_to_string(from));
    }
    if (_topology.find(to) == _topology.end()) {
        throw NodeNotFoundException(address_to_string(to));
    }

    auto to_it = from_it->second.find(to);
    if (to_it == from_it->second.end()) {
        throw NoRouteException(address_to_string(from), address_to_string(to));
    }

    return to_it->second;
}

template<typename Types> auto NetworkSimulator<Types>::seed_rng(std::uint32_t seed) -> void {
    std::unique_lock lock(_mutex);
    _rng.seed(seed);
}

// Simulation Control Methods

template<typename Types> auto NetworkSimulator<Types>::start() -> void {
    std::unique_lock lock(_mutex);

    if (_started.load()) {
        return;  // Already started
    }

    _started.store(true);

    // Note: Using synchronous delivery for both messages and connection data
    // to avoid threading complexity while maintaining correct behavior.
    // Maintenance (request expiry, pool and keep-alive/idle cleanup) is the
    // one thing that runs on its own thread, since nothing else would drive it.
    start_maintenance_thread();
}

template<typename Types> NetworkSimulator<Types>::~NetworkSimulator() {
    // The maintenance thread calls back into this object, so it goes first.
    stop_maintenance_thread();

    // Refuse new node calls and wait for those already inside. Deliberately not
    // in stop(): most tests never call stop(), and the destructor is the only
    // point every user is guaranteed to reach.
    //
    // Cancel blocked receives *before* draining, not after. A `retrieve_message`
    // parked in `_msg_available.wait_for` holds its scope ticket for the whole
    // wait, so a drain that did not wake it would take as long as the longest
    // caller-supplied receive timeout still in flight -- seconds, per simulator,
    // in the tests that construct one per property-test iteration. Waking them
    // turns the drain into a wait on work that is genuinely running.
    {
        std::unique_lock lock(_mutex);
        _closing = true;

        // A listener that outlives the simulator must not report its close
        // back to it: closing them all here makes any later close() a no-op.
        for (auto& [endpoint, listener] : _listeners) {
            if (listener && listener->is_listening()) {
                listener->close();
            }
        }
    }
    if (_listener_manager) {
        _listener_manager->cleanup_all_listeners();
    }
    // Notified outside the lock: a woken waiter re-acquires `_mutex` on the way
    // out of `wait_for`, and would only block again on the thread notifying it.
    _msg_available.notify_all();
    // Likewise a connect waiting out its simulated handshake latency.
    cancel_all_pending_connections();

    _scope->close_and_drain();
}

template<typename Types> auto NetworkSimulator<Types>::stop() -> void {
    // Joined before taking `_mutex`: a maintenance pass may be waiting on it.
    stop_maintenance_thread();

    std::unique_lock lock(_mutex);

    if (!_started.load()) {
        return;  // Already stopped
    }

    _started.store(false);

    // Wake connects still waiting out their handshake latency; they see the
    // simulator stopped and fail instead of finishing.
    cancel_all_pending_connections();

    // Complete pending operations before stopping
    // Close all connections
    for (auto& [endpoint, connection] : _connections) {
        if (connection && connection->is_open()) {
            connection->close();
        }
    }

    // Close all listeners using ListenerManager
    if (_listener_manager) {
        _listener_manager->cleanup_all_listeners();
    }

    // Also close listeners in the legacy _listeners map for backward compatibility
    for (auto& [endpoint, listener] : _listeners) {
        if (listener && listener->is_listening()) {
            listener->close();
        }
    }
}

template<typename Types> auto NetworkSimulator<Types>::reset() -> void {
    stop_maintenance_thread();

    std::unique_lock lock(_mutex);

    // Stop the simulator first
    bool was_started = _started.load();
    _started.store(false);
    cancel_all_pending_connections();

    // Close all connections before clearing
    for (auto& [endpoint, connection] : _connections) {
        if (connection && connection->is_open()) {
            connection->close();
        }
    }

    // Close all listeners using ListenerManager
    if (_listener_manager) {
        _listener_manager->cleanup_all_listeners();
    }

    // Also close listeners in the legacy _listeners map for backward compatibility
    for (auto& [endpoint, listener] : _listeners) {
        if (listener && listener->is_listening()) {
            listener->close();
        }
    }

    // Clear all state and return to initial conditions
    _topology.clear();
    _nodes.clear();
    _message_queues.clear();
    _connections.clear();
    _listeners.clear();

    // Reset random number generator
    _rng.seed(std::random_device{}());
}

// Path Finding for Multi-hop Routing

template<typename Types>
auto NetworkSimulator<Types>::find_path(address_type from, address_type to)
    -> std::vector<address_type> {
    // Note: This method is called from within other methods that already hold the lock
    // So we don't acquire the lock here to avoid deadlock

    if (from == to) {
        return {from};  // Same node
    }

    if (!_multi_hop.load()) {
        const auto it = _topology.find(from);
        if (it != _topology.end() && it->second.contains(to)) {
            return {from, to};
        }
        return {};
    }

    // Use BFS to find shortest path
    std::queue<address_type> queue;
    std::unordered_map<address_type, address_type> parent;
    std::unordered_set<address_type> visited;

    queue.push(from);
    visited.insert(from);
    parent[from] = from;  // Mark root

    while (!queue.empty()) {
        auto current = queue.front();
        queue.pop();

        if (current == to) {
            // Found destination, reconstruct path
            std::vector<address_type> path;
            auto node = to;

            while (node != from) {
                path.push_back(node);
                node = parent[node];
            }
            path.push_back(from);

            // Reverse to get path from source to destination
            std::reverse(path.begin(), path.end());
            return path;
        }

        // Explore neighbors
        auto current_it = _topology.find(current);
        if (current_it != _topology.end()) {
            for (const auto& [neighbor, edge] : current_it->second) {
                if (visited.find(neighbor) == visited.end()) {
                    visited.insert(neighbor);
                    parent[neighbor] = current;
                    queue.push(neighbor);
                }
            }
        }
    }

    // No path found
    return {};
}

// Message Routing Logic

template<typename Types>
auto NetworkSimulator<Types>::route_message(message_type msg) -> future_bool_type {
    std::unique_lock lock(_mutex);  // Need unique lock for _rng in check_reliability

    if (!_started.load()) {
        // Return false if simulator is not started
        return kythira::future_factory_default::makeFuture(false);
    }

    auto src_addr = msg.source_address();
    auto dst_addr = msg.destination_address();

    // Check if source and destination nodes exist
    if (_topology.find(src_addr) == _topology.end() ||
        _topology.find(dst_addr) == _topology.end()) {
        return kythira::future_factory_default::makeFuture(false);
    }

    // Find path from source to destination using BFS
    auto path = find_path(src_addr, dst_addr);
    if (path.empty()) {
        // No route exists
        return kythira::future_factory_default::makeFuture(false);
    }

    // Apply reliability and latency for the entire path
    std::chrono::milliseconds total_delay{0};

    // Check reliability and calculate latency for each hop in the path
    for (std::size_t i = 0; i < path.size() - 1; ++i) {
        const auto& hop_from = path[i];
        const auto& hop_to = path[i + 1];

        // Apply reliability check for this hop
        if (!check_reliability(hop_from, hop_to)) {
            return kythira::future_factory_default::makeFuture(false);
        }

        // Accumulate latency for this hop
        total_delay += apply_latency(hop_from, hop_to);
    }

    // Apply the total latency delay
    if (total_delay.count() > 0) {
        // Release the lock before sleeping to avoid blocking other operations
        lock.unlock();
        std::this_thread::sleep_for(total_delay);
        lock.lock();

        // Check if simulator is still started after the delay
        if (!_started.load()) {
            return kythira::future_factory_default::makeFuture(false);
        }
    }

    // Deliver message immediately after delay
    deliver_message(std::move(msg));

    return kythira::future_factory_default::makeFuture(true);
}

template<typename Types>
auto NetworkSimulator<Types>::apply_latency(address_type from, address_type to)
    -> std::chrono::milliseconds {
    // Note: This method is called from within other methods that already hold the lock
    // So we don't acquire the lock here to avoid deadlock

    auto from_it = _topology.find(from);
    if (from_it == _topology.end()) {
        return std::chrono::milliseconds(0);
    }

    auto to_it = from_it->second.find(to);
    if (to_it == from_it->second.end()) {
        return std::chrono::milliseconds(0);
    }

    // KYTHIRA_SIM_EXTRA_LATENCY_MS adds a fixed delay to every configured
    // edge without touching any test. It exists to find tests whose timings
    // only hold on an instant network: a loaded CI runner stretches round
    // trips, and 30ms here reproduces the races that causes. Unset (the
    // default, and in CI) it adds nothing. See coap-flake-measure.yml's
    // `sim_extra_latency_ms` input.
    static const std::chrono::milliseconds extra_latency = [] {
        const char* v = std::getenv("KYTHIRA_SIM_EXTRA_LATENCY_MS");
        return std::chrono::milliseconds{(v != nullptr) ? std::atoi(v) : 0};
    }();
    return to_it->second.latency() + extra_latency;
}

template<typename Types>
auto NetworkSimulator<Types>::check_reliability(address_type from, address_type to) -> bool {
    // Note: This method is called from within other methods that already hold the lock
    // So we don't acquire the lock here to avoid deadlock

    auto from_it = _topology.find(from);
    if (from_it == _topology.end()) {
        return false;
    }

    auto to_it = from_it->second.find(to);
    if (to_it == from_it->second.end()) {
        return false;
    }

    double reliability = to_it->second.reliability();

    // Handle perfect reliability case explicitly
    if (reliability >= 1.0) {
        return true;
    }

    // Use bernoulli_distribution for probabilistic message drops
    std::bernoulli_distribution dist(reliability);

    // Message succeeds based on the bernoulli distribution
    return dist(_rng);
}

// Message Delivery

template<typename Types> auto NetworkSimulator<Types>::deliver_message(message_type msg) -> void {
    // Note: This method is called from within other methods that already hold the lock
    // So we don't acquire the lock here to avoid deadlock

    auto dst_addr = msg.destination_address();

    // Queue message at destination node
    auto queue_it = _message_queues.find(dst_addr);
    if (queue_it != _message_queues.end()) {
        queue_it->second.push_back(std::move(msg));
        _msg_available.notify_all();
    }
}

template<typename Types>
auto NetworkSimulator<Types>::retrieve_message(address_type address) -> future_message_type {
    std::unique_lock lock(_mutex);

    auto queue_it = _message_queues.find(address);
    if (queue_it == _message_queues.end() || queue_it->second.empty()) {
        // No messages available - in a full implementation, this would block
        // For now, return an empty message
        return kythira::future_factory_default::makeFuture(message_type{});
    }

    auto msg = queue_it->second.front();
    queue_it->second.pop_front();
    return kythira::future_factory_default::makeFuture(std::move(msg));
}

template<typename Types>
auto NetworkSimulator<Types>::retrieve_message(address_type address,
                                               std::chrono::milliseconds timeout)
    -> future_message_type {
    std::unique_lock lock(_mutex);

    // `_closing` in the predicate, not merely around the wait: the destructor
    // sets it and notifies, and a waiter that only re-tested the queue would go
    // straight back to sleep for the rest of its timeout while still holding
    // the scope ticket the destructor is draining on.
    bool got = _msg_available.wait_for(lock, timeout, [&] {
        if (_closing) {
            return true;
        }
        auto it = _message_queues.find(address);
        return it != _message_queues.end() && !it->second.empty();
    });

    // A close reports as a timeout rather than delivering: the caller's
    // simulator is being destroyed, so there is no useful next operation to
    // hand it a message for, and every caller of this overload already has a
    // TimeoutException path.
    if (!got || _closing) {
        return kythira::future_factory_default::makeExceptionalFuture<message_type>(
            std::make_exception_ptr(TimeoutException()));
    }

    auto& dq = _message_queues[address];
    auto msg = std::move(dq.front());
    dq.pop_front();
    return kythira::future_factory_default::makeFuture(std::move(msg));
}

template<typename Types>
auto NetworkSimulator<Types>::retrieve_message(address_type address, port_type port,
                                               std::chrono::milliseconds timeout)
    -> future_message_type {
    std::unique_lock lock(_mutex);

    // See the two-argument overload: `_closing` belongs inside the predicate so
    // the destructor's notify actually ends the wait instead of restarting it.
    auto try_dequeue = [&]() -> bool {
        if (_closing) {
            return true;
        }
        auto it = _message_queues.find(address);
        return it != _message_queues.end() &&
               std::any_of(it->second.begin(), it->second.end(),
                           [port](const auto& m) { return m.destination_port() == port; });
    };

    bool got = _msg_available.wait_for(lock, timeout, try_dequeue);

    if (!got || _closing) {
        return kythira::future_factory_default::makeExceptionalFuture<message_type>(
            std::make_exception_ptr(TimeoutException()));
    }

    auto& dq = _message_queues[address];
    for (auto it = dq.begin(); it != dq.end(); ++it) {
        if (it->destination_port() == port) {
            auto msg = std::move(*it);
            dq.erase(it);
            return kythira::future_factory_default::makeFuture(std::move(msg));
        }
    }
    // Unreachable after a successful wait, but satisfies the compiler.
    return kythira::future_factory_default::makeExceptionalFuture<message_type>(
        std::make_exception_ptr(TimeoutException()));
}

// Connection and Listener Management (stubs for now)

template<typename Types>
auto NetworkSimulator<Types>::establish_connection(address_type src_addr, port_type src_port,
                                                   address_type dst_addr, port_type dst_port)
    -> future_connection_type {
    return establish_connection_tracked(std::move(src_addr), std::move(src_port),
                                        std::move(dst_addr), std::move(dst_port), std::nullopt);
}

template<typename Types>
auto NetworkSimulator<Types>::establish_connection_tracked(
    address_type src_addr, port_type src_port, address_type dst_addr, port_type dst_port,
    std::optional<std::chrono::milliseconds> timeout) -> future_connection_type {
    endpoint_type source_endpoint(src_addr, src_port);
    endpoint_type destination_endpoint(dst_addr, dst_port);

    // Registered for the whole attempt so it can be cancelled or expired.
    auto request = register_connection_request(source_endpoint, destination_endpoint, timeout);
    struct Unregister {
        NetworkSimulator* sim;
        const connection_request_ptr& req;
        ~Unregister() { sim->unregister_connection_request(req); }
    } unregister{this, request};

    // Check if connection pooling is enabled and try to reuse existing connection
    if (_connection_config.enable_connection_pooling && _connection_pool) {
        // Use get_or_create_connection which will reuse if available or create new
        return _connection_pool->get_or_create_connection(destination_endpoint, [&]() {
            return establish_connection_attempt(src_addr, src_port, dst_addr, dst_port, request);
        });
    }
    // Connection pooling disabled, create connection directly
    return establish_connection_attempt(src_addr, src_port, dst_addr, dst_port, request);
}

template<typename Types>
auto NetworkSimulator<Types>::establish_connection_internal(address_type src_addr,
                                                            port_type src_port,
                                                            address_type dst_addr,
                                                            port_type dst_port)
    -> future_connection_type {
    // Bypasses the pool, but is still registered so it can be cancelled.
    auto request = register_connection_request(endpoint_type(src_addr, src_port),
                                               endpoint_type(dst_addr, dst_port), std::nullopt);
    auto future = establish_connection_attempt(std::move(src_addr), std::move(src_port),
                                               std::move(dst_addr), std::move(dst_port), request);
    unregister_connection_request(request);
    return future;
}

template<typename Types>
auto NetworkSimulator<Types>::establish_connection_attempt(address_type src_addr,
                                                           port_type src_port,
                                                           address_type dst_addr,
                                                           port_type dst_port,
                                                           const connection_request_ptr& request)
    -> future_connection_type {
    // First, check basic conditions without holding the lock for too long
    {
        std::shared_lock lock(_mutex);

        if (!_started.load()) {
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<connection_type>>(
                std::make_exception_ptr(SimulatorUnavailableException("Simulator not started")));
        }

        // Req 13.4 before 13.5: an address the topology has never heard of is
        // a different mistake from two known nodes with no path between them.
        for (const auto* addr : {&src_addr, &dst_addr}) {
            if (_topology.find(*addr) == _topology.end()) {
                return kythira::future_factory_default::makeExceptionalFuture<
                    std::shared_ptr<connection_type>>(
                    std::make_exception_ptr(NodeNotFoundException(address_to_string(*addr))));
            }
        }

        // Check if there's a route between the addresses using path finding
        auto path = find_path(src_addr, dst_addr);
        if (path.empty()) {
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<connection_type>>(std::make_exception_ptr(
                NoRouteException(address_to_string(src_addr), address_to_string(dst_addr))));
        }
    }

    // Create connection endpoints
    endpoint_type client_endpoint(src_addr, src_port);
    endpoint_type server_endpoint(dst_addr, dst_port);

    // Find and validate the listener
    std::shared_ptr<listener_type> listener;
    {
        std::shared_lock lock(_mutex);
        auto listener_it = _listeners.find(server_endpoint);
        if (listener_it == _listeners.end() || !listener_it->second) {
            // Debug: Print available listeners
            std::string available_listeners;
            for (const auto& [ep, l] : _listeners) {
                available_listeners +=
                    "(" + address_to_string(ep.address) + ":" + port_to_string(ep.port) + ") ";
            }
            std::string error_msg = "no listener on " + address_to_string(dst_addr) + ":" +
                                    port_to_string(dst_port) +
                                    ". Available listeners: " + available_listeners;
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<connection_type>>(
                std::make_exception_ptr(ConnectionRefusedException(error_msg)));
        }

        listener = listener_it->second;
        if (!listener->is_listening()) {
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<connection_type>>(std::make_exception_ptr(
                ConnectionRefusedException("listener not accepting connections")));
        }
    }

    // Create connection IDs using 4-tuple
    connection_id_type client_conn_id(src_addr, src_port, dst_addr, dst_port);
    connection_id_type server_conn_id(dst_addr, dst_port, src_addr,
                                      src_port);  // Reversed for server side

    // Apply reliability check for connection establishment
    // Note: For connection establishment, we use perfect reliability to ensure connections can be
    // made Reliability is applied to data transfer, not connection establishment
    bool reliability_passed = true;  // Always allow connection establishment

    if (!reliability_passed) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<connection_type>>(std::make_exception_ptr(
            NetworkException("Connection failed due to network unreliability")));
    }

    // Apply latency delay for connection establishment
    std::chrono::milliseconds delay;
    {
        std::shared_lock lock(_mutex);
        delay = apply_latency(src_addr, dst_addr);
    }

    // Wait out the latency synchronously, but on a condition variable rather
    // than a sleep so cancellation, stop() and the request's timeout end it.
    auto outcome = await_establishment(request, delay);

    if (!_started.load()) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<connection_type>>(std::make_exception_ptr(
            SimulatorUnavailableException("Simulator stopped during connection establishment")));
    }
    if (outcome == ConnectionRequest::Outcome::CANCELLED) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<connection_type>>(
            std::make_exception_ptr(ConnectionCancelledException{}));
    }
    if (outcome == ConnectionRequest::Outcome::TIMED_OUT) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<connection_type>>(std::make_exception_ptr(TimeoutException{}));
    }

    if (delay.count() > 0) {
        std::shared_lock lock(_mutex);

        // Re-check listener is still available after delay
        auto listener_it = _listeners.find(server_endpoint);
        if (listener_it == _listeners.end() || !listener_it->second ||
            !listener_it->second->is_listening()) {
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<connection_type>>(std::make_exception_ptr(
                ConnectionRefusedException("listener unavailable after delay")));
        }
        listener = listener_it->second;
    }

    // Create connections
    auto client_connection =
        std::make_shared<connection_type>(client_endpoint, server_endpoint, this);
    auto server_connection =
        std::make_shared<connection_type>(server_endpoint, client_endpoint, this);

    // Store connections with unique lock
    {
        std::unique_lock lock(_mutex);
        _connections[client_conn_id] = client_connection;
        _connections[server_conn_id] = server_connection;
    }

    // Register connections with the connection tracker
    if (_connection_tracker) {
        _connection_tracker->register_connection(client_endpoint, server_endpoint,
                                                 client_connection);
        _connection_tracker->register_connection(server_endpoint, client_endpoint,
                                                 server_connection);
    }

    // Notify the listener about the incoming connection
    listener->queue_pending_connection(server_connection);

    return kythira::future_factory_default::makeFuture(client_connection);
}

template<typename Types>
auto NetworkSimulator<Types>::create_listener(address_type addr, port_type port)
    -> future_listener_type {
    std::unique_lock lock(_mutex);

    if (!_started.load()) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<listener_type>>(
            std::make_exception_ptr(SimulatorUnavailableException("Simulator not started")));
    }
    // A timed bind retries this call while the port is taken; refusing here
    // once the destructor has begun is what lets it give up before the drain.
    if (_closing) {
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<listener_type>>(
            std::make_exception_ptr(SimulatorUnavailableException("Simulator shutting down")));
    }

    endpoint_type local_endpoint(addr, port);

    // Check if port is already in use using ListenerManager
    if (_listener_manager && !_listener_manager->is_port_available(addr, port)) {
        std::string port_str = port_to_string(port);
        return kythira::future_factory_default::makeExceptionalFuture<
            std::shared_ptr<listener_type>>(
            std::make_exception_ptr(PortInUseException(address_to_string(addr) + ":" + port_str)));
    }

    // Check legacy _listeners map and clean up closed listeners
    auto it = _listeners.find(local_endpoint);
    if (it != _listeners.end()) {
        // If the listener is no longer listening, remove it
        if (!it->second || !it->second->is_listening()) {
            _listeners.erase(it);
        } else {
            // Port is still in use by an active listener
            std::string port_str = port_to_string(port);
            return kythira::future_factory_default::makeExceptionalFuture<
                std::shared_ptr<listener_type>>(std::make_exception_ptr(
                PortInUseException(address_to_string(addr) + ":" + port_str)));
        }
    }

    auto listener = std::make_shared<listener_type>(local_endpoint, this);
    _listeners[local_endpoint] = listener;

    // Register listener with ListenerManager
    if (_listener_manager) {
        _listener_manager->register_listener(local_endpoint, listener);
    }

    return kythira::future_factory_default::makeFuture(listener);
}

// Timer and Scheduling Implementation

template<typename Types> auto NetworkSimulator<Types>::timer_thread_main() -> void {
    while (_started.load()) {
        std::unique_lock<std::mutex> timer_lock(_timer_mutex);

        // Process any scheduled deliveries that are ready
        process_scheduled_deliveries();

        // Calculate next wake-up time
        auto now = std::chrono::steady_clock::now();
        auto next_wake_time = now + std::chrono::milliseconds(10);  // Check every 10ms

        // Check if there are any scheduled messages that need earlier wake-up
        if (!_scheduled_messages.empty()) {
            auto next_message_time = _scheduled_messages.top().delivery_time;
            next_wake_time = std::min(next_wake_time, next_message_time);
        }

        // Check if there are any scheduled connection data that need earlier wake-up
        if (!_scheduled_connection_data.empty()) {
            auto next_data_time = _scheduled_connection_data.top().delivery_time;
            next_wake_time = std::min(next_wake_time, next_data_time);
        }

        // Check if there are any scheduled connection establishments that need earlier wake-up
        if (!_scheduled_connection_establishments.empty()) {
            auto next_establishment_time = _scheduled_connection_establishments.top().delivery_time;
            next_wake_time = std::min(next_wake_time, next_establishment_time);
        }

        // Wait until next wake-up time or until notified
        if (next_wake_time > now) {
            _timer_cv.wait_until(timer_lock, next_wake_time);
        }
    }
}

template<typename Types>
auto NetworkSimulator<Types>::schedule_message_delivery(message_type msg,
                                                        std::chrono::milliseconds delay) -> void {
    auto delivery_time = std::chrono::steady_clock::now() + delay;

    {
        std::lock_guard<std::mutex> timer_lock(_timer_mutex);
        _scheduled_messages.emplace(ScheduledMessage{delivery_time, std::move(msg)});
        _timer_cv.notify_one();  // Wake up timer thread for new scheduled message
    }
}

template<typename Types>
auto NetworkSimulator<Types>::schedule_connection_data_delivery(connection_id_type conn_id,
                                                                std::vector<std::byte> data,
                                                                std::chrono::milliseconds delay)
    -> void {
    auto delivery_time = std::chrono::steady_clock::now() + delay;

    {
        std::lock_guard<std::mutex> timer_lock(_timer_mutex);
        _scheduled_connection_data.emplace(
            ScheduledConnectionData{delivery_time, conn_id, std::move(data)});
        _timer_cv.notify_one();  // Wake up timer thread for new scheduled data
    }
}

template<typename Types>
auto NetworkSimulator<Types>::schedule_connection_establishment(
    std::shared_ptr<listener_type> listener, std::shared_ptr<connection_type> connection,
    std::chrono::milliseconds delay) -> void {
    auto delivery_time = std::chrono::steady_clock::now() + delay;

    {
        std::lock_guard<std::mutex> timer_lock(_timer_mutex);
        _scheduled_connection_establishments.emplace(
            ScheduledConnectionEstablishment{delivery_time, listener, connection});
        _timer_cv.notify_one();  // Wake up timer thread for new scheduled connection
    }
}

template<typename Types> auto NetworkSimulator<Types>::process_scheduled_deliveries() -> void {
    auto now = std::chrono::steady_clock::now();

    // Process scheduled messages
    while (!_scheduled_messages.empty() && _scheduled_messages.top().delivery_time <= now) {
        auto scheduled_msg = _scheduled_messages.top();
        _scheduled_messages.pop();

        // Deliver the message (need to acquire simulator lock)
        // Release timer lock temporarily to avoid deadlock
        auto msg_copy = std::move(scheduled_msg.message);

        // Use a separate scope to manage the simulator lock
        {
            std::unique_lock<std::shared_mutex> sim_lock(_mutex);
            deliver_message(std::move(msg_copy));
        }
    }

    // Process scheduled connection data
    while (!_scheduled_connection_data.empty() &&
           _scheduled_connection_data.top().delivery_time <= now) {
        auto scheduled_data = _scheduled_connection_data.top();
        _scheduled_connection_data.pop();

        // Find the destination connection and deliver data
        // Copy the data and connection ID to avoid holding timer lock too long
        auto conn_id = scheduled_data.connection_id;
        auto data_copy = std::move(scheduled_data.data);

        // Use a separate scope to manage the simulator lock
        std::shared_ptr<connection_type> dest_connection;
        {
            std::shared_lock<std::shared_mutex> sim_lock(_mutex);
            auto conn_it = _connections.find(conn_id);
            if (conn_it != _connections.end() && conn_it->second && conn_it->second->is_open()) {
                dest_connection = conn_it->second;
            }
        }

        // Deliver data outside of any locks to avoid deadlock
        if (dest_connection) {
            dest_connection->deliver_data(std::move(data_copy));
        }
    }

    // Process scheduled connection establishments
    while (!_scheduled_connection_establishments.empty() &&
           _scheduled_connection_establishments.top().delivery_time <= now) {
        auto scheduled_establishment = _scheduled_connection_establishments.top();
        _scheduled_connection_establishments.pop();

        // Queue the connection to the listener (outside of any locks to avoid deadlock)
        if (scheduled_establishment.listener && scheduled_establishment.connection) {
            scheduled_establishment.listener->queue_pending_connection(
                scheduled_establishment.connection);
        }
    }
}

template<typename Types>
auto NetworkSimulator<Types>::create_listener(address_type addr) -> future_listener_type {
    std::unique_lock lock(_mutex);

    if (!_started.load()) {
        return kythira::future_factory_default::makeFuture(std::shared_ptr<listener_type>{});
    }

    // Find an unused port
    port_type port;
    endpoint_type local_endpoint(addr, port);

    if constexpr (std::is_same_v<port_type, unsigned short>) {
        // For unsigned short ports, use standard ephemeral port range
        constexpr unsigned short ephemeral_start = 49152;
        constexpr unsigned short ephemeral_end = 65535;

        bool found_port = false;
        for (unsigned short candidate_port = ephemeral_start; candidate_port <= ephemeral_end;
             ++candidate_port) {
            local_endpoint = endpoint_type(addr, candidate_port);
            if (_listeners.find(local_endpoint) == _listeners.end()) {
                port = candidate_port;
                found_port = true;
                break;
            }
        }

        if (!found_port) {
            // No available ports
            return kythira::future_factory_default::makeFuture(std::shared_ptr<listener_type>{});
        }

    } else if constexpr (std::is_same_v<port_type, std::string>) {
        // For string ports, generate unique string identifiers
        static std::atomic<std::size_t> counter{0};

        bool found_port = false;
        for (std::size_t attempts = 0; attempts < 1000; ++attempts) {
            std::ostringstream oss;
            oss << "auto_" << counter++;
            port = oss.str();
            local_endpoint = endpoint_type(addr, port);

            if (_listeners.find(local_endpoint) == _listeners.end()) {
                found_port = true;
                break;
            }
        }

        if (!found_port) {
            // No available ports after many attempts
            return kythira::future_factory_default::makeFuture(std::shared_ptr<listener_type>{});
        }

    } else {
        static_assert(
            std::is_same_v<port_type, unsigned short> || std::is_same_v<port_type, std::string>,
            "Port type must be unsigned short or std::string");
    }

    // Create the listener with the found port
    auto listener = std::make_shared<listener_type>(local_endpoint, this);
    _listeners[local_endpoint] = listener;

    return kythira::future_factory_default::makeFuture(listener);
}

template<typename Types>
auto NetworkSimulator<Types>::create_listener(address_type addr, port_type port,
                                              std::chrono::milliseconds timeout)
    -> future_listener_type {
    // For this basic implementation, timeout behavior is the same as non-timeout version
    return create_listener(addr, port);
}

// Connection Establishment with Timeout Handling

template<typename Types>
auto NetworkSimulator<Types>::establish_connection_with_timeout(address_type src_addr,
                                                                port_type src_port,
                                                                address_type dst_addr,
                                                                port_type dst_port,
                                                                std::chrono::milliseconds timeout)
    -> future_connection_type {
    return establish_connection_tracked(std::move(src_addr), std::move(src_port),
                                        std::move(dst_addr), std::move(dst_port), timeout);
}

template<typename Types>
auto NetworkSimulator<Types>::register_connection_request(
    endpoint_type source, endpoint_type destination,
    std::optional<std::chrono::milliseconds> timeout) -> connection_request_ptr {
    auto request = std::make_shared<ConnectionRequest>(ConnectionRequest{
        std::move(source), std::move(destination), std::chrono::steady_clock::now(), timeout});

    std::lock_guard<std::mutex> lock(_connection_requests_mutex);
    _pending_connections.push_back(request);
    return request;
}

template<typename Types>
auto NetworkSimulator<Types>::unregister_connection_request(const connection_request_ptr& request)
    -> void {
    std::lock_guard<std::mutex> lock(_connection_requests_mutex);
    std::erase(_pending_connections, request);
}

template<typename Types>
auto NetworkSimulator<Types>::await_establishment(const connection_request_ptr& request,
                                                  std::chrono::milliseconds delay) ->
    typename ConnectionRequest::Outcome {
    using Outcome = typename ConnectionRequest::Outcome;

    std::unique_lock<std::mutex> lock(_connection_requests_mutex);

    auto wake_at = std::chrono::steady_clock::now() + delay;
    bool deadline_first = false;
    if (request->timeout) {
        auto deadline = request->start_time + *request->timeout;
        if (deadline < wake_at) {
            wake_at = deadline;
            deadline_first = true;
        }
    }

    _connection_requests_cv.wait_until(lock, wake_at,
                                       [&] { return request->outcome != Outcome::PENDING; });

    if (request->outcome == Outcome::PENDING) {
        request->outcome = deadline_first ? Outcome::TIMED_OUT : Outcome::COMMITTED;
    }
    return request->outcome;
}

template<typename Types>
template<typename Predicate>
auto NetworkSimulator<Types>::cancel_pending_if(Predicate predicate) -> std::size_t {
    std::size_t cancelled = 0;
    {
        std::lock_guard<std::mutex> lock(_connection_requests_mutex);
        for (const auto& request : _pending_connections) {
            if (request->outcome == ConnectionRequest::Outcome::PENDING && predicate(*request)) {
                request->outcome = ConnectionRequest::Outcome::CANCELLED;
                ++cancelled;
            }
        }
    }
    if (cancelled > 0) {
        _connection_requests_cv.notify_all();
    }
    return cancelled;
}

template<typename Types>
auto NetworkSimulator<Types>::cancel_pending_connections(endpoint_type destination) -> std::size_t {
    return cancel_pending_if(
        [&](const ConnectionRequest& request) { return request.destination == destination; });
}

template<typename Types>
auto NetworkSimulator<Types>::cancel_pending_connections(endpoint_type source,
                                                         endpoint_type destination) -> std::size_t {
    return cancel_pending_if([&](const ConnectionRequest& request) {
        return request.source == source && request.destination == destination;
    });
}

template<typename Types>
auto NetworkSimulator<Types>::cancel_all_pending_connections() -> std::size_t {
    return cancel_pending_if([](const ConnectionRequest&) { return true; });
}

template<typename Types>
auto NetworkSimulator<Types>::pending_connection_count() const -> std::size_t {
    std::lock_guard<std::mutex> lock(_connection_requests_mutex);
    return static_cast<std::size_t>(
        std::count_if(_pending_connections.begin(), _pending_connections.end(),
                      [](const connection_request_ptr& request) {
                          return request->outcome == ConnectionRequest::Outcome::PENDING;
                      }));
}

template<typename Types> auto NetworkSimulator<Types>::process_connection_timeouts() -> void {
    cancel_expired_connections();
}

template<typename Types> auto NetworkSimulator<Types>::cancel_expired_connections() -> void {
    // The establishing thread normally notices its own deadline; this catches
    // anything that did not, and wakes it with the timeout outcome.
    std::size_t expired = 0;
    {
        std::lock_guard<std::mutex> lock(_connection_requests_mutex);
        auto now = std::chrono::steady_clock::now();
        for (const auto& request : _pending_connections) {
            if (request->outcome == ConnectionRequest::Outcome::PENDING &&
                request->is_expired(now)) {
                request->outcome = ConnectionRequest::Outcome::TIMED_OUT;
                ++expired;
            }
        }
        // The establishing thread unregisters its own request; dropping
        // settled ones here only covers a thread that never got to.
        std::erase_if(_pending_connections, [now](const connection_request_ptr& request) {
            return request->outcome != ConnectionRequest::Outcome::PENDING &&
                   request->is_expired(now);
        });
    }
    if (expired > 0) {
        _connection_requests_cv.notify_all();
    }
}

// Background Maintenance

template<typename Types> auto NetworkSimulator<Types>::run_maintenance() -> void {
    ConnectionConfig config;
    {
        std::shared_lock lock(_mutex);
        config = _connection_config;
    }

    cancel_expired_connections();

    if (_connection_pool) {
        _connection_pool->cleanup_stale_connections();
    }

    if (config.enable_connection_tracking && _connection_tracker) {
        if (config.enable_keep_alive) {
            _connection_tracker->process_keep_alive();
        }
        if (config.enable_idle_timeout) {
            _connection_tracker->process_idle_timeouts();
        }
    }
}

template<typename Types>
auto NetworkSimulator<Types>::probe_keep_alive(const endpoint_type& local,
                                               const endpoint_type& remote) -> bool {
    // Exclusive: check_reliability advances the shared RNG.
    std::unique_lock lock(_mutex);

    if (!_started.load()) {
        return false;
    }

    // A probe and its answer: both directions must be routable and survive
    // each hop's reliability roll.
    auto hops_pass = [this](const std::vector<address_type>& path) {
        if (path.empty()) {
            return false;
        }
        for (std::size_t i = 0; i + 1 < path.size(); ++i) {
            if (!check_reliability(path[i], path[i + 1])) {
                return false;
            }
        }
        return true;
    };
    if (!hops_pass(find_path(local.address, remote.address)) ||
        !hops_pass(find_path(remote.address, local.address))) {
        return false;
    }

    // The peer's end must still exist and be open to answer.
    connection_id_type peer_id(remote.address, remote.port, local.address, local.port);
    auto peer = _connections.find(peer_id);
    return peer != _connections.end() && peer->second && peer->second->is_open();
}

template<typename Types> auto NetworkSimulator<Types>::start_maintenance_thread() -> void {
    std::lock_guard<std::mutex> lifecycle(_maintenance_lifecycle_mutex);
    if (_maintenance_thread.joinable()) {
        {
            std::lock_guard<std::mutex> lock(_maintenance_mutex);
            if (!_maintenance_stop) {
                return;  // already running
            }
        }
        // Told to stop from its own callback and not joined yet (see below).
        _maintenance_thread.join();
    }
    {
        std::lock_guard<std::mutex> lock(_maintenance_mutex);
        _maintenance_stop = false;
    }
    _maintenance_thread = std::thread([this] { maintenance_thread_main(); });
}

template<typename Types> auto NetworkSimulator<Types>::stop_maintenance_thread() -> void {
    std::lock_guard<std::mutex> lifecycle(_maintenance_lifecycle_mutex);
    if (!_maintenance_thread.joinable()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(_maintenance_mutex);
        _maintenance_stop = true;
    }
    _maintenance_cv.notify_all();

    // stop() from an observer callback runs on the maintenance thread itself,
    // which cannot join itself. It leaves the thread to see the flag and exit;
    // the next start() or the destructor joins it.
    if (_maintenance_thread.get_id() == std::this_thread::get_id()) {
        return;
    }
    _maintenance_thread.join();
}

template<typename Types> auto NetworkSimulator<Types>::maintenance_thread_main() -> void {
    while (true) {
        std::chrono::milliseconds interval;
        bool enabled = false;
        {
            std::shared_lock lock(_mutex);
            interval = std::max(_connection_config.cleanup_interval, std::chrono::milliseconds{1});
            enabled = _connection_config.enable_background_cleanup;
        }

        {
            std::unique_lock<std::mutex> lock(_maintenance_mutex);
            if (_maintenance_cv.wait_for(lock, interval, [this] { return _maintenance_stop; })) {
                return;
            }
        }

        if (enabled) {
            run_maintenance();
        }
    }
}

// Connection Data Routing

template<typename Types>
auto NetworkSimulator<Types>::route_connection_data(connection_id_type conn_id,
                                                    std::vector<std::byte> data)
    -> future_bool_type {
    std::unique_lock lock(_mutex);

    if (!_started.load()) {
        return kythira::future_factory_default::makeFuture(false);
    }

    // Check if there's a route between the addresses using path finding
    auto path = find_path(conn_id.src_addr, conn_id.dst_addr);
    if (path.empty()) {
        return kythira::future_factory_default::makeFuture(false);
    }

    // Apply reliability and latency for the entire path
    std::chrono::milliseconds total_delay{0};

    // Check reliability and calculate latency for each hop in the path
    for (std::size_t i = 0; i < path.size() - 1; ++i) {
        const auto& hop_from = path[i];
        const auto& hop_to = path[i + 1];

        // Apply reliability check for this hop
        if (!check_reliability(hop_from, hop_to)) {
            return kythira::future_factory_default::makeFuture(false);
        }

        // Accumulate latency for this hop
        total_delay += apply_latency(hop_from, hop_to);
    }

    // Find the destination connection using the reverse connection ID
    // When client (A,a) -> (B,b) writes data, it should be delivered to server (B,b) -> (A,a)
    connection_id_type dest_conn_id(conn_id.dst_addr, conn_id.dst_port, conn_id.src_addr,
                                    conn_id.src_port);

    auto conn_it = _connections.find(dest_conn_id);
    if (conn_it == _connections.end() || !conn_it->second) {
        return kythira::future_factory_default::makeFuture(false);
    }

    auto dest_connection = conn_it->second;
    if (!dest_connection->is_open()) {
        return kythira::future_factory_default::makeFuture(false);
    }

    // Apply the total latency delay
    if (total_delay.count() > 0) {
        // Release the lock before sleeping to avoid blocking other operations
        lock.unlock();
        std::this_thread::sleep_for(total_delay);
        lock.lock();

        // Check if simulator is still started and connection is still open after the delay
        if (!_started.load() || !dest_connection->is_open()) {
            return kythira::future_factory_default::makeFuture(false);
        }
    }

    // Update connection tracker statistics for data transfer
    if (_connection_config.enable_connection_tracking && _connection_tracker) {
        endpoint_type src_endpoint(conn_id.src_addr, conn_id.src_port);
        endpoint_type dst_endpoint(conn_id.dst_addr, conn_id.dst_port);
        _connection_tracker->update_connection_stats(src_endpoint, data.size(), true);
        // The receiving end is active too; without this a connection that
        // only receives would look idle and be closed by the idle timeout.
        _connection_tracker->update_connection_stats(dst_endpoint, data.size(), false);
    }

    // Deliver data immediately after delay (outside of lock to avoid deadlock)
    lock.unlock();
    dest_connection->deliver_data(std::move(data));

    return kythira::future_factory_default::makeFuture(true);
}

// Connection Management Configuration

template<typename Types>
auto NetworkSimulator<Types>::notify_listener_closed(endpoint_type local_endpoint,
                                                     const listener_type* listener) -> void {
    if (_listener_manager) {
        _listener_manager->release_listener(std::move(local_endpoint), listener);
    }
}

template<typename Types>
auto NetworkSimulator<Types>::notify_connection_closed(endpoint_type local_endpoint) -> void {
    if (_connection_config.enable_connection_tracking && _connection_tracker) {
        _connection_tracker->update_connection_state(local_endpoint, ConnectionState::CLOSED);
        // Optionally cleanup the connection from tracker after a delay
        // For now, we keep it for historical tracking
    }
}

template<typename Types>
auto NetworkSimulator<Types>::configure_connection_management(ConnectionConfig config) -> void {
    std::unique_lock lock(_mutex);
    _connection_config = config;

    // Configure connection pool if enabled
    if (_connection_pool && config.enable_connection_pooling) {
        _connection_pool->configure_pool(config.pool_config);
    }

    if (_connection_tracker) {
        _connection_tracker->configure_keep_alive(config.keep_alive_interval,
                                                  config.keep_alive_max_missed);
        _connection_tracker->configure_idle_timeout(config.idle_timeout);
    }
    lock.unlock();

    // Pick up a changed cleanup_interval now rather than after the old one.
    _maintenance_cv.notify_all();
}

template<typename Types>
auto NetworkSimulator<Types>::get_connection_pool() -> ConnectionPool<Types>& {
    return *_connection_pool;
}

template<typename Types>
auto NetworkSimulator<Types>::get_listener_manager() -> ListenerManager<Types>& {
    return *_listener_manager;
}

template<typename Types>
auto NetworkSimulator<Types>::get_connection_tracker() -> ConnectionTracker<Types>& {
    return *_connection_tracker;
}

}  // namespace network_simulator