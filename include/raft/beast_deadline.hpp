// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file beast_deadline.hpp
/// @brief Blocking Beast calls that keep a stream's deadline.
///
/// `beast::tcp_stream::expires_after()` bounds asynchronous operations
/// only: a synchronous `connect`, TLS `handshake`, `http::write` or
/// `http::read` ignores it and waits as long as the kernel lets it. A dial
/// to an address nothing answers any more (a container restarted at a new
/// address under rootless Podman, its name not yet updated) waits out the
/// kernel's SYN retries, about 127 s, and a peer that accepted but never
/// answers holds a read forever. So the blocking clients start each step
/// asynchronously and run their own io_context until it completes: the
/// stream's deadline then cancels the step, which answers
/// `beast::error::timeout`.

#include <raft/bounded_resolver.hpp>

#include <boost/asio/connect.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core/error.hpp>
#include <boost/beast/core/tcp_stream.hpp>
#include <boost/system/system_error.hpp>

#include <sys/socket.h>

#include <chrono>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace kythira::beast_deadline {

/// Starts one asynchronous operation with `start(handler)` on a stream of
/// `ioc` and runs `ioc` until it completes; the operation's error, or
/// `beast::error::timeout` once the stream's deadline passed. Only this
/// thread may run `ioc`.
template<typename Start>
[[nodiscard]] auto run(boost::asio::io_context& ioc, Start&& start) -> boost::beast::error_code {
    boost::beast::error_code result = boost::asio::error::would_block;
    std::forward<Start>(start)(
        [&result](boost::beast::error_code ec, auto&&... /*ignored*/) { result = ec; });
    ioc.restart();
    ioc.run();
    return result;
}

/// `ec` as an exception, without the Beast source location Boost attaches
/// to it (an operator reading "cannot reach ...: The socket was closed due
/// to a timeout" needs no header path and template signature after it).
[[noreturn]] inline void throw_error(const boost::beast::error_code& ec) {
    throw boost::system::system_error(boost::system::error_code(ec.value(), ec.category()));
}

/// The same for clients that report failures by exception: throws
/// `boost::system::system_error` with the operation's error, as the
/// blocking Beast call it replaces would have, but never past the
/// stream's deadline.
template<typename Start> void run_or_throw(boost::asio::io_context& ioc, Start&& start) {
    if (const auto ec = run(ioc, std::forward<Start>(start))) {
        throw_error(ec);
    }
}

/// `addresses` (the bounded resolver's answer) as Asio endpoints, skipping
/// any too long for one.
[[nodiscard]] inline auto endpoints_of(const std::vector<net_resolve::resolved_address>& addresses)
    -> std::vector<boost::asio::ip::tcp::endpoint> {
    std::vector<boost::asio::ip::tcp::endpoint> endpoints;
    endpoints.reserve(addresses.size());
    for (const auto& a : addresses) {
        boost::asio::ip::tcp::endpoint ep;
        if (a.len > ep.capacity()) {
            continue;
        }
        std::memcpy(ep.data(), &a.addr, a.len);
        ep.resize(a.len);
        endpoints.push_back(ep);
    }
    return endpoints;
}

namespace detail {

/// The dial both `dial` and `dial_until` make: resolve within
/// `resolve_timeout`, then let `arm` set the stream's deadline, then
/// connect under it.
template<typename Arm>
[[nodiscard]] auto dial(boost::asio::io_context& ioc, boost::beast::tcp_stream& stream,
                        const std::string& host, const std::string& service,
                        std::chrono::milliseconds resolve_timeout, Arm&& arm)
    -> boost::beast::error_code {
    const auto dialled_at = std::chrono::steady_clock::now();
    const auto addresses = net_resolve::resolve(host, service, SOCK_STREAM, resolve_timeout);
    const auto endpoints =
        addresses ? endpoints_of(*addresses) : std::vector<boost::asio::ip::tcp::endpoint>{};
    if (endpoints.empty()) {
        return boost::asio::error::host_not_found;
    }
    std::forward<Arm>(arm)();
    const auto ec = run(ioc, [&](auto h) { stream.async_connect(endpoints, std::move(h)); });
    if (ec) {
        net_resolve::mark_unreachable(host, service, SOCK_STREAM, dialled_at);
    }
    return ec;
}

}  // namespace detail

/// Connects `stream` (whose deadline the caller has set) to `host:service`.
/// The name goes through the bounded resolver (bounded_resolver.hpp), never
/// Asio's resolver, which is a bare getaddrinfo() with no timeout of its
/// own; the dial runs under the stream's deadline; and a failed dial tells
/// the resolver the address may have gone stale, so a peer that moved is
/// looked up again rather than dialled at its old address. Answers
/// `host_not_found` when no address came within `resolve_timeout`.
[[nodiscard]] inline auto dial(boost::asio::io_context& ioc, boost::beast::tcp_stream& stream,
                               const std::string& host, const std::string& service,
                               std::chrono::milliseconds resolve_timeout)
    -> boost::beast::error_code {
    return detail::dial(ioc, stream, host, service, resolve_timeout, [] {});
}

/// `dial` with one budget for the lookup and the dial together: the name
/// must resolve before `deadline`, and the stream's deadline becomes
/// `deadline`, so the steps after the dial (handshake, write, read) share
/// what is left of it. For a client whose timeout covers the whole
/// exchange: arming the stream first and resolving under a timeout of its
/// own let a stalled lookup stretch the exchange to twice that timeout.
/// Answers `timeout`, without dialling, when `deadline` has passed.
[[nodiscard]] inline auto dial_until(boost::asio::io_context& ioc, boost::beast::tcp_stream& stream,
                                     const std::string& host, const std::string& service,
                                     std::chrono::steady_clock::time_point deadline)
    -> boost::beast::error_code {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (left <= std::chrono::milliseconds::zero()) {
        return boost::beast::error::timeout;
    }
    return detail::dial(ioc, stream, host, service, left, [&] { stream.expires_at(deadline); });
}

/// `dial`, throwing `boost::system::system_error` on failure.
inline void dial_or_throw(boost::asio::io_context& ioc, boost::beast::tcp_stream& stream,
                          const std::string& host, const std::string& service,
                          std::chrono::milliseconds resolve_timeout) {
    if (const auto ec = dial(ioc, stream, host, service, resolve_timeout)) {
        throw_error(ec);
    }
}

}  // namespace kythira::beast_deadline
