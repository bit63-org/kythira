// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_cluster_member_service.hpp
/// @brief The sockets and timers around a `redis_cluster_member`
///        (.kiro/specs/redis-migration-tooling/ task 13): a listener on the
///        member's bus port, one outbound link per known node, and a 100 ms
///        tick, all on one thread so the engine needs no lock.
///
/// Inbound links carry the nodes' `PING`s and `MEET`s (answered on the
/// same link) and their broadcasts; outbound links carry this member's
/// pings and `FAIL`s, `UPDATE`s and votes, and bring back `PONG`s. A link
/// whose peer sends a frame the codec refuses is closed, as a Redis node
/// closes it; an outbound link is redialled on the next tick.
///
/// `with_member` runs a function on the engine's thread and waits for it,
/// which is how commands (`KYTHIRA.CLUSTER`, `CLUSTER NODES`) and tests
/// read and change the member.

#include <kythira/redis/redis_cluster_member.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace kythira {

class redis_cluster_member_service {
public:
    using log_fn = std::function<void(const std::string&)>;
    using publish_fn = std::function<void(bool shard, const redis_bus_publish&)>;

    /// Wall-clock milliseconds: the bus gossips times in seconds since the
    /// epoch.
    static auto now_ms() -> std::uint64_t {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
    }

    /// `bind` is the listener's address ("0.0.0.0", "::" or one interface);
    /// the member's config says what it announces.
    redis_cluster_member_service(redis_member_config config, std::string bind, log_fn log = nullptr)
        : _member(std::move(config)),
          _bind(std::move(bind)),
          _log(std::move(log)),
          _acceptor(_io),
          _timer(_io) {}

    redis_cluster_member_service(const redis_cluster_member_service&) = delete;
    auto operator=(const redis_cluster_member_service&) -> redis_cluster_member_service& = delete;

    ~redis_cluster_member_service() { stop(); }

    void on_publish(publish_fn f) { _publish = std::move(f); }

    /// Listen and start the timers. Throws if the bus port cannot be bound.
    void start() {
        using boost::asio::ip::tcp;
        const tcp::endpoint ep(boost::asio::ip::make_address(_bind), _member.config()._bus_port);
        _acceptor.open(ep.protocol());
        _acceptor.set_option(tcp::acceptor::reuse_address(true));
        _acceptor.bind(ep);
        _acceptor.listen();
        accept();
        arm_timer();
        _thread = std::thread([this] { _io.run(); });
    }

    void stop() {
        if (!_thread.joinable()) {
            return;
        }
        std::promise<void> closed;
        boost::asio::post(_io, [this, &closed] {
            boost::system::error_code ec;
            (void)_acceptor.close(ec);
            _timer.cancel();
            for (auto& [id, l] : _outbound) {
                l->close();
            }
            for (auto& l : _inbound) {
                l->close();
            }
            _outbound.clear();
            _inbound.clear();
            closed.set_value();
        });
        closed.get_future().wait();
        _io.stop();
        _thread.join();
    }

    /// Run `f(member)` on the service's thread and return its result. Any
    /// actions it returns are carried out.
    template<typename F>
    auto with_member(F&& f) -> decltype(f(std::declval<redis_cluster_member&>())) {
        using R = decltype(f(std::declval<redis_cluster_member&>()));
        std::packaged_task<R()> task([&] { return f(_member); });
        auto fut = task.get_future();
        boost::asio::post(_io, [&task] { task(); });
        return fut.get();
    }

    /// `KYTHIRA.CLUSTER JOIN`'s first step: `MEET` a node.
    void meet(const std::string& ip, std::uint16_t port, std::uint16_t bus_port) {
        with_member([&](redis_cluster_member& m) {
            m.meet(ip, port, bus_port, now_ms());
            return 0;
        });
    }

    /// Carry out actions an engine call returned outside the service's own
    /// handlers (from `with_member`).
    void act(redis_member_actions a) {
        boost::asio::post(_io,
                          [this, a = std::move(a)]() mutable { apply(std::move(a), nullptr); });
    }

private:
    class link : public std::enable_shared_from_this<link> {
    public:
        link(redis_cluster_member_service& s, boost::asio::ip::tcp::socket sock,
             std::optional<redis_bus_node_id> node)
            : _s(s), _sock(std::move(sock)), _node(node), _reader(s._member.config()._dialect) {
            boost::system::error_code ec;
            auto ep = _sock.remote_endpoint(ec);
            if (!ec) {
                _peer_ip = ep.address().to_string();
            }
        }

        void start_read() {
            auto self = shared_from_this();
            _sock.async_read_some(
                boost::asio::buffer(_buf),
                [self](boost::system::error_code ec, std::size_t n) { self->on_read(ec, n); });
        }

        void send(std::string frame) {
            const bool idle = _queue.empty();
            _queue.push_back(std::move(frame));
            if (idle) {
                write_next();
            }
        }

        void close() {
            if (_closed) {
                return;
            }
            _closed = true;
            boost::system::error_code ec;
            (void)_sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
            (void)_sock.close(ec);
        }

        [[nodiscard]] auto closed() const -> bool { return _closed; }
        [[nodiscard]] auto node() const -> const std::optional<redis_bus_node_id>& { return _node; }
        [[nodiscard]] auto peer_ip() const -> const std::string& { return _peer_ip; }

    private:
        void on_read(boost::system::error_code ec, std::size_t n) {
            if (ec || _closed) {
                _s.link_lost(shared_from_this());
                return;
            }
            _reader.feed(std::string_view(_buf.data(), n));
            while (true) {
                auto m = _reader.next();
                if (!m) {
                    _s.log("bus link from " + _peer_ip + " closed: " + m.error()._what);
                    _s.link_lost(shared_from_this());
                    return;
                }
                if (!m->has_value()) {
                    break;
                }
                _s.apply(_s._member.on_message(**m, _node, _peer_ip, now_ms()), this);
                if (_closed) {
                    return;
                }
            }
            start_read();
        }

        void write_next() {
            if (_queue.empty() || _closed) {
                return;
            }
            auto self = shared_from_this();
            boost::asio::async_write(_sock, boost::asio::buffer(_queue.front()),
                                     [self](boost::system::error_code ec, std::size_t) {
                                         if (ec) {
                                             self->_s.link_lost(self);
                                             return;
                                         }
                                         self->_queue.pop_front();
                                         self->write_next();
                                     });
        }

        redis_cluster_member_service& _s;
        boost::asio::ip::tcp::socket _sock;
        std::optional<redis_bus_node_id> _node;
        redis_bus_reader _reader;
        std::array<char, 16384> _buf{};
        std::deque<std::string> _queue;
        std::string _peer_ip;
        bool _closed = false;
    };

    void log(const std::string& s) {
        if (_log) {
            _log(s);
        }
    }

    void accept() {
        _acceptor.async_accept(
            [this](boost::system::error_code ec, boost::asio::ip::tcp::socket sock) {
                if (ec) {
                    return;  // closed
                }
                auto l = std::make_shared<link>(*this, std::move(sock), std::nullopt);
                _inbound.push_back(l);
                l->start_read();
                accept();
            });
    }

    void arm_timer() {
        _timer.expires_after(std::chrono::milliseconds(100));
        _timer.async_wait([this](boost::system::error_code ec) {
            if (ec) {
                return;
            }
            on_tick();
            arm_timer();
        });
    }

    void on_tick() {
        const auto now = now_ms();
        apply(_member.tick(now), nullptr);
        // Dial every node without a link (one attempt in flight each).
        for (const auto& [id, ip, port] : _member.wanted_links()) {
            if (_outbound.contains(id) || _dialling.contains(id)) {
                continue;
            }
            dial(id, ip, port);
        }
        // Drop inbound links that closed.
        std::erase_if(_inbound, [](const auto& l) { return l->closed(); });
    }

    void dial(const redis_bus_node_id& id, const std::string& ip, std::uint16_t port) {
        boost::system::error_code ec;
        const auto addr = boost::asio::ip::make_address(ip, ec);
        if (ec) {
            return;
        }
        _dialling.insert(id);
        auto sock = std::make_shared<boost::asio::ip::tcp::socket>(_io);
        sock->async_connect(boost::asio::ip::tcp::endpoint(addr, port),
                            [this, id, sock](boost::system::error_code e) {
                                _dialling.erase(id);
                                if (e || _member.node(id) == nullptr) {
                                    return;
                                }
                                auto l = std::make_shared<link>(*this, std::move(*sock), id);
                                _outbound[id] = l;
                                l->start_read();
                                apply(_member.on_link_up(id, now_ms()), nullptr);
                            });
    }

    void link_lost(const std::shared_ptr<link>& l) {
        l->close();
        if (l->node()) {
            auto it = _outbound.find(*l->node());
            if (it != _outbound.end() && it->second == l) {
                _outbound.erase(it);
                _member.on_link_down(*l->node());
            }
        }
    }

    void apply(redis_member_actions a, link* from) {
        for (auto& e : a._events) {
            log(e);
        }
        if (from != nullptr) {
            for (auto& f : a._reply) {
                from->send(std::move(f));
            }
        }
        for (auto& [id, frame] : a._send) {
            if (auto it = _outbound.find(id); it != _outbound.end()) {
                it->second->send(std::move(frame));
            }
            // No link yet: the next tick dials it and pings; FAIL and votes
            // are only useful now, so they are not queued.
        }
        for (const auto& id : a._reset) {
            if (auto it = _outbound.find(id); it != _outbound.end()) {
                auto l = it->second;
                _outbound.erase(it);
                l->close();
                _member.on_link_down(id);
            }
        }
        if (_publish) {
            for (const auto& [shard, p] : a._published) {
                _publish(shard, p);
            }
        }
    }

    redis_cluster_member _member;
    std::string _bind;
    log_fn _log;
    publish_fn _publish;
    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    boost::asio::steady_timer _timer;
    std::map<redis_bus_node_id, std::shared_ptr<link>> _outbound;
    std::set<redis_bus_node_id> _dialling;
    std::vector<std::shared_ptr<link>> _inbound;
    std::thread _thread;
};

}  // namespace kythira
