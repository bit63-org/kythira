// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

/// @file redis_gateway_impl.hpp
/// @brief Definitions for redis_gateway (redis_gateway.hpp): the gateway
///        layer. The front end it extends is in redis_front_end_impl.hpp.

#include <raft/asio_listeners.hpp>
#include <kythira/redis/redis_cluster_member_view.hpp>
#include <kythira/redis/redis_front_end_impl.hpp>
#include <kythira/redis/redis_gateway.hpp>

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <exception>
#include <map>
#include <set>
#include <span>
#include <sstream>
#include <system_error>
#include <thread>
#include <tuple>

namespace kythira {

// ─────────────────────────────────────────────────────────────────────────────
// connection
// ─────────────────────────────────────────────────────────────────────────────
/// One accepted socket, plaintext or TLS. Lives on an Asio strand for its
/// socket operations; command execution happens on the gateway's worker
/// pool, never on an I/O thread (see the threading note in redis_gateway.hpp).
template<typename Host, typename Logger, typename Metrics>
class redis_gateway<Host, Logger, Metrics>::connection
    : public std::enable_shared_from_this<redis_gateway<Host, Logger, Metrics>::connection> {
public:
    using tcp = boost::asio::ip::tcp;
    using ssl_stream = boost::asio::ssl::stream<tcp::socket>;

    connection(redis_gateway& gw, tcp::socket socket,
               std::shared_ptr<boost::asio::ssl::context> ssl_ctx)
        : _gw(gw),
          _created(std::chrono::steady_clock::now()),
          _fd(static_cast<std::int64_t>(socket.native_handle())),
          _last_interaction(_created),
          _strand(boost::asio::make_strand(gw._io)),
          _idle_timer(_strand),
          _pause_timer(_strand) {
        boost::system::error_code ec;
        (void)socket.set_option(tcp::no_delay(true), ec);
        _session._client_id = gw.next_client_id();
        if (auto local = socket.local_endpoint(ec); !ec) {
            _laddr = local.address().to_string() + ":" + std::to_string(local.port());
        }
        auto remote = socket.remote_endpoint(ec);
        if (!ec) {
            _session._rate_key = redis_auth_limiter::rate_key(remote.address());
            _session._source = remote.address().to_string() + ":" + std::to_string(remote.port());
        } else {
            _session._source = "unknown";
            _session._rate_key = "unknown";
        }
        if (ssl_ctx) {
            _ssl.emplace(std::move(socket), *ssl_ctx);
            _ssl_ctx = std::move(ssl_ctx);
        } else {
            _plain.emplace(std::move(socket));
        }
        _session._parser = resp_parser(gw._config._parser_limits);
        _session._conn_id = gw._next_conn_id.fetch_add(1);
        _session._can_block = true;
        if (gw._config._allow_anonymous && gw._acl.empty()) {
            _session._identity = redis_anonymous_identity();
        }
        _authenticated.store(_session._identity.has_value());
    }

    auto start() -> void {
        auto self = this->shared_from_this();
        {
            // Outbound replication's stream (task 6) writes from its own
            // thread, as pub/sub does, but waits for room instead of being
            // cut off at the output buffer limit.
            std::weak_ptr<connection> weak = self;
            auto link = std::make_shared<redis_session_link>();
            link->_push = [weak](std::string bytes) {
                auto c = weak.lock();
                return c && c->push(std::move(bytes));
            };
            link->_queued = [weak]() -> std::size_t {
                auto c = weak.lock();
                return c ? c->queued_bytes() : 0;
            };
            link->_close = [weak] {
                if (auto c = weak.lock()) {
                    c->close();
                }
            };
            _session._link = std::move(link);
        }
        // Pub/sub (task 29): set once, before the first command can run.
        if (_gw._config._pubsub) {
            std::weak_ptr<connection> weak = self;
            _session._subscriber = std::make_shared<redis_pubsub::subscriber>(
                _session._conn_id,
                [weak](std::string bytes) {
                    auto c = weak.lock();
                    return c && c->push(std::move(bytes));
                },
                [weak] {
                    if (auto c = weak.lock()) {
                        c->close();
                    }
                });
        }
        boost::asio::post(_strand, [self] {
            if (self->_ssl) {
                self->do_handshake();
            } else {
                self->arm_idle();
                self->do_read();
            }
        });
    }

    /// Close from any thread; the work happens on the strand.
    auto close() -> void {
        auto self = this->shared_from_this();
        boost::asio::post(_strand, [self] { self->do_close(); });
    }

    /// Close here and now, on the calling thread. Only for stop(), once no
    /// thread runs the I/O context: nothing else can be on the strand.
    auto close_unstranded() -> void { do_close(); }

    [[nodiscard]] auto source() const -> const std::string& { return _session._source; }

    /// `CLIENT LIST`'s view of this connection (task 45), from any thread:
    /// what the last command left, refreshed around every command.
    [[nodiscard]] auto client_record() -> redis_client_info::record {
        redis_client_info::record r;
        {
            std::lock_guard lock(_info_mu);
            r = _info;
            const auto now = std::chrono::steady_clock::now();
            r._age_s = std::chrono::duration_cast<std::chrono::seconds>(now - _created).count();
            r._idle_s =
                std::chrono::duration_cast<std::chrono::seconds>(now - _last_interaction).count();
        }
        r._id = _session._client_id;
        r._addr = _session._source;
        r._laddr = _laddr;
        r._fd = _fd;
        r._blocked = _is_parked.load();
        const auto counts = _gw._pubsub.counts(_session._conn_id);
        r._sub = counts[0];
        r._psub = counts[1];
        r._ssub = counts[2];
        r._pubsub = counts[0] + counts[1] + counts[2] != 0;
        if (auto t = _session._tracking) {
            const auto m = t->mode();
            r._tracking = m._on;
            r._redir = m._on ? static_cast<std::int64_t>(m._redirect) : -1;
            r._bcast = m._on && m._bcast;
            r._broken_redirect = m._on && m._broken_redirect;
        }
        return r;
    }

    /// The same for the connection's own session, as the command running
    /// on it sees itself (`CLIENT INFO`).
    [[nodiscard]] auto is_session(const session* s) const -> bool { return s == &_session; }
    /// Where a tracking connection's invalidations reach this one (task
    /// 46): set once, before the first command, and never replaced.
    [[nodiscard]] auto client_id() const -> std::uint64_t { return _session._client_id; }
    [[nodiscard]] auto session_link() const -> std::shared_ptr<redis_session_link> {
        return _session._link;
    }
    [[nodiscard]] auto session_subscriber() const -> std::shared_ptr<redis_pubsub::subscriber> {
        return _session._subscriber;
    }

    /// A pub/sub message from any thread (task 29). Past the output buffer
    /// limit the subscriber is too slow: it is disconnected, as Redis's
    /// pubsub output-buffer class does (Requirement 31.6).
    auto push(std::string bytes) -> bool {
        bool over = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_closed) {
                return false;
            }
            over =
                _out.size() + _writing_bytes + bytes.size() > _gw._config._max_output_buffer_bytes;
            if (!over) {
                _out += bytes;
            }
        }
        if (over) {
            ++_gw._stats._pubsub_slow_disconnects;
            _gw._logger.log(log_level::warning,
                            "redis pub/sub: disconnecting a subscriber past its output buffer",
                            {{"source", _session._source}});
            close();
            return false;
        }
        flush();
        return true;
    }

    /// Bytes waiting to be written to the socket.
    [[nodiscard]] auto queued_bytes() -> std::size_t {
        std::lock_guard<std::mutex> lock(_mutex);
        return _out.size() + _writing_bytes;
    }

    /// Nothing received is left to run or to send: no queued command, no
    /// worker on it, no reply bytes waiting. drain() waits for this.
    [[nodiscard]] auto idle() -> bool {
        std::lock_guard<std::mutex> lock(_mutex);
        // A parked client (task 24) has nothing in flight to lose.
        return _closed || (_queue.empty() && (!_busy || _parked != nullptr) && _out.empty() &&
                           _writing_bytes == 0);
    }

private:
    auto lowest() -> tcp::socket& { return _ssl ? _ssl->next_layer() : *_plain; }

    auto do_handshake() -> void {
        auto self = this->shared_from_this();
        arm_idle();
        _ssl->async_handshake(
            boost::asio::ssl::stream_base::server, [self](const boost::system::error_code& ec) {
                if (ec) {
                    self->_gw._logger.log(
                        log_level::debug, "redis gateway: tls handshake failed",
                        {{"source", self->_session._source}, {"error", ec.message()}});
                    self->do_close();
                    return;
                }
                self->map_client_certificate();
                self->do_read();
            });
    }

    /// mTLS: a verified client certificate's subject may name an ACL user, in
    /// which case the connection is authenticated before its first command.
    auto map_client_certificate() -> void {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509* cert = SSL_get1_peer_certificate(_ssl->native_handle());
#else
        X509* cert = SSL_get_peer_certificate(_ssl->native_handle());
#endif
        if (cert == nullptr) {
            return;
        }
        // Another node's layer identity (Requirement 19.1): the session is
        // internal, with that node's roles.
        if (_gw.accept_layer_identity(_session, cert)) {
            X509_free(cert);
            _authenticated.store(true);
            return;
        }
        std::string subject;
        if (BIO* bio = BIO_new(BIO_s_mem())) {
            X509_NAME_print_ex(bio, X509_get_subject_name(cert), 0, XN_FLAG_RFC2253);
            char* data = nullptr;
            long len = BIO_get_mem_data(bio, &data);
            if (len > 0 && data != nullptr) {
                subject.assign(data, static_cast<std::size_t>(len));
            }
            BIO_free(bio);
        }
        X509_free(cert);
        if (subject.empty()) {
            return;
        }
        if (auto id = _gw._acl.authenticate_certificate(subject)) {
            if (id->_user == _gw._config._internal_user) {
                if (auto refused = _gw.internal_auth_refusal(_session)) {
                    _gw.audit(_session, "TLS", "internal user's certificate refused");
                    return;
                }
                _session._peer_roles = _gw._config._insecure_plaintext
                                           ? k_redis_all_roles
                                           : layers::role_set{layers::role::data};
            }
            _session._identity = std::move(id);
            _session._internal = _session._identity->_user == _gw._config._internal_user;
            _authenticated.store(true);
            _gw.audit(_session, "TLS", "certificate accepted");
        } else {
            _gw.audit(_session, "TLS", "certificate subject not mapped");
        }
    }

    /// Strand only. One timer serves two deadlines: the idle timeout, pushed
    /// back by every read, and the expiry of a credential a verifier
    /// accepted (`_deadline_ns`), which nothing pushes back. It is armed for
    /// whichever comes first.
    auto arm_idle() -> void {
        using namespace std::chrono;
        std::optional<steady_clock::duration> wait;
        if (const auto ms = _gw._live._idle_timeout_ms.load(); ms > 0) {
            wait = milliseconds(ms);
        }
        bool for_deadline = false;
        if (auto d = _deadline_ns.load(); d != 0) {
            auto left =
                system_clock::time_point(duration_cast<system_clock::duration>(nanoseconds(d))) -
                system_clock::now();
            auto left_steady = std::max(steady_clock::duration::zero(),
                                        duration_cast<steady_clock::duration>(left));
            if (!wait || left_steady < *wait) {
                wait = left_steady;
                for_deadline = true;
            }
        }
        if (!wait) {
            _idle_timer.cancel();
            return;
        }
        auto self = this->shared_from_this();
        _idle_timer.expires_after(*wait);
        _idle_timer.async_wait([self, for_deadline](const boost::system::error_code& ec) {
            if (ec) {
                return;  // cancelled: activity, a new deadline, or close
            }
            if (for_deadline) {
                auto d = self->_deadline_ns.load();
                if (d == 0 || system_clock::now() <
                                  system_clock::time_point(
                                      duration_cast<system_clock::duration>(nanoseconds(d)))) {
                    // RESET or a new AUTH moved the deadline since: re-arm.
                    self->arm_idle();
                    return;
                }
                ++self->_gw._stats._credential_expiries;
                self->_gw._logger.log(log_level::info, "redis gateway: credential expired",
                                      {{"source", self->_session._source}});
                self->do_close();
                return;
            }
            if (self->_is_parked.load()) {
                // Redis never times out a blocked client: its command is
                // still running.
                self->arm_idle();
                return;
            }
            self->_gw._logger.log(log_level::debug, "redis gateway: idle timeout",
                                  {{"source", self->_session._source}});
            self->do_close();
        });
    }

    auto do_read() -> void {
        if (_closed || _read_pending) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_parse_held) {
                // A pre-auth command is executing; the worker resumes us.
                return;
            }
            if (_queue.size() >= _gw._config._max_inflight_per_connection) {
                // Backpressure: leave the bytes in the kernel until the worker
                // has drained the queue; it re-posts do_read when it has.
                _paused = true;
                return;
            }
        }
        _read_pending = true;
        auto self = this->shared_from_this();
        auto handler = [self](const boost::system::error_code& ec, std::size_t n) {
            self->_read_pending = false;
            self->on_read(ec, n);
        };
        if (_ssl) {
            _ssl->async_read_some(boost::asio::buffer(_read_buffer),
                                  boost::asio::bind_executor(_strand, handler));
        } else {
            _plain->async_read_some(boost::asio::buffer(_read_buffer),
                                    boost::asio::bind_executor(_strand, handler));
        }
    }

    auto on_read(const boost::system::error_code& ec, std::size_t n) -> void {
        if (ec || _closed) {
            do_close();
            return;
        }
        arm_idle();
        _gw._stats._bytes_in += n;
        try {
            _session._parser.feed(std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(_read_buffer.data()), n));
        } catch (const resp_protocol_error& e) {
            protocol_error(e);
            return;
        }
        if (drain_parser()) {
            kick();
            do_read();
        }
    }

    /// Redis closes on a protocol error; so do we, after saying why.
    auto protocol_error(const resp_protocol_error& e) -> void {
        queue_reply(_session._writer.error(std::string("ERR Protocol error: ") + e.what()));
        _session._closing = true;
        _close_after_flush = true;
        flush();
    }

    /// Strand only. Parse and queue what the parser holds. Before AUTH
    /// succeeds the parser runs under the small pre-auth limits and yields
    /// one command at a time: the next is not parsed (nor more bytes read)
    /// until the worker has executed this one, so a pipelined `AUTH` + large
    /// `SET` is parsed under the limits that apply once AUTH has run, as in
    /// Redis, which executes each command before parsing the next. Returns
    /// false after a protocol error.
    auto drain_parser() -> bool {
        bool authenticated = _authenticated.load();
        _session._parser.set_limits(authenticated
                                        ? _gw._config._parser_limits
                                        : resp_pre_auth_limits(_gw._config._parser_limits));
        try {
            while (true) {
                {
                    std::lock_guard<std::mutex> lock(_mutex);
                    if (_parse_held) {
                        break;
                    }
                }
                auto cmd = _session._parser.next();
                if (!cmd.has_value()) {
                    break;
                }
                enqueue(std::move(*cmd), !authenticated);
            }
        } catch (const resp_protocol_error& e) {
            protocol_error(e);
            return false;
        }
        return true;
    }

    auto enqueue(resp_command cmd, bool hold) -> void {
        std::lock_guard<std::mutex> lock(_mutex);
        queued_command q;
        q._bytes = 0;
        for (const auto& a : cmd._argv) {
            q._bytes += a.size();
        }
        // Total in-flight memory bound (Requirement 13.5): shed with a
        // retryable error rather than queue past the budget. The reply
        // is queued in order so pipelining stays intact.
        auto before = _gw._inflight_bytes.fetch_add(q._bytes);
        if (before + q._bytes > _gw._config._max_inflight_bytes) {
            _gw._inflight_bytes.fetch_sub(q._bytes);
            q._bytes = 0;
            q._prebuilt =
                _session._writer.error("TRYAGAIN gateway is over its in-flight budget, retry");
            ++_gw._stats._shed;
        } else {
            q._cmd = std::move(cmd);
        }
        _queue.push_back(std::move(q));
        _parse_held = hold;
    }

    /// Bytes queued for the socket past which commands stop executing.
    /// Caller holds `_mutex`.
    [[nodiscard]] auto output_full_locked() const -> bool {
        auto limit = _authenticated.load() ? _gw._config._max_output_buffer_bytes
                                           : _gw._config._pre_auth_output_buffer_bytes;
        return _out.size() + _writing_bytes >= limit;
    }

    /// Hand the queue to a worker unless one already has it.
    auto kick() -> void {
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_busy || _queue.empty()) {
                return;
            }
            _busy = true;
        }
        auto self = this->shared_from_this();
        boost::asio::post(*_gw._workers, [self] { self->process(); });
    }

    /// Worker-pool job: execute queued commands in order until the queue is
    /// empty (or the client has stopped reading its replies), then hand the
    /// connection back to the I/O side.
    auto process() -> void {
        while (true) {
            queued_command q;
            bool stop = false;
            bool resume_read = false;
            bool resume_parse = false;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                bool closing = _session._closing || _closed;
                bool blocked = !closing && !_queue.empty() && output_full_locked();
                if (_queue.empty() || closing || blocked) {
                    // Output backpressure: leave the queue as it is; the
                    // write completion kicks us once the client catches up.
                    // Until then a full queue keeps reads paused too.
                    _busy = false;
                    if (blocked && !_output_blocked) {
                        ++_gw._stats._output_stalls;
                    }
                    _output_blocked = blocked;
                    stop = true;
                    if (!closing && !blocked) {
                        resume_read = _paused;
                        _paused = false;
                        resume_parse = _parse_held;
                        _parse_held = false;
                    }
                } else {
                    q = std::move(_queue.front());
                    _queue.pop_front();
                    if (_paused && _queue.size() < _gw._config._max_inflight_per_connection) {
                        _paused = false;
                        resume_read = true;
                    }
                }
            }
            if (resume_read || resume_parse) {
                auto self = this->shared_from_this();
                boost::asio::post(_strand, [self, resume_parse] {
                    if (resume_parse && !self->drain_parser()) {
                        return;
                    }
                    self->kick();
                    self->do_read();
                });
            }
            if (stop) {
                return;
            }
            if (q._prebuilt.empty()) {
                // CLIENT PAUSE (redis-migration-tooling task 11c): the
                // command waits, unanswered, until the pause ends or is
                // lifted; nothing after it runs meanwhile.
                if (const auto wait = _gw.client_pause_wait(_session, q._cmd); wait.count() > 0) {
                    hold(std::move(q), wait);
                    return;
                }
            }
            if (q._bytes != 0) {
                _gw._inflight_bytes.fetch_sub(q._bytes);
            }
            std::string reply;
            if (!q._prebuilt.empty()) {
                reply = std::move(q._prebuilt);
            } else {
                note_command(q._cmd, true);
                try {
                    reply = _gw.execute(_session, q._cmd);
                } catch (const std::exception& e) {
                    _gw._logger.log(log_level::error, "redis gateway: command failed",
                                    {{"error", e.what()}});
                    reply = _session._writer.error("ERR internal error");
                }
            }
            // AUTH, HELLO ... AUTH and RESET change this; the strand reads it
            // to pick parser limits only once this command has finished.
            _authenticated.store(_session._identity.has_value());
            // The same for a verifier's credential expiry: the strand re-arms
            // its timer for the new deadline.
            const std::int64_t deadline =
                _session._expires ? std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        _session._expires->time_since_epoch())
                                        .count()
                                  : 0;
            if (_deadline_ns.exchange(deadline) != deadline) {
                auto self = this->shared_from_this();
                boost::asio::post(_strand, [self] {
                    if (!self->_closed) {
                        self->arm_idle();
                    }
                });
            }
            if (q._prebuilt.empty()) {
                note_command(q._cmd, false);
            }
            // CLIENT REPLY (task 45): OFF drops every reply, SKIP the next
            // command's. The SKIP command's own reply is empty already.
            if (_session._reply_off) {
                reply.clear();
            } else if (_session._reply_skip) {
                reply.clear();
                _session._reply_skip = false;
            }
            if (_session._reply_skip_next) {
                _session._reply_skip_next = false;
                _session._reply_skip = true;
            }
            if (!reply.empty()) {
                queue_reply(reply);
            }
            // A monitor sees its own command after the command's reply
            // (task 45), unless its replies are off.
            if (auto echo = std::exchange(_session._monitor_echo, {});
                !echo.empty() && !_session._reply_off) {
                queue_reply(std::move(echo));
            }
            if (_session._closing) {
                _close_after_flush = true;
            }
            flush();
            if (_session._block) {
                // A blocking command found nothing (task 24): run nothing
                // more until the front end answers it. `_busy` stays set, so
                // no other worker takes the queue meanwhile.
                park();
                return;
            }
        }
    }

    /// Puts a command a pause holds back at the head of the queue and
    /// looks again after `wait` or 50 ms, whichever is sooner, so an
    /// `UNPAUSE` on any gateway frees it promptly. `_busy` stays set: no
    /// other worker takes the queue, and the worker thread is free.
    auto hold(queued_command q, std::chrono::milliseconds wait) -> void {
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _queue.push_front(std::move(q));
            if (_closed) {
                _busy = false;
                return;
            }
        }
        _is_parked.store(true);
        auto self = this->shared_from_this();
        boost::asio::post(_strand, [self, wait] {
            if (self->_closed) {
                return;
            }
            self->_pause_timer.expires_after(std::min(wait, std::chrono::milliseconds{50}));
            self->_pause_timer.async_wait([self](const boost::system::error_code& ec) {
                self->_is_parked.store(false);
                if (ec || self->_closed) {
                    std::lock_guard<std::mutex> lock(self->_mutex);
                    self->_busy = false;
                    return;
                }
                boost::asio::post(*self->_gw._workers, [self] { self->process(); });
            });
        });
    }

    /// Hands the session's blocked client to the front end. Its reply
    /// resumes this connection on a worker.
    auto park() -> void {
        auto client = std::move(_session._block);
        _session._block.reset();
        auto self = this->shared_from_this();
        client->_resume = [self](std::string reply) {
            boost::asio::post(*self->_gw._workers, [self, reply = std::move(reply)]() mutable {
                {
                    std::lock_guard<std::mutex> lock(self->_mutex);
                    self->_parked.reset();
                }
                self->_is_parked.store(false);
                self->queue_reply(std::move(reply));
                self->flush();
                self->process();
            });
        };
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_closed) {
                client->_resume = nullptr;
                _busy = false;
                return;
            }
            _parked = client;
        }
        _is_parked.store(true);
        _gw.park(std::move(client));
    }

    auto queue_reply(std::string bytes) -> void {
        std::lock_guard<std::mutex> lock(_mutex);
        _out += bytes;
    }

    auto flush() -> void {
        auto self = this->shared_from_this();
        boost::asio::post(_strand, [self] { self->do_write(); });
    }

    auto do_write() -> void {
        if (_closed || _writing) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _writing_buffer.swap(_out);
            _out.clear();
            _writing_bytes = _writing_buffer.size();
        }
        if (_writing_buffer.empty()) {
            if (_close_after_flush) {
                do_close();
            }
            return;
        }
        _writing = true;
        auto self = this->shared_from_this();
        auto handler = [self](const boost::system::error_code& ec, std::size_t n) {
            self->_writing = false;
            self->_gw._stats._bytes_out += n;
            self->_writing_buffer.clear();
            bool unblocked = false;
            {
                std::lock_guard<std::mutex> lock(self->_mutex);
                self->_writing_bytes = 0;
                if (self->_output_blocked && !self->output_full_locked()) {
                    self->_output_blocked = false;
                    unblocked = true;
                }
            }
            if (ec) {
                self->do_close();
                return;
            }
            if (unblocked) {
                self->kick();
            }
            self->do_write();
        };
        if (_ssl) {
            boost::asio::async_write(*_ssl, boost::asio::buffer(_writing_buffer),
                                     boost::asio::bind_executor(_strand, handler));
        } else {
            boost::asio::async_write(*_plain, boost::asio::buffer(_writing_buffer),
                                     boost::asio::bind_executor(_strand, handler));
        }
    }

    auto do_close() -> void {
        if (_closed) {
            return;
        }
        _closed = true;
        boost::system::error_code ec;
        _idle_timer.cancel();
        _pause_timer.cancel();
        if (_ssl) {
            (void)_ssl->next_layer().shutdown(tcp::socket::shutdown_both, ec);
            (void)_ssl->next_layer().close(ec);
        } else {
            (void)_plain->shutdown(tcp::socket::shutdown_both, ec);
            (void)_plain->close(ec);
        }
        std::size_t dropped = 0;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            for (const auto& q : _queue) {
                dropped += q._bytes;
            }
            _queue.clear();
            if (_parked) {
                // The front end drops it on its next pass, and with it the
                // reference to this connection.
                _parked->_gone = true;
                _parked.reset();
            }
        }
        if (dropped != 0) {
            _gw._inflight_bytes.fetch_sub(dropped);
        }
        --_gw._stats._connections_current;
        _gw.pubsub_forget(_session._subscriber);
        _gw.tracking_forget(_session);
        _gw.unregister_connection(this);
    }

    /// Refreshes `_info` from the session on the worker running the
    /// command: its name when it starts (CLIENT INFO names itself), the
    /// rest when it has run.
    auto note_command(const resp_command& cmd, bool starting) -> void {
        std::lock_guard lock(_info_mu);
        _last_interaction = std::chrono::steady_clock::now();
        if (starting) {
            _info._cmd = redis_client_info::full_name(cmd._argv);
            return;
        }
        _info._name = _session._client_name;
        _info._user = _session._identity ? _session._identity->_user : std::string{};
        _info._resp = _session._writer.version();
        _info._lib_name = _session._lib_name;
        _info._lib_ver = _session._lib_version;
        _info._multi = _session._in_multi;
        _info._multi_count = _session._queued.size();
        _info._watch = _session._watched.size();
        _info._readonly = _session._cluster_readonly;
        _info._no_evict = _session._no_evict;
        _info._no_touch = _session._no_touch;
        _info._db = _session._db;
        _info._replica = _session._feed_replica != nullptr;
        _info._monitor = _session._monitor;
    }

    redis_gateway& _gw;
    std::chrono::steady_clock::time_point _created;
    std::string _laddr;
    std::int64_t _fd = -1;
    /// Guards `_info` and `_last_interaction`.
    std::mutex _info_mu;
    redis_client_info::record _info;
    std::chrono::steady_clock::time_point _last_interaction;
    boost::asio::strand<boost::asio::io_context::executor_type> _strand;
    std::optional<tcp::socket> _plain;
    std::optional<ssl_stream> _ssl;
    std::shared_ptr<boost::asio::ssl::context> _ssl_ctx;
    boost::asio::steady_timer _idle_timer;
    /// Wakes a command `CLIENT PAUSE` holds (task 11c).
    boost::asio::steady_timer _pause_timer;
    std::array<char, 64 * 1024> _read_buffer{};
    session _session;

    std::mutex _mutex;
    std::deque<queued_command> _queue;
    std::string _out;
    std::string _writing_buffer;
    /// Size of `_writing_buffer` while a write is in flight, readable under
    /// `_mutex` (the buffer itself belongs to the strand).
    std::size_t _writing_bytes = 0;
    bool _busy = false;
    bool _paused = false;
    /// The worker stopped because `_out` is over its cap.
    bool _output_blocked = false;
    /// Pre-auth: a parsed command is queued or executing; parse and read
    /// nothing more until it has run.
    bool _parse_held = false;
    /// Mirrors `_session._identity.has_value()` for the strand, which must
    /// not read the session while a worker executes against it.
    std::atomic<bool> _authenticated{false};
    /// Mirrors `_session._expires` for the strand's timer, as nanoseconds
    /// since the system clock's epoch; 0 when there is none.
    std::atomic<std::int64_t> _deadline_ns{0};
    bool _writing = false;
    bool _read_pending = false;
    bool _close_after_flush = false;
    std::atomic<bool> _closed{false};
    /// A blocking command parked this connection (task 24), under `_mutex`;
    /// `_is_parked` mirrors it for the strand's idle timer.
    std::shared_ptr<typename front_end::blocked_client> _parked;
    std::atomic<bool> _is_parked{false};
};

// ─────────────────────────────────────────────────────────────────────────────
// lifecycle
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
redis_gateway<Host, Logger, Metrics>::redis_gateway(Host& host, redis_acl& acl, Logger& logger,
                                                    Metrics& metrics, redis_gateway_config config,
                                                    endpoint_resolver resolver)
    : front_end(host, acl, logger, metrics, std::move(config), std::move(resolver)),
      _auth_limiter(_config._auth_failure_limit, _config._auth_failure_window,
                    _config._max_concurrent_auth != 0
                        ? _config._max_concurrent_auth
                        : std::max<std::size_t>(1, _config._worker_threads / 2)) {
    // A leader's invalidation for a gateway on its own node skips the wire.
    this->_track_local = [this](const std::vector<std::string>* keys, std::uint64_t origin) {
        tracking_deliver(keys, origin);
    };
}

template<typename Host, typename Logger, typename Metrics>
redis_gateway<Host, Logger, Metrics>::~redis_gateway() {
    stop();
    // A BGSAVE from execute_for_test runs without start().
    this->stop_persistence();
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::start() -> void {
    if (_running.exchange(true)) {
        return;
    }
    if (!is_plain_redis_version(_config._redis_compat_version)) {
        // Requirement 1.5 (redis-general-data-types): clients parse this
        // field, and a suffix or a missing part breaks their parsers.
        _running = false;
        throw std::runtime_error("redis gateway: the Redis compatibility version '" +
                                 _config._redis_compat_version +
                                 "' is not a plain major.minor.patch (e.g. 7.0.0)");
    }
    if (auto why = this->layer_refusal()) {
        _running = false;
        throw std::runtime_error(*why);
    }
    if (_config._transactions) {
        // Requirement 11.1: refused unless the build wrapped the KV state
        // machine; Requirement 10.2: a level the build cannot give is an
        // error at startup, never a silent downgrade.
        if constexpr (!k_transactional) {
            _running = false;
            throw std::runtime_error(
                "redis gateway: --transactions on needs a build with the transaction adapter "
                "(CONFIG_REDIS_GATEWAY_TRANSACTIONS=y)");
        } else {
            const auto offered = coordinator_type::offered_isolations();
            if (std::find(offered.begin(), offered.end(), _config._txn_isolation) ==
                offered.end()) {
                _running = false;
                throw isolation_unsupported_exception(_config._txn_isolation, offered);
            }
            // The host's resolver reaches a primary this host does not lead
            // through the same forward link the coordinator uses.
            // (attach_keyspace already set both hosts' forwarders.)
            if (!this->_other_data) {
                _data.host().set_txn_forwarder(
                    [this, frame = _data.keyspace()](const std::vector<std::string>& keys,
                                                     const std::vector<std::byte>& envelope,
                                                     std::chrono::milliseconds timeout) {
                        return txn_send(frame, keys, envelope, timeout);
                    });
            }
            if constexpr (k_snapshot) {
                // Under mvcc::on every plain write needs a commit timestamp;
                // a host that does not lead the oracle asks its leader's
                // gateway for one.
                _data.host().set_timestamp_forwarder(
                    [this](std::size_t n, std::chrono::milliseconds timeout) {
                        return txn_allocate_timestamps(n, timeout);
                    });
            }
        }
    }
    if (_acl.empty()) {
        if (!_config._allow_anonymous) {
            _running = false;
            throw std::runtime_error(
                "redis gateway: the ACL has no users and --allow-anonymous is not set; refusing "
                "to start an open cache");
        }
        _logger.log(log_level::warning,
                    "redis gateway: ACL is empty and --allow-anonymous is set; every connection is "
                    "admin with "
                    "access to every key");
    }
    if (_config._forwarding && _config._internal_secret.empty() &&
        redis_roles_colocated(_config._layer_roles)) {
        _logger.log(log_level::warning,
                    "redis gateway: forwarding is on but no internal secret is configured; "
                    "commands for a shard "
                    "led elsewhere will be answered with a retry error instead of forwarded");
    } else if (_config._forwarding && !_config._forward_tls &&
               !_config._allow_plaintext_forwarding && !_config._insecure_plaintext) {
        // Requirement 12.5: the internal identity is a read/write-everything
        // credential; it never crosses the network in the clear by default.
        _logger.log(log_level::warning,
                    "redis gateway: forwarding is on but neither TLS forwarding nor plaintext "
                    "forwarding is enabled; refusing to send the internal secret unencrypted, so "
                    "commands for a shard led elsewhere will be answered with a retry error");
    } else if (_config._forwarding && !_config._forward_tls) {
        _logger.log(log_level::warning,
                    "redis gateway: PLAINTEXT forwarding; the internal secret and forwarded "
                    "commands cross the network unencrypted");
    }
    _started_at = std::chrono::steady_clock::now();
    _started_at_wall = std::chrono::system_clock::now();
    _io.restart();
    _work.emplace(boost::asio::make_work_guard(_io));
    _workers.emplace(std::max<std::size_t>(1, _config._worker_threads));

    auto bind = [&](const std::string& spec) {
        auto [host, port] = redis_gateway_detail::parse_listen(spec);
        return kythira::net_bind::open_asio_acceptors(_io, host.empty() ? "0.0.0.0" : host, port,
                                                      "redis gateway");
    };

    try {
        if (_config._forward_tls &&
            (!_config._internal_secret.empty() || !redis_roles_colocated(_config._layer_roles))) {
            const bool own_cert =
                !_config._forward_tls_cert_path.empty() || !_config._forward_tls_key_path.empty();
            const auto& cert = own_cert ? _config._forward_tls_cert_path : _config._tls_cert_path;
            {
                std::lock_guard<std::mutex> lock(_tls_mutex);
                _forward_ssl_ctx =
                    std::make_shared<boost::asio::ssl::context>(build_forward_ssl_context());
                this->_forward_tls_files._stamps = front_end::stamp_files(
                    {cert, own_cert ? _config._forward_tls_key_path : _config._tls_key_path,
                     _config._forward_tls_ca_path.empty() ? _config._tls_ca_path
                                                          : _config._forward_tls_ca_path});
                this->_forward_tls_files._checked = std::chrono::steady_clock::now();
                this->_own_identity =
                    redis_gateway_detail::identity_in_file(cert, _config._layer_cluster);
            }
            _logger.log(
                log_level::info, "redis gateway: forwarding over TLS",
                {{"ca", _config._forward_tls_ca_path.empty() ? _config._tls_ca_path
                                                             : _config._forward_tls_ca_path}});
        }
        if (!_config._listen.empty()) {
            _acceptors = bind(_config._listen);
            _port = _acceptors.front()->local_endpoint().port();
            // Requirement 12.6: a plaintext listener is announced once, loudly.
            _logger.log(log_level::warning,
                        "redis gateway: PLAINTEXT listener; AUTH secrets and values cross the "
                        "network unencrypted",
                        {{"listen", _config._listen}, {"port", std::to_string(_port)}});
        }
        if (!_config._tls_listen.empty()) {
            {
                std::lock_guard<std::mutex> lock(_tls_mutex);
                _ssl_ctx = std::make_shared<boost::asio::ssl::context>(build_ssl_context());
                _server_tls_files._stamps = front_end::stamp_files(
                    {_config._tls_cert_path, _config._tls_key_path, _config._tls_ca_path});
                _server_tls_files._checked = std::chrono::steady_clock::now();
            }
            _tls_acceptors = bind(_config._tls_listen);
            _tls_port = _tls_acceptors.front()->local_endpoint().port();
            _logger.log(log_level::info, "redis gateway: TLS listener",
                        {{"listen", _config._tls_listen},
                         {"port", std::to_string(_tls_port)},
                         {"client_cert", _config._require_client_cert ? "required" : "optional"}});
        }
    } catch (...) {
        _work.reset();
        _workers->join();
        _workers.reset();
        _acceptors.clear();
        _tls_acceptors.clear();
        {
            std::lock_guard<std::mutex> lock(_tls_mutex);
            _forward_ssl_ctx.reset();
        }
        _running = false;
        throw;
    }

    // Before the first connection: commands read the front-end directory.
    start_membership();
    this->_self_address = [this] { return self_member().address; };
    if (this->remote_front_ends()) {
        this->_block_call = [this](session& s, const std::vector<std::string>& argv) {
            resp_command c;
            c._argv = argv;
            return call_front_end(s, resp_to_upper(argv[0]), c);
        };
    }
    this->start_blocking();
    if (!_config._pubsub_peers) {
        // The membership group's gateways, when there is one.
        _config._pubsub_peers = [this] {
            std::vector<std::string> out;
            std::lock_guard<std::mutex> lock(_members_mutex);
            for (const auto& m : _members_cache) {
                if (m.roles.has(layers::role::gateway) && !m.address.empty()) {
                    out.push_back(m.address);
                }
            }
            return out;
        };
    }
    this->acl_sync(true);
    this->start_pubsub();
    for (const auto& acceptor : _acceptors) {
        accept_loop(acceptor, false);
    }
    for (const auto& acceptor : _tls_acceptors) {
        accept_loop(acceptor, true);
    }
    for (std::size_t i = 0; i < std::max<std::size_t>(1, _config._io_threads); ++i) {
        _io_threads.emplace_back([this] { _io.run(); });
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::stop() -> void {
    if (!_running.exchange(false)) {
        return;
    }
    stop_membership();
    // Before the connections close: no parked client is resumed after.
    this->stop_blocking();
    this->stop_pubsub();
    {
        std::lock_guard lock(_monitor_mu);
        _monitor_stopping = true;
    }
    _monitor_cv.notify_all();
    if (_monitor_thread.joinable()) {
        _monitor_thread.join();
    }
    {
        std::lock_guard lock(_tracking_mu);
        _tracking_stopping = true;
    }
    _tracking_cv.notify_all();
    if (_tracking_thread.joinable()) {
        _tracking_thread.join();
    }
    this->stop_tracking_sender();
    this->stop_persistence();
    this->stop_migration_workers();
    this->stop_feed_streams();
    if constexpr (k_transactional) {
        // Both hosts' hooks, so neither resolver calls a stopped gateway.
        _data.host().set_txn_forwarder({});
        _data.host().set_foreign_txn({}, {});
        if (this->_other_data) {
            this->_other_data->host().set_txn_forwarder({});
            this->_other_data->host().set_foreign_txn({}, {});
        }
    }
    boost::system::error_code ec;
    for (const auto& acceptor : _acceptors) {
        (void)acceptor->close(ec);
    }
    for (const auto& acceptor : _tls_acceptors) {
        (void)acceptor->close(ec);
    }
    std::vector<std::shared_ptr<connection>> live;
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        for (auto& [ptr, weak] : _connections) {
            if (auto c = weak.lock()) {
                live.push_back(std::move(c));
            }
        }
    }
    for (auto& c : live) {
        c->close();
    }
    live.clear();
    // Workers first: a job mid-command holds its connection alive and may
    // post to the strand; once every job has returned the I/O side can wind
    // down knowing nothing will post to it again.
    if (_workers) {
        _workers->join();
        _workers.reset();
    }
    _work.reset();
    _io.stop();
    for (auto& t : _io_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    _io_threads.clear();
    // io_context::stop() drops handlers that have not run yet, and the
    // close() posted above may be one of them: its connection then kept a
    // pending read, and with it an open socket, until the gateway was
    // destroyed, so a drained client waited for an EOF that never came. No
    // thread runs the strands now, so close what is still open here.
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        for (auto& [ptr, weak] : _connections) {
            if (auto c = weak.lock()) {
                live.push_back(std::move(c));
            }
        }
    }
    for (auto& c : live) {
        c->close_unstranded();
    }
    live.clear();
    _acceptors.clear();
    _tls_acceptors.clear();
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        _connections.clear();
    }
    {
        std::lock_guard<std::mutex> lock(_forward_mutex);
        _forward_pools.clear();
    }
    {
        std::lock_guard<std::mutex> lock(_tls_mutex);
        _forward_ssl_ctx.reset();
        _ssl_ctx.reset();
        this->_own_identity.reset();
    }
    _port = 0;
    _tls_port = 0;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::build_ssl_context() -> boost::asio::ssl::context {
    namespace ssl = boost::asio::ssl;
    ssl::context ctx(ssl::context::tls_server);
    // TLS 1.2 floor, 1.3 preferred (Requirement 12.1).
    ctx.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                    ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1 |
                    ssl::context::single_dh_use);
    SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_2_VERSION);
    if (_config._tls_cert_path.empty() || _config._tls_key_path.empty()) {
        throw std::runtime_error("redis gateway: TLS listener needs both a certificate and a key");
    }
    ctx.use_certificate_chain_file(_config._tls_cert_path);
    ctx.use_private_key_file(_config._tls_key_path, ssl::context::pem);
    if (!_config._tls_ca_path.empty()) {
        ctx.load_verify_file(_config._tls_ca_path);
    }
    if (_config._require_client_cert) {
        ctx.set_verify_mode(ssl::verify_peer | ssl::verify_fail_if_no_peer_cert);
    } else if (!_config._tls_ca_path.empty()) {
        ctx.set_verify_mode(ssl::verify_peer);
    } else {
        ctx.set_verify_mode(ssl::verify_none);
    }
    return ctx;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::accept_loop(
    std::shared_ptr<boost::asio::ip::tcp::acceptor> acceptor, bool tls) -> void {
    auto& a = *acceptor;
    a.async_accept([this, acceptor = std::move(acceptor), tls](
                       const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket) {
        if (ec) {
            if (ec != boost::asio::error::operation_aborted && _running.load()) {
                _logger.log(log_level::warning, "redis gateway: accept failed",
                            {{"error", ec.message()}});
                accept_loop(acceptor, tls);
            }
            return;
        }
        if (_stats._connections_current.load() >= this->_live._max_clients.load()) {
            // Requirement 13.1: say why before closing.
            ++_stats._connections_rejected;
            boost::system::error_code ignored;
            (void)socket.non_blocking(true, ignored);
            static constexpr std::string_view reply = "-ERR max number of clients reached\r\n";
            socket.write_some(boost::asio::buffer(reply.data(), reply.size()), ignored);
            (void)socket.close(ignored);
            emit("redis.connections.rejected", "accept");
        } else {
            ++_stats._connections_accepted;
            ++_stats._connections_current;
            auto conn = std::make_shared<connection>(*this, std::move(socket),
                                                     tls ? server_tls_context() : nullptr);
            register_connection(conn);
            emit("redis.connections.accepted", "accept");
            conn->start();
        }
        if (_running.load()) {
            accept_loop(acceptor, tls);
        }
    });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::register_connection(const std::shared_ptr<connection>& c)
    -> void {
    std::lock_guard<std::mutex> lock(_connections_mutex);
    _connections.emplace(c.get(), c);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::unregister_connection(connection* c) -> void {
    std::lock_guard<std::mutex> lock(_connections_mutex);
    _connections.erase(c);
}

// ─────────────────────────────────────────────────────────────────────────────
// helpers
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::execute_for_test(
    const resp_command& cmd, const std::optional<redis_identity>& identity, bool internal)
    -> std::string {
    session s;
    s._identity = identity;
    s._internal = internal;
    s._source = "test";
    s._rate_key = "test";
    return execute(s, cmd);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::execute(session& s, const resp_command& cmd)
    -> std::string {
    if (cmd._argv.empty()) {
        return {};
    }
    // `KYTHIRA.ON <keyspace> <command...>`: a command another gateway
    // forwarded while this node runs both keyspaces' hosts (task 33). It
    // runs here only on the host the sender ran it on, and holds the
    // serving lock as the sender's client command did, so a switch waits
    // for it; otherwise the retry error, and the client tries again.
    if (s._internal && cmd._argv.size() >= 3 && resp_to_upper(cmd._argv[0]) == "KYTHIRA.ON") {
        const auto ks = parse_redis_keyspace(cmd._argv[1]);
        std::shared_lock<std::shared_timed_mutex> serving(this->_serving_mu);
        if (!ks || *ks != this->data().keyspace()) {
            return s._writer.error("TRYAGAIN the gateways are switching keyspaces, retry");
        }
        resp_command inner;
        inner._argv.assign(cmd._argv.begin() + 2, cmd._argv.end());
        return execute(s, inner);
    }
    // `KYTHIRA.INDB <space> <command...>` (task 44): a command another
    // gateway forwarded from a connection in another database, run in
    // that database's key space here.
    const auto* self = static_cast<const front_end*>(this);
    if (s._internal && cmd._argv.size() >= 3 && resp_to_upper(cmd._argv[0]) == "KYTHIRA.INDB") {
        const auto space = redis_keyspace_plan::detail::parse_u64(cmd._argv[1]);
        if (!space || *space == 0 || *space >= redis_databases::k_max_databases) {
            return s._writer.error("ERR KYTHIRA.INDB needs a key space from 1 to " +
                                   std::to_string(redis_databases::k_max_databases - 1));
        }
        const auto k = static_cast<std::uint32_t>(*space);
        auto* d = this->space_data(k);
        if (d == nullptr) {
            this->database_sync(true);
            d = this->space_data(k);
        }
        if (d == nullptr) {
            return s._writer.error("TRYAGAIN that database is not ready on this node yet");
        }
        const redis_gateway_detail::database_scope in_db(self, d, k);
        resp_command inner;
        inner._argv.assign(cmd._argv.begin() + 2, cmd._argv.end());
        return execute(s, inner);
    }
    // A client's command in the database it selected (task 44). A scope
    // already set (KYTHIRA.INDB, a nested run) stands. A peer's command
    // names key spaces absolutely: without KYTHIRA.INDB it is key space 0's,
    // whatever database this node maps to it after a SWAPDB, since the
    // peer may not have seen that swap yet.
    std::optional<redis_gateway_detail::database_scope> in_db;
    if (redis_gateway_detail::t_database._owner != self && !s._internal &&
        (s._db != 0 || this->database_space(0) != 0)) {
        const auto space = this->database_space(s._db);
        if (space != 0) {
            auto* d = this->space_data(space);
            if (d == nullptr) {
                this->database_sync(true);
                d = this->space_data(space);
            }
            if (d == nullptr) {
                return s._writer.error("TRYAGAIN database " + std::to_string(s._db) +
                                       " is not ready on this node yet");
            }
            in_db.emplace(self, d, space);
        }
    }
    ++_stats._commands;
    const auto upper = resp_to_upper(cmd._argv[0]);
    const redis_gateway_detail::no_touch_scope no_touch(s._no_touch && upper != "TOUCH");
    const auto started = std::chrono::steady_clock::now();
    if (_config._log_commands) {
        // AUTH/HELLO arguments are secrets: never in a trace (Requirement 11.4);
        // nor is anything past KYTHIRA.MIGRATE's first two arguments, where
        // SECRET SET's value and a PASSWORD go (migration Requirement 10.2).
        const std::size_t redact_from = (upper == "AUTH" || upper == "HELLO") ? 1
                                        : upper == "KYTHIRA.MIGRATE"          ? 3
                                                                              : 4;
        std::string args;
        for (std::size_t i = 1; i < cmd._argv.size() && i < 4; ++i) {
            args += i >= redact_from ? " <redacted>" : " " + cmd._argv[i].substr(0, 64);
        }
        _logger.log(log_level::debug, "redis command",
                    {{"source", s._source}, {"command", upper}, {"args", args}});
    }
    auto arity = [&](std::size_t min, std::size_t max) -> std::optional<std::string> {
        if (cmd._argv.size() < min || cmd._argv.size() > max) {
            std::string lower = cmd._argv[0];
            for (auto& c : lower) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            return s._writer.error("ERR wrong number of arguments for '" + lower + "' command");
        }
        return std::nullopt;
    };
    // EXEC's queue, for the monitors, before EXEC empties it.
    std::vector<std::vector<std::string>> exec_queue;
    if (upper == "EXEC" && !s._internal && monitoring()) {
        for (const auto& q : s._queued) {
            exec_queue.push_back(q._argv);
        }
    }
    auto finish = [&](std::string reply) {
        const auto elapsed = std::chrono::steady_clock::now() - started;
        emit_duration("redis.command.latency", upper, elapsed);
        record_command(s, upper, cmd, reply, elapsed);
        if (!s._internal && monitoring()) {
            monitor_feed(s, upper, cmd, reply, exec_queue);
        }
        // CLIENT CACHING covers the next command, or the next transaction
        // (Redis clears it once outside MULTI, after any other command).
        if (s._tracking && !s._in_multi && upper != "CLIENT") {
            std::lock_guard lock(s._tracking->_mu);
            s._tracking->_mode._caching = false;
        }
        return reply;
    };

    // Pre-authentication surface: AUTH, HELLO, QUIT, RESET and nothing else.
    if (upper == "QUIT") {
        s._closing = true;
        return finish(s._writer.simple_string("OK"));
    }
    if (upper == "RESET") {
        // Leaves every subscription, as Redis's RESET does (task 29).
        this->pubsub_forget(s._subscriber);
        monitor_stop(s);
        tracking_forget(s);
        s._in_multi = false;
        s._multi_failed = false;
        s._multi_slot.reset();
        s._queued.clear();
        s._isolation.reset();
        s._identity.reset();
        s._internal = false;
        s._cluster_readonly = false;
        s._cluster_asking = false;
        s._peer_roles.reset();
        s._expires.reset();
        s._writer.set_version(2);
        if (s._link) {
            s._link->_protocol = 2;
        }
        s._client_name.clear();
        s._db = 0;
        s._no_touch = false;
        if (_config._allow_anonymous && _acl.empty()) {
            s._identity = redis_anonymous_identity();
        }
        return finish(s._writer.simple_string("RESET"));
    }
    if (auto refused = this->subscribed_refusal(s, upper, cmd)) {
        return finish(std::move(*refused));
    }
    if (upper == "AUTH") {
        return finish(handle_auth(s, cmd));
    }
    if (upper == "HELLO") {
        auto reply = handle_hello(s, cmd);
        if (s._subscriber) {
            s._subscriber->set_protocol(s._writer.version());
        }
        if (s._link) {
            s._link->_protocol = s._writer.version();
        }
        return finish(std::move(reply));
    }
    if (s._expires && std::chrono::system_clock::now() >= *s._expires) {
        // The credential a verifier accepted has lapsed. The idle timer
        // closes a quiet connection at the deadline; this catches a command
        // that arrives first. The client must reconnect and AUTH afresh.
        ++_stats._credential_expiries;
        audit(s, upper, "credential expired");
        s._identity.reset();
        s._expires.reset();
        s._closing = true;
        return finish(s._writer.error("NOAUTH credential expired"));
    }
    if (!s._identity) {
        return finish(s._writer.error("NOAUTH Authentication required."));
    }

    // A monitor is a replica to Redis: it may not touch the keyspace.
    if (s._monitor && redis_monitor::refused_while_monitoring(upper, find_redis_command(upper))) {
        return finish(s._writer.error("ERR Replica can't interact with the keyspace"));
    }
    if (upper == "MONITOR" && !s._in_multi && !s._internal) {
        if (auto e = arity(1, 1)) {
            return finish(std::move(*e));
        }
        return finish(handle_monitor(s));
    }
    if (upper == "SHUTDOWN" && !s._in_multi && !s._internal) {
        return finish(handle_shutdown(s, cmd));
    }
    if (upper == "FAILOVER" && !s._in_multi && !s._internal) {
        return finish(handle_failover(s, cmd));
    }
    if (upper == "CLIENT") {
        return finish(handle_client(s, cmd));
    }
    if (upper == "CLUSTER" || upper == "READONLY" || upper == "READWRITE" || upper == "ASKING") {
        return finish(handle_cluster(s, upper, cmd));
    }
    if (upper == "KYTHIRA.EVACUATE" && (s._internal || !this->serves_no_clients())) {
        return finish(handle_evacuate(s, cmd));
    }
    if (s._internal) {
        if (auto refused = this->peer_role_refusal(s, upper)) {
            return finish(std::move(*refused));
        }
        if (upper == "KYTHIRA.CALL") {
            return finish(this->handle_call(s, cmd));
        }
        if (upper == "KYTHIRA.MEMBERS") {
            return finish(handle_members(s, cmd));
        }
        // Another gateway's PUBLISH (task 29) reaches every gateway,
        // including one without a front end.
        if (upper == "KYTHIRA.PUBLISH" || upper == "KYTHIRA.SPUBLISH") {
            return finish(this->handle_internal_publish(s, cmd));
        }
        // Another gateway's CLIENT LIST or KILL (task 45).
        if (upper == "KYTHIRA.CLIENTS") {
            return finish(handle_internal_clients(s, cmd));
        }
        // A catalog writer's REFRESH (task 23) reaches every gateway,
        // including one without a front end, which keeps its own copy.
        if (upper == "KYTHIRA.DATA" && cmd._argv.size() >= 2 &&
            resp_to_upper(cmd._argv[1]) == "CATALOG") {
            return finish(this->handle_catalog_data(s, cmd));
        }
        if (this->remote_front_ends()) {
            return finish(s._writer.error("ERR this node runs no front end (KYTHIRA_REDIS_ROLES=" +
                                          _config._layer_roles.to_string() + ")"));
        }
        return finish(this->execute_command(s, upper, cmd));
    }
    if (upper == "KYTHIRA.CALL") {
        return finish(this->handle_call(s, cmd));  // refused: not a peer
    }
    if (this->serves_no_clients() && upper != "PING") {
        // A node without a gateway serves other nodes' calls and the
        // commands they forward, never clients (tasks 16, 17): its listener
        // is only the internal listener.
        return finish(s._writer.error("ERR this node runs no gateway (KYTHIRA_REDIS_ROLES=" +
                                      _config._layer_roles.to_string() +
                                      "); connect to a gateway"));
    }
    if (upper == "KYTHIRA.LAYERS") {
        return finish(handle_layers(s, cmd));
    }
    if (upper == "KYTHIRA.MEMBERS") {
        audit(s, upper, "internal command from a client");
        return finish(s._writer.error("NOPERM KYTHIRA.MEMBERS is internal to the layers"));
    }
    if (upper == "KYTHIRA.PUBLISH" || upper == "KYTHIRA.SPUBLISH") {
        return finish(this->handle_internal_publish(s, cmd));  // refused: not a peer
    }
    if (upper == "KYTHIRA.CLIENTS") {
        return finish(handle_internal_clients(s, cmd));  // refused: not a peer
    }
    // Pub/sub lives at the connection's gateway (task 29, Requirement
    // 31.3), whichever layer runs the front end.
    if (upper == "SUBSCRIBE" || upper == "UNSUBSCRIBE" || upper == "PSUBSCRIBE" ||
        upper == "PUNSUBSCRIBE" || upper == "PUBLISH" || upper == "PUBSUB" ||
        upper == "SSUBSCRIBE" || upper == "SUNSUBSCRIBE" || upper == "SPUBLISH") {
        return finish(this->handle_pubsub(s, upper, cmd));
    }
    std::optional<redis_member_export_hold> hold;
    if (auto moved = cluster_redirect(s, upper, cmd, hold)) {
        return finish(std::move(*moved));
    }
    // A keyed command a cluster client sends to the member served here
    // gets Kythira's retry error as `-CLUSTERDOWN`, which cluster clients
    // retry (redis_member_client_reply says why).
    const bool member_client = !s._internal && !s._in_multi && member_keyed(upper, cmd);
    auto served = [&](std::string reply) {
        return finish(member_client ? redis_member_client_reply(std::move(reply))
                                    : std::move(reply));
    };
    // A command on keys of a slot being exported holds them until it has
    // run, so the export moves none of them under it.
    struct release_hold {
        redis_gateway* _g;
        std::optional<redis_member_export_hold>& _hold;
        release_hold(redis_gateway* g, std::optional<redis_member_export_hold>& h)
            : _g(g), _hold(h) {}
        release_hold(const release_hold&) = delete;
        release_hold& operator=(const release_hold&) = delete;
        release_hold(release_hold&&) = delete;
        release_hold& operator=(release_hold&&) = delete;
        ~release_hold() {
            if (_hold) {
                _g->member_export_release(*_hold);
            }
        }
    } const released{this, hold};
    if (this->remote_front_ends()) {
        // A blocking command parks here, at the connection's gateway, and
        // tries at the front end until it is served (task 24b); inside
        // MULTI it is queued at the front end like any command.
        if (const auto* info = find_redis_command(upper);
            info != nullptr && !s._in_multi &&
            redis_blocking::is_blocking(static_cast<redis_command_id>(info->id))) {
            return served(this->handle_blocking(s, static_cast<redis_command_id>(info->id), cmd));
        }
        return served(call_front_end(s, upper, cmd));
    }
    // A client's command runs on one serving host from start to end
    // (task 33): a keyspace switch waits for it. KYTHIRA.KEYSPACE itself
    // switches hosts, so it holds nothing.
    std::shared_lock<std::shared_timed_mutex> serving;
    if (!s._internal && upper != "KYTHIRA.KEYSPACE" && this->_other_data) {
        // A front end without data is not among the catalog's peers, so no
        // write waits for it to switch: it checks its copy (at most the
        // catalog's maximum age old) before each command instead. The data
        // nodes refuse what it sends to a keyspace it should have left.
        if (this->_data.remote() != nullptr) {
            this->keyspace_sync(false);
        }
        serving = std::shared_lock(this->_serving_mu);
    }
    if (auto refused = this->promote_keys(s, upper, cmd)) {
        return served(std::move(*refused));
    }
    if (s._tracking && !s._internal) {
        // Client-side caching (task 46): the read's keys are registered
        // with their leaders before it runs, and held for the connection
        // after. A key no leader took, or one invalidated while the read
        // ran (the read may have seen the value before or after the
        // write), is dropped at once, after the reply.
        std::vector<std::string> failed;
        std::uint64_t started = 0;
        auto keys = tracking_before(s, upper, cmd, failed, started);
        std::string reply;
        auto settle = [&] {
            std::lock_guard lock(s._tracking->_mu);
            s._tracking->_busy = false;
            return std::exchange(s._tracking->_pending, {});
        };
        {
            std::lock_guard lock(s._tracking->_mu);
            s._tracking->_busy = true;
        }
        try {
            reply = this->execute_command(s, upper, cmd);
        } catch (...) {
            (void)settle();
            tracking_after(s, keys, failed, started);
            throw;
        }
        if (auto own = settle(); !own.empty()) {
            // A parked command has no reply yet: its invalidations go now.
            if (reply.empty() && s._link) {
                (void)s._link->_push(std::move(own));
            } else {
                reply += own;
            }
        }
        if (tracking_after(s, keys, failed, started)) {
            const auto m = s._tracking->mode();
            for (auto& k : failed) {
                const std::vector<std::string> one{std::move(k)};
                if (m._redirect == 0 && s._writer.version() >= 3) {
                    reply += redis_tracking::push(&one);
                } else {
                    tracking_send(*s._tracking, &one);
                }
            }
        }
        return served(std::move(reply));
    }
    return served(this->execute_command(s, upper, cmd));
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::admit_auth(session& s) -> std::optional<std::string> {
    // Admission is decided, and the attempt charged, before the KDF runs.
    switch (_auth_limiter.begin(s._rate_key)) {
        case redis_auth_limiter::verdict::allowed:
            return std::nullopt;
        case redis_auth_limiter::verdict::rate_limited:
            ++_stats._auth_failures;
            emit("redis.auth.failures", "AUTH");
            audit(s, "AUTH", "rate limited");
            return s._writer.error(
                "ERR too many authentication failures from this address, retry later");
        case redis_auth_limiter::verdict::busy:
            break;
    }
    ++_stats._auth_busy;
    emit("redis.auth.busy", "AUTH");
    audit(s, "AUTH", "too many concurrent attempts");
    return s._writer.error("ERR too many concurrent authentication attempts, retry later");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_auth(session& s, const resp_command& cmd)
    -> std::string {
    if (cmd._argv.size() != 2 && cmd._argv.size() != 3) {
        return s._writer.error("ERR wrong number of arguments for 'auth' command");
    }
    // `AUTH password` is the pre-ACL form; it authenticates the `default` user.
    std::string user = cmd._argv.size() == 3 ? cmd._argv[1] : "default";
    const auto& secret = cmd._argv.back();
    if (_config._credential_verifier && _config._credential_verifier_users &&
        _config._credential_verifier_users(user)) {
        return auth_with_verifier(s, user, secret);
    }
    if (auto refused = admit_auth(s)) {
        return std::move(*refused);
    }
    std::optional<redis_identity> id;
    try {
        id = _acl.authenticate(user, secret);
    } catch (...) {
        _auth_limiter.finish(s._rate_key, false);
        throw;
    }
    _auth_limiter.finish(s._rate_key, id.has_value());
    if (!id) {
        ++_stats._auth_failures;
        emit("redis.auth.failures", "AUTH");
        audit(s, "AUTH", "rejected user '" + user + "'");
        // Identical for unknown user and wrong password (Requirement 10.4).
        return s._writer.error("WRONGPASS invalid username-password pair or user is disabled.");
    }
    if (id->_user == _config._internal_user) {
        if (auto refused = internal_auth_refusal(s)) {
            return std::move(*refused);
        }
        // A layer identity already says which roles the caller has; the
        // secret alone implies `data`, so it can never make an
        // authenticated call (design "Internal protocol") unless the node
        // runs insecure plaintext, where it stands in for every role.
        if (!s._peer_roles) {
            s._peer_roles = _config._insecure_plaintext ? k_redis_all_roles
                                                        : layers::role_set{layers::role::data};
        }
    }
    s._identity = std::move(id);
    s._acl_generation = this->_acl_generation.load();
    s._internal = s._identity->_user == _config._internal_user;
    s._expires.reset();
    audit(s, "AUTH", "accepted");
    return s._writer.simple_string("OK");
}

/// The credential verifier's half of AUTH (design "Authentication seam").
/// It runs on the worker that executes the connection's commands, never on
/// the I/O strand, so a verifier that answers slowly holds this connection
/// (and one auth slot) and nothing else. Admission, the failure budget and
/// the reply to a refused credential are the password path's.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::auth_with_verifier(session& s, const std::string& user,
                                                              const std::string& credential)
    -> std::string {
    const auto wrongpass = [&](const std::string& why) {
        ++_stats._auth_failures;
        emit("redis.auth.failures", "AUTH");
        audit(s, "AUTH", "rejected user '" + user + "': " + why);
        return s._writer.error("WRONGPASS invalid username-password pair or user is disabled.");
    };
    if (auto refused = admit_auth(s)) {
        return std::move(*refused);
    }
    // The ACL still decides who the user is and what it may do. The internal
    // user is never vouched for from outside: forwarded links authenticate
    // with its secret (IAM Requirement 13.7).
    auto id = _acl.identity_of(user);
    if (!id || user == _config._internal_user) {
        _auth_limiter.finish(s._rate_key, false);
        return wrongpass("not an enabled ACL user");
    }
    credential_result result;
    try {
        auto f = _config._credential_verifier(
            credential_request{"redis", user, credential, s._rate_key});
        if (!f.wait(_config._command_timeout)) {
            // The verifier's delay, not the client's guess: refund it.
            _auth_limiter.finish(s._rate_key, true);
            audit(s, "AUTH", "credential verifier timed out");
            return s._writer.error("ERR authentication timed out, retry later");
        }
        result = std::move(f).get();
    } catch (...) {
        _auth_limiter.finish(s._rate_key, false);
        throw;
    }
    if (const auto* denied = std::get_if<credential_denied>(&result)) {
        // An `auth=both` user may still be sending its password: try it in
        // the same admission slot, after the cheap verifier said no.
        if (_acl.auth_mode_of(user) == redis_auth_mode::both) {
            std::optional<redis_identity> by_password;
            try {
                by_password = _acl.authenticate(user, credential);
            } catch (...) {
                _auth_limiter.finish(s._rate_key, false);
                throw;
            }
            if (by_password) {
                _auth_limiter.finish(s._rate_key, true);
                s._identity = std::move(by_password);
                s._internal = false;
                s._expires.reset();
                audit(s, "AUTH", "accepted by password");
                return s._writer.simple_string("OK");
            }
        }
        _auth_limiter.finish(s._rate_key, false);
        return wrongpass(denied->reason);
    }
    auto& accepted = std::get<credential_accepted>(result);
    if (accepted.expires <= std::chrono::system_clock::now()) {
        _auth_limiter.finish(s._rate_key, false);
        return wrongpass("credential already expired");
    }
    _auth_limiter.finish(s._rate_key, true);
    s._identity = std::move(id);
    s._internal = false;
    s._expires = accepted.expires;
    audit(s, "AUTH", "accepted by credential verifier as '" + accepted.principal + "'");
    return s._writer.simple_string("OK");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_hello(session& s, const resp_command& cmd)
    -> std::string {
    // HELLO [protover [AUTH username password] [SETNAME clientname]]
    int version = s._writer.version();
    std::size_t i = 1;
    if (cmd._argv.size() > 1) {
        const auto& v = cmd._argv[1];
        if (v == "2") {
            version = 2;
        } else if (v == "3") {
            version = 3;
        } else {
            return s._writer.error("NOPROTO unsupported protocol version");
        }
        i = 2;
    }
    std::optional<std::pair<std::string, std::string>> auth;
    std::optional<std::string> setname;
    while (i < cmd._argv.size()) {
        auto opt = resp_to_upper(cmd._argv[i]);
        if (opt == "AUTH" && i + 2 < cmd._argv.size()) {
            auth = std::make_pair(cmd._argv[i + 1], cmd._argv[i + 2]);
            i += 3;
        } else if (opt == "SETNAME" && i + 1 < cmd._argv.size()) {
            setname = cmd._argv[i + 1];
            i += 2;
        } else {
            return s._writer.error("ERR Syntax error in HELLO option '" + cmd._argv[i] + "'");
        }
    }
    if (auth) {
        resp_command a;
        a._argv = {"AUTH", auth->first, auth->second};
        auto reply = handle_auth(s, a);
        if (reply.rfind('-', 0) == 0) {
            return reply;
        }
    }
    if (!s._identity) {
        return s._writer.error("NOAUTH Authentication required.");
    }
    if (setname) {
        s._client_name = *setname;
    }
    s._writer.set_version(version);
    resp_writer& w = s._writer;
    return w.map({{"server", w.bulk("kythira")},
                  {"version", w.bulk(_config._redis_compat_version)},
                  {"kythira_version", w.bulk(_config._kythira_version)},
                  {"proto", w.integer(version)},
                  {"id", w.integer(0)},
                  {"mode", w.bulk(server_mode())},
                  {"role", w.bulk("master")},
                  {"modules", w.array({})}});
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::next_client_id() -> std::uint64_t {
    std::uint64_t node = 0;
    const auto self = this->data().self();
    if constexpr (std::is_integral_v<std::remove_cvref_t<decltype(self)>>) {
        node = static_cast<std::uint64_t>(self);
    } else {
        node = std::hash<std::remove_cvref_t<decltype(self)>>{}(self);
    }
    return ((_next_client_id.fetch_add(1) + 1) << 12U) | (node & 0xFFFU);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::client_records()
    -> std::vector<std::pair<redis_client_info::record, std::shared_ptr<connection>>> {
    std::vector<std::shared_ptr<connection>> live;
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        live.reserve(_connections.size());
        for (auto& [ptr, weak] : _connections) {
            if (auto c = weak.lock()) {
                live.push_back(std::move(c));
            }
        }
    }
    std::vector<std::pair<redis_client_info::record, std::shared_ptr<connection>>> out;
    out.reserve(live.size());
    for (auto& c : live) {
        out.emplace_back(c->client_record(), std::move(c));
    }
    std::sort(out.begin(), out.end(),
              [](const auto& a, const auto& b) { return a.first._id < b.first._id; });
    return out;
}

/// The lines of `CLIENT LIST`: this gateway's connections, then (when
/// `everywhere`) every other gateway's, asked with `KYTHIRA.CLIENTS LIST`.
/// A gateway that does not answer in time is left out, as a node that is
/// down has no clients to list.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::client_list_text(
    const session& s, std::optional<redis_client_info::client_type> type,
    const std::optional<std::vector<std::uint64_t>>& ids, bool everywhere) -> std::string {
    (void)s;
    std::string out;
    for (const auto& [r, c] : client_records()) {
        if (type && r.type() != *type) {
            continue;
        }
        if (ids && std::find(ids->begin(), ids->end(), r._id) == ids->end()) {
            continue;
        }
        out += redis_client_info::line(r);
        out += '\n';
    }
    if (!everywhere || !this->can_call_peers()) {
        return out;
    }
    std::vector<std::string> argv{"KYTHIRA.CLIENTS", "LIST"};
    if (type) {
        constexpr std::string_view names[] = {"normal", "replica", "pubsub", "master"};
        argv.insert(argv.end(), {"TYPE", std::string(names[static_cast<std::size_t>(*type)])});
    }
    if (ids) {
        argv.emplace_back("ID");
        for (const auto id : *ids) {
            argv.push_back(std::to_string(id));
        }
    }
    for (const auto& peer : this->pubsub_peers()) {
        const auto r = this->exchange(argv, peer, std::chrono::milliseconds{500});
        if (r._kind != front_end::exchange_result::kind::answered) {
            continue;
        }
        auto tree = parse_resp2_reply(r._reply);
        if (tree && tree->_kind == redis_reply_kind::bulk) {
            out += tree->_text;
        }
    }
    return out;
}

/// `CLIENT KILL`: closes the matching connections here and, when
/// `everywhere`, on every other gateway; answers how many went.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::client_kill(const session& s,
                                                       const redis_client_info::kill_filter& f,
                                                       bool everywhere) -> std::size_t {
    std::size_t killed = 0;
    for (const auto& [r, c] : client_records()) {
        const bool self = c->is_session(&s);
        if (!f.matches(r, self)) {
            continue;
        }
        ++killed;
        if (!self) {
            c->close();
        }
    }
    if (!everywhere || !this->can_call_peers()) {
        return killed;
    }
    std::vector<std::string> argv{"KYTHIRA.CLIENTS", "KILL"};
    for (auto& a : f.args()) {
        argv.push_back(std::move(a));
    }
    for (const auto& peer : this->pubsub_peers()) {
        const auto r = this->exchange(argv, peer, std::chrono::milliseconds{500});
        if (r._kind != front_end::exchange_result::kind::answered) {
            continue;
        }
        auto tree = parse_resp2_reply(r._reply);
        if (tree && tree->_kind == redis_reply_kind::integer && tree->_integer > 0) {
            killed += static_cast<std::size_t>(tree->_integer);
        }
    }
    return killed;
}

/// `KYTHIRA.CLIENTS LIST [TYPE t] [ID id ...]` and `KYTHIRA.CLIENTS KILL
/// <option> <value> ...`: another gateway's `CLIENT LIST` and `KILL`, run
/// on this gateway's connections only.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_internal_clients(session& s,
                                                                   const resp_command& cmd)
    -> std::string {
    if (!s._internal) {
        audit(s, "KYTHIRA.CLIENTS", "internal command from a client");
        return s._writer.error("NOPERM KYTHIRA.CLIENTS is internal to the gateways");
    }
    const auto& a = cmd._argv;
    const auto sub = a.size() >= 2 ? resp_to_upper(a[1]) : std::string{};
    if (sub == "LIST") {
        std::optional<redis_client_info::client_type> type;
        std::optional<std::vector<std::uint64_t>> ids;
        for (std::size_t i = 2; i < a.size(); ++i) {
            const auto opt = resp_to_upper(a[i]);
            if (opt == "TYPE" && i + 1 < a.size()) {
                type = redis_client_info::parse_type(a[++i]);
            } else if (opt == "ID") {
                ids.emplace();
                for (++i; i < a.size(); ++i) {
                    ids->push_back(std::strtoull(a[i].c_str(), nullptr, 10));
                }
            }
        }
        return s._writer.bulk(client_list_text(s, type, ids, false));
    }
    if (sub == "KILL") {
        const std::vector<std::string> opts(a.begin() + 2, a.end());
        auto f = redis_client_info::parse_kill(opts, [](const std::string&) { return true; });
        if (f.index() == 1) {
            return s._writer.error("ERR " + std::get<1>(f));
        }
        return s._writer.integer(static_cast<std::int64_t>(client_kill(s, std::get<0>(f), false)));
    }
    if (sub == "INVALIDATE" && a.size() >= 3) {
        // A leader's invalidation for this gateway's tracking connections.
        if (resp_to_upper(a[2]) == "FLUSH") {
            tracking_deliver(nullptr, 0);
        } else {
            const std::vector<std::string> keys(a.begin() + 3, a.end());
            tracking_deliver(&keys, 0);
        }
        return s._writer.simple_string("OK");
    }
    if (sub == "SNAPSHOT" && a.size() == 2) {
        // Another gateway's SAVE, BGSAVE or BGREWRITEAOF (task 48).
        return this->snapshot_local_groups() ? s._writer.simple_string("OK")
                                             : s._writer.error("ERR snapshot failed");
    }
    if (sub == "LASTSAVE" && a.size() == 2) {
        // Another gateway's LASTSAVE: ms, or -1 when this node holds no
        // replica.
        return s._writer.integer(this->local_last_snapshot_ms().value_or(-1));
    }
    if (sub == "MONITOR" && a.size() == 3) {
        // The caller's monitors' lines since its last call; the call keeps
        // its backlog here for the backlog's lease.
        std::vector<std::string> lines;
        for (auto& l : _monitor_backlog.take(a[2], std::size_t{1} << 20U)) {
            lines.push_back(s._writer.bulk(l));
        }
        return s._writer.array(lines);
    }
    return s._writer.error("ERR unknown subcommand for 'kythira.clients'");
}

/// `MONITOR`, as Redis 7.4 answers it: `+OK` (written here, ahead of any
/// line), then a line for every
/// command any gateway runs; a second `MONITOR` answers nothing; inside
/// `MULTI` it is queued and refused by `EXEC` (the front end answers it).
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_monitor(session& s) -> std::string {
    if (auto e = authorize(s, "MONITOR", {})) {
        return *e;
    }
    if (s._monitor) {
        return {};
    }
    std::shared_ptr<connection> mine;
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        for (auto& [ptr, weak] : _connections) {
            if (auto c = weak.lock(); c && c->is_session(&s)) {
                mine = std::move(c);
                break;
            }
        }
    }
    if (!mine) {
        return s._writer.error("ERR MONITOR needs a connection");
    }
    s._monitor = true;
    std::unique_lock lock(_monitor_mu);
    if (!_monitor_thread.joinable() && !_monitor_stopping && this->can_call_peers()) {
        std::random_device rd;
        std::ostringstream o;
        o << std::hex << ((std::uint64_t{rd()} << 32U) | rd());
        _monitor_token = o.str();
        _monitor_thread = std::thread([this] { monitor_loop(); });
    }
    std::erase_if(_monitors, [](const auto& w) { return w.expired(); });
    if (_monitors.empty() && _monitor_thread.joinable()) {
        // The other gateways keep lines for this one from its first
        // collection: wait for one before answering, so the commands they
        // run once MONITOR has answered are all shown.
        ++_monitor_joining;
        const auto seen = _monitor_rounds;
        _monitor_cv.notify_all();
        _monitor_cv.wait_for(lock, std::chrono::seconds{5},
                             [&] { return _monitor_rounds != seen || _monitor_stopping; });
        --_monitor_joining;
    }
    // The +OK goes out before the first line: once the connection is in
    // the list, lines reach it from other threads.
    if (!s._reply_off && !s._reply_skip) {
        mine->push(s._writer.simple_string("OK"));
    }
    _monitors.push_back(mine);
    _monitor_count.store(_monitors.size());
    lock.unlock();
    audit(s, "MONITOR", "started");
    return {};
}

/// `SHUTDOWN [NOSAVE|SAVE] [NOW] [FORCE] [ABORT]`, parsed as Redis 7.4
/// parses it. Every write is in the Raft log before its reply, so SAVE and
/// NOSAVE change nothing and there is nothing to abort: the node stops as
/// its stop signal stops it (it drains its connections, then stops), and
/// the connection closes without a reply, as Redis's does.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_shutdown(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "SHUTDOWN", {})) {
        return *e;
    }
    bool save = false;
    bool nosave = false;
    bool other = false;
    bool abort = false;
    for (std::size_t i = 1; i < cmd._argv.size(); ++i) {
        const auto opt = resp_to_upper(cmd._argv[i]);
        if (opt == "NOSAVE") {
            nosave = true;
        } else if (opt == "SAVE") {
            save = true;
        } else if (opt == "NOW" || opt == "FORCE") {
            other = true;
        } else if (opt == "ABORT") {
            abort = true;
        } else {
            return s._writer.error("ERR syntax error");
        }
    }
    if ((abort && (save || nosave || other)) || (save && nosave)) {
        return s._writer.error("ERR syntax error");
    }
    if (abort) {
        return s._writer.error("ERR No shutdown in progress.");
    }
    if (!_config._shutdown) {
        _logger.log(log_level::warning,
                    "redis gateway: SHUTDOWN refused: the process this gateway runs in stops it",
                    {{"source", s._source}});
        return s._writer.error("ERR Errors trying to SHUTDOWN. Check logs.");
    }
    audit(s, "SHUTDOWN", "stopping this node");
    _logger.log(log_level::warning, "redis gateway: SHUTDOWN: stopping this node",
                {{"source", s._source}});
    _config._shutdown();
    s._closing = true;
    return {};
}

/// `FAILOVER [TO host port [FORCE]] [ABORT] [TIMEOUT ms]`, parsed as Redis
/// 7.4 parses it. Each group this node leads hands its leadership to
/// another voter (the one at `TO`'s address where it is a voter), within
/// the timeout (5 seconds by default); it answers once all have moved.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_failover(session& s, const resp_command& cmd)
    -> std::string {
    if (auto e = authorize(s, "FAILOVER", {})) {
        return *e;
    }
    const auto& a = cmd._argv;
    if (a.size() == 2 && resp_to_upper(a[1]) == "ABORT") {
        return s._writer.error("ERR No failover in progress.");
    }
    long long timeout_ms = 0;
    std::optional<std::string> target;
    bool force = false;
    for (std::size_t j = 1; j < a.size(); ++j) {
        const auto opt = resp_to_upper(a[j]);
        if (opt == "TIMEOUT" && j + 1 < a.size() && timeout_ms == 0) {
            char* end = nullptr;
            errno = 0;
            const auto v = std::strtoll(a[j + 1].c_str(), &end, 10);
            if (a[j + 1].empty() || *end != '\0' || errno != 0) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            if (v <= 0) {
                return s._writer.error("ERR FAILOVER timeout must be greater than 0");
            }
            timeout_ms = v;
            ++j;
        } else if (opt == "TO" && j + 2 < a.size() && !target) {
            char* end = nullptr;
            errno = 0;
            (void)std::strtol(a[j + 2].c_str(), &end, 10);
            if (a[j + 2].empty() || *end != '\0' || errno != 0) {
                return s._writer.error("ERR value is not an integer or out of range");
            }
            target = a[j + 1] + ":" + a[j + 2];
            j += 2;
        } else if (opt == "FORCE" && !force) {
            force = true;
        } else {
            return s._writer.error("ERR syntax error");
        }
    }
    if constexpr (!requires(Host& h, const group_id_type& g, const node_id_type& n) {
                      h.transfer_leadership(g, n, std::chrono::milliseconds{1});
                  }) {
        return s._writer.error("ERR FAILOVER is not built in on this node");
    } else {
        if (this->_data.remote() != nullptr) {
            return s._writer.error("ERR FAILOVER is not valid on a node that holds no data.");
        }
        if (force && (timeout_ms == 0 || !target)) {
            return s._writer.error(
                "ERR FAILOVER with force option requires both a timeout and target HOST and IP.");
        }
        auto& d = this->data();
        // What this node leads, and who else votes in each.
        std::vector<std::pair<group_id_type, std::vector<node_id_type>>> led;
        std::set<node_id_type> voters;
        for (const auto& r : d.all_routes()) {
            auto* node = d.local_replica(r.group_id());
            if (node == nullptr || !node->is_leader()) {
                continue;
            }
            std::vector<node_id_type> others;
            for (const auto& v : node->current_membership().voters) {
                if (v != d.self()) {
                    others.push_back(v);
                    voters.insert(v);
                }
            }
            led.emplace_back(r.group_id(), std::move(others));
        }
        std::optional<node_id_type> to;
        if (target) {
            for (const auto& v : voters) {
                if (this->forward_endpoint(v) == *target) {
                    to = v;
                }
            }
            if (!to) {
                return s._writer.error("ERR FAILOVER target HOST and PORT is not a replica.");
            }
        }
        if (!led.empty() && voters.empty()) {
            return s._writer.error("ERR FAILOVER requires connected replicas.");
        }
        audit(s, "FAILOVER", std::to_string(led.size()) + " groups");
        const auto budget = std::chrono::milliseconds{timeout_ms == 0 ? 5000 : timeout_ms};
        const auto deadline = std::chrono::steady_clock::now() + budget;
        std::size_t moved = 0;
        std::size_t turn = 0;
        for (const auto& [g, others] : led) {
            if (others.empty()) {
                continue;
            }
            // The named replica where it votes, else the voters in turn, so
            // the groups do not all land on one node.
            const auto next = to && std::ranges::find(others, *to) != others.end()
                                  ? *to
                                  : others[turn++ % others.size()];
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (left.count() <= 0) {
                break;
            }
            try {
                auto f = d.host().transfer_leadership(g, next, left);
                if (f.wait(left)) {
                    std::ignore = std::move(f).get();
                    ++moved;
                }
            } catch (const std::exception& e) {
                _logger.log(log_level::warning, "redis gateway: FAILOVER: a group kept its leader",
                            {{"group", std::to_string(g)}, {"error", e.what()}});
            }
        }
        if (moved != led.size()) {
            return s._writer.error("ERR FAILOVER moved the leadership of " + std::to_string(moved) +
                                   " of the " + std::to_string(led.size()) +
                                   " groups this node leads; see the log");
        }
        return s._writer.simple_string("OK");
    }
}

/// `RESET` ends monitoring, as Redis's does; a closed connection leaves
/// the list when the next line finds it gone.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::monitor_stop(session& s) -> void {
    if (!std::exchange(s._monitor, false)) {
        return;
    }
    std::lock_guard lock(_monitor_mu);
    std::erase_if(_monitors, [&](const auto& w) {
        auto c = w.lock();
        return !c || c->is_session(&s);
    });
    _monitor_count.store(_monitors.size());
}

/// One command's lines, after it ran: none for a command Redis rejects
/// before running it (unknown, arity, authentication, permission, a
/// context that forbids it, a redirect) or one `MULTI` queued; `EXEC`'s
/// queued commands first, when it ran them, as Redis runs them inside it.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::monitor_feed(
    session& s, std::string_view upper, const resp_command& cmd, const std::string& reply,
    const std::vector<std::vector<std::string>>& exec) -> void {
    constexpr std::string_view k_rejections[] = {"-NOAUTH",
                                                 "-NOPERM",
                                                 "-ERR wrong number of arguments",
                                                 "-ERR unknown command",
                                                 "-ERR unknown subcommand",
                                                 "-ERR Replica can't interact",
                                                 "-ERR Can't execute '",
                                                 "-MOVED",
                                                 "-ASK ",
                                                 "-CROSSSLOT",
                                                 "-CLUSTERDOWN",
                                                 "-TRYAGAIN",
                                                 "-LOADING",
                                                 "-BUSY",
                                                 "-OOM",
                                                 "-READONLY",
                                                 "-NOREPLICAS",
                                                 "-MISCONF"};
    for (const auto r : k_rejections) {
        if (reply.starts_with(r)) {
            return;
        }
    }
    if (s._in_multi && reply == "+QUEUED\r\n") {
        return;
    }
    const auto now = std::chrono::system_clock::now();
    constexpr int k_db = 0;
    if (upper == "EXEC" && reply.starts_with('*') && reply != "*-1\r\n") {
        for (const auto& argv : exec) {
            const auto q = resp_to_upper(argv[0]);
            if (redis_monitor::shown(q, argv, find_redis_command(q))) {
                monitor_deliver(redis_monitor::line(now, k_db, s._source, q, argv), &s);
            }
        }
    }
    if (redis_monitor::shown(upper, cmd._argv, find_redis_command(upper))) {
        monitor_deliver(redis_monitor::line(now, k_db, s._source, upper, cmd._argv), &s);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::monitor_deliver(const std::string& line, session* own)
    -> void {
    if (_monitor_backlog.any()) {
        _monitor_backlog.put(line);
    }
    if (_monitor_count.load(std::memory_order_relaxed) == 0) {
        return;
    }
    std::vector<std::shared_ptr<connection>> to;
    {
        std::lock_guard lock(_monitor_mu);
        for (const auto& w : _monitors) {
            if (auto c = w.lock()) {
                to.push_back(std::move(c));
            }
        }
        if (to.size() != _monitors.size()) {
            std::erase_if(_monitors, [](const auto& w) { return w.expired(); });
            _monitor_count.store(_monitors.size());
        }
    }
    for (const auto& c : to) {
        if (own != nullptr && c->is_session(own)) {
            // Written after the command's own reply (the connection's
            // worker is running this command, so only it touches this).
            own->_monitor_echo += line;
        } else {
            c->push(line);
        }
    }
}

/// The monitor thread: while this gateway has monitors, collects every
/// other gateway's lines about ten times a second and hands them to them,
/// in time order within a round. A gateway that does not answer is left
/// alone for a few seconds, so one that is down does not slow the rest.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::monitor_loop() -> void {
    constexpr std::chrono::milliseconds k_round{100};
    constexpr std::chrono::milliseconds k_budget{500};
    constexpr std::chrono::seconds k_rest{3};
    std::map<std::string, std::chrono::steady_clock::time_point> resting;
    for (;;) {
        std::string token;
        {
            std::unique_lock lock(_monitor_mu);
            _monitor_cv.wait_for(lock, k_round, [&] { return _monitor_stopping; });
            if (_monitor_stopping) {
                return;
            }
            if (_monitor_count.load() == 0 && _monitor_joining == 0) {
                continue;
            }
            token = _monitor_token;
        }
        std::vector<std::string> lines;
        const auto now = std::chrono::steady_clock::now();
        for (const auto& peer : this->pubsub_peers()) {
            if (auto it = resting.find(peer); it != resting.end()) {
                if (now < it->second) {
                    continue;
                }
                resting.erase(it);
            }
            const auto r = this->exchange({"KYTHIRA.CLIENTS", "MONITOR", token}, peer, k_budget);
            if (r._kind != front_end::exchange_result::kind::answered) {
                resting[peer] = now + k_rest;
                continue;
            }
            auto tree = parse_resp2_reply(r._reply);
            if (!tree || tree->_kind != redis_reply_kind::array) {
                continue;
            }
            for (auto& e : tree->_elements) {
                if (e._kind == redis_reply_kind::bulk) {
                    lines.push_back(std::move(e._text));
                }
            }
        }
        {
            std::lock_guard lock(_monitor_mu);
            ++_monitor_rounds;
        }
        _monitor_cv.notify_all();
        if (lines.empty()) {
            continue;
        }
        std::stable_sort(lines.begin(), lines.end(), [](const auto& x, const auto& y) {
            return redis_monitor::line_time(x) < redis_monitor::line_time(y);
        });
        std::vector<std::shared_ptr<connection>> to;
        {
            std::lock_guard lock(_monitor_mu);
            for (const auto& w : _monitors) {
                if (auto c = w.lock()) {
                    to.push_back(std::move(c));
                }
            }
        }
        std::string joined;
        for (const auto& l : lines) {
            joined += l;
        }
        for (const auto& c : to) {
            c->push(joined);
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::client_unblock(std::uint64_t id, bool error) -> bool {
    std::shared_ptr<typename front_end::blocked_client> client;
    {
        std::lock_guard lock(this->_block_mu);
        for (const auto wid : this->_waiters.ids()) {
            auto* w = this->_waiters.find(wid);
            if (w != nullptr && !w->_payload->_gone.load() && w->_payload->_session != nullptr &&
                w->_payload->_session->_client_id == id) {
                client = *this->_waiters.remove(wid);
                this->_block_retry.erase(wid);
                break;
            }
        }
    }
    if (!client) {
        return false;
    }
    --_stats._blocked_clients;
    auto& w = client->_session->_writer;
    auto reply = error ? w.error("UNBLOCKED client unblocked via CLIENT UNBLOCK")
                       : (client->_request._null_array ? w.null_array() : w.null());
    if (auto resume = std::move(client->_resume)) {
        resume(std::move(reply));
    }
    return true;
}

/// `CLIENT` (Requirement 45.2), as Redis 7.4 parses and answers it.
/// `LIST` and `KILL` span every gateway; `PAUSE` is cluster-wide through
/// the catalog; `TRACKING`, `CACHING`, `GETREDIR` and `TRACKINGINFO`
/// are client-side caching's (task 46, `handle_tracking`).
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_client(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    if (a.size() < 2) {
        if (auto e = authorize(s, "CLIENT", {})) {
            return *e;
        }
        return s._writer.error("ERR wrong number of arguments for 'client' command");
    }
    auto sub = resp_to_upper(a[1]);
    std::string lower = sub;
    for (auto& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    // Each subcommand's arity, checked before ACL as Redis does.
    struct shape {
        std::string_view name;
        int arity;  // Redis's: negative is a minimum
    };
    static constexpr shape k_shapes[] = {
        {"CACHING", 3},      {"GETNAME", 2},  {"GETREDIR", 2}, {"HELP", 2},     {"ID", 2},
        {"INFO", 2},         {"KILL", -3},    {"LIST", -2},    {"NO-EVICT", 3}, {"NO-TOUCH", 3},
        {"PAUSE", -3},       {"REPLY", 3},    {"SETINFO", 4},  {"SETNAME", 3},  {"TRACKING", -3},
        {"TRACKINGINFO", 2}, {"UNBLOCK", -3}, {"UNPAUSE", 2},
    };
    const auto* shp = std::find_if(std::begin(k_shapes), std::end(k_shapes),
                                   [&](const shape& x) { return x.name == sub; });
    if (shp == std::end(k_shapes)) {
        return s._writer.error("ERR unknown subcommand '" + a[1] + "'. Try CLIENT HELP.");
    }
    const auto n = static_cast<int>(a.size());
    if ((shp->arity > 0 && n != shp->arity) || (shp->arity < 0 && n < -shp->arity)) {
        return s._writer.error("ERR wrong number of arguments for 'client|" + lower + "' command");
    }
    // The subcommand's categories: CLIENT LIST and KILL are @admin.
    if (auto e = authorize(s, "CLIENT|" + sub, {})) {
        return *e;
    }
    const auto syntax = [&] { return s._writer.error("ERR syntax error"); };
    const auto on_off = [&](bool& flag) {
        const auto v = resp_to_upper(a[2]);
        if (v != "ON" && v != "OFF") {
            return syntax();
        }
        flag = v == "ON";
        return s._writer.simple_string("OK");
    };
    if (sub == "SETINFO") {
        auto attr = resp_to_upper(a[2]);
        if (attr != "LIB-NAME" && attr != "LIB-VER") {
            return s._writer.error("ERR Unrecognized option '" + a[2] + "'");
        }
        if (!redis_client_info::valid_name(a[3])) {
            return s._writer.error("ERR " + a[2] +
                                   " cannot contain spaces, newlines or special characters.");
        }
        (attr == "LIB-NAME" ? s._lib_name : s._lib_version) = a[3];
        return s._writer.simple_string("OK");
    }
    if (sub == "SETNAME") {
        if (!redis_client_info::valid_name(a[2])) {
            return s._writer.error(
                "ERR Client names cannot contain spaces, newlines or special characters.");
        }
        s._client_name = a[2];
        return s._writer.simple_string("OK");
    }
    if (sub == "GETNAME") {
        return s._client_name.empty() ? s._writer.null() : s._writer.bulk(s._client_name);
    }
    if (sub == "ID") {
        return s._writer.integer(static_cast<std::int64_t>(s._client_id));
    }
    if (sub == "PAUSE" || sub == "UNPAUSE") {
        // Cluster-wide (redis-migration-tooling task 11c): a catalog
        // record every gateway honours, so it holds clients everywhere.
        return this->client_pause(s, cmd, sub == "PAUSE");
    }
    if (sub == "INFO") {
        for (const auto& [r, c] : client_records()) {
            if (c->is_session(&s)) {
                return s._writer.verbatim(redis_client_info::line(r) + "\n");
            }
        }
        // A session without a connection (a forwarded call): its own
        // fields, as far as it has them.
        redis_client_info::record r;
        r._id = s._client_id;
        r._addr = s._source;
        r._name = s._client_name;
        r._cmd = "client|info";
        r._db = s._db;
        r._user = s._identity ? s._identity->_user : std::string{};
        r._resp = s._writer.version();
        return s._writer.verbatim(redis_client_info::line(r) + "\n");
    }
    if (sub == "LIST") {
        std::optional<redis_client_info::client_type> type;
        std::optional<std::vector<std::uint64_t>> ids;
        if (n == 4 && resp_to_upper(a[2]) == "TYPE") {
            type = redis_client_info::parse_type(a[3]);
            if (!type) {
                return s._writer.error("ERR Unknown client type '" + a[3] + "'");
            }
        } else if (n > 3 && resp_to_upper(a[2]) == "ID") {
            ids.emplace();
            for (std::size_t i = 3; i < a.size(); ++i) {
                const auto id = redis_client_info::detail::to_ll(a[i]);
                if (!id) {
                    return s._writer.error("ERR Invalid client ID");
                }
                ids->push_back(static_cast<std::uint64_t>(*id));
            }
        } else if (n != 2) {
            return syntax();
        }
        return s._writer.verbatim(client_list_text(s, type, ids, true));
    }
    if (sub == "KILL") {
        const std::vector<std::string> opts(a.begin() + 2, a.end());
        auto f = redis_client_info::parse_kill(opts, [this](const std::string& user) {
            return this->_acl.identity_of(user).has_value();
        });
        if (f.index() == 1) {
            return s._writer.error("ERR " + std::get<1>(f));
        }
        const auto& filter = std::get<0>(f);
        // The caller itself goes after its reply, as Redis's
        // CLIENT_CLOSE_AFTER_REPLY.
        std::optional<redis_client_info::record> mine;
        for (const auto& [r, c] : client_records()) {
            if (c->is_session(&s)) {
                mine = r;
            }
        }
        const auto killed = client_kill(s, filter, true);
        if (mine && filter.matches(*mine, true)) {
            s._closing = true;
        }
        audit(s, "CLIENT", "KILL " + std::to_string(killed));
        if (filter._old_form) {
            return killed == 0 ? s._writer.error("ERR No such client")
                               : s._writer.simple_string("OK");
        }
        return s._writer.integer(static_cast<std::int64_t>(killed));
    }
    if (sub == "NO-EVICT") {
        return on_off(s._no_evict);
    }
    if (sub == "NO-TOUCH") {
        return on_off(s._no_touch);
    }
    if (sub == "REPLY") {
        const auto v = resp_to_upper(a[2]);
        if (v == "ON") {
            s._reply_off = false;
            s._reply_skip = false;
            return s._writer.simple_string("OK");
        }
        if (v == "OFF") {
            s._reply_off = true;
            return {};
        }
        if (v == "SKIP") {
            if (!s._reply_off) {
                s._reply_skip_next = true;
            }
            return {};
        }
        return syntax();
    }
    if (sub == "UNBLOCK") {
        if (n > 4) {
            return s._writer.error("ERR wrong number of arguments for 'client|unblock' command");
        }
        bool error = false;
        if (n == 4) {
            const auto why = resp_to_upper(a[3]);
            if (why == "ERROR") {
                error = true;
            } else if (why != "TIMEOUT") {
                return s._writer.error("ERR CLIENT UNBLOCK reason should be TIMEOUT or ERROR");
            }
        }
        const auto id = redis_client_info::detail::to_ll(a[2]);
        if (!id) {
            return s._writer.error("ERR value is not an integer or out of range");
        }
        return s._writer.integer(client_unblock(static_cast<std::uint64_t>(*id), error) ? 1 : 0);
    }
    if (sub == "GETREDIR" || sub == "TRACKINGINFO" || sub == "CACHING" || sub == "TRACKING") {
        return handle_tracking(s, cmd);
    }
    // HELP
    std::vector<std::string> lines;
    for (const char* line : {
             "CLIENT <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
             "CACHING (YES|NO)",
             "    Enable/disable tracking of the keys for next command in OPTIN/OPTOUT modes.",
             "GETREDIR",
             "    Return the client ID we are redirecting to when tracking is enabled.",
             "GETNAME",
             "    Return the name of the current connection.",
             "ID",
             "    Return the ID of the current connection.",
             "INFO",
             "    Return information about the current client connection.",
             "KILL <ip:port>",
             "    Kill connection made from <ip:port>.",
             "KILL <option> <value> [<option> <value> [...]]",
             "    Kill connections. Options are:",
             "    * ADDR (<ip:port>|<unixsocket>:0)",
             "      Kill connections made from the specified address",
             "    * LADDR (<ip:port>|<unixsocket>:0)",
             "      Kill connections made to specified local address",
             "    * TYPE (NORMAL|MASTER|REPLICA|PUBSUB)",
             "      Kill connections by type.",
             "    * USER <username>",
             "      Kill connections authenticated by <username>.",
             "    * SKIPME (YES|NO)",
             "      Skip killing current connection (default: yes).",
             "    * ID <client-id>",
             "      Kill connections by client id.",
             "    * MAXAGE <maxage>",
             "      Kill connections older than the specified age.",
             "LIST [options ...]",
             "    Return information about client connections. Options:",
             "    * TYPE (NORMAL|MASTER|REPLICA|PUBSUB)",
             "      Return clients of specified type.",
             "UNPAUSE",
             "    Stop the current client pause, resuming traffic.",
             "PAUSE <timeout> [WRITE|ALL]",
             "    Suspend all, or just write, clients for <timeout> milliseconds.",
             "REPLY (ON|OFF|SKIP)",
             "    Control the replies sent to the current connection.",
             "SETNAME <name>",
             "    Assign the name <name> to the current connection.",
             "SETINFO <option> <value>",
             "    Set client meta attr. Options are:",
             "    * LIB-NAME: the client lib name.",
             "    * LIB-VER: the client lib version.",
             "UNBLOCK <clientid> [TIMEOUT|ERROR]",
             "    Unblock the specified blocked client.",
             "TRACKING (ON|OFF) [REDIRECT <id>] [BCAST] [PREFIX <prefix> [...]]",
             "         [OPTIN] [OPTOUT] [NOLOOP]",
             "    Control server assisted client side caching.",
             "TRACKINGINFO",
             "    Report tracking status for the current connection.",
             "NO-EVICT (ON|OFF)",
             "    Protect current client connection from eviction.",
             "NO-TOUCH (ON|OFF)",
             "    Will not touch LRU/LFU stats when this mode is on.",
             "HELP",
             "    Print this help.",
         }) {
        lines.push_back(s._writer.simple_string(line));
    }
    return s._writer.array(lines);
}

// ─────────────────────────────────────────────────────────────────────────────
// layers: identities, remote front ends, rotation, drain (task 17)
// ─────────────────────────────────────────────────────────────────────────────

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::internal_auth_refusal(const session& s)
    -> std::optional<std::string> {
    if (_config._insecure_plaintext) {
        return std::nullopt;
    }
    std::string why;
    if (s._peer_roles && !redis_roles_colocated(*s._peer_roles)) {
        why = "the caller's layer identity names roles=" + s._peer_roles->to_string() +
              ", and the internal secret is accepted only between co-located nodes";
    } else if (!redis_roles_colocated(_config._layer_roles)) {
        why =
            "this node is not co-located (KYTHIRA_REDIS_ROLES=" + _config._layer_roles.to_string() +
            "); other nodes call it with their layer identity, never the internal secret";
    } else {
        return std::nullopt;
    }
    // Requirement 19.3.
    ++_stats._auth_failures;
    emit("redis.auth.failures", "AUTH");
    audit(const_cast<session&>(s), "AUTH", "internal secret refused: " + why);
    return s._writer.error("NOPERM " + why);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::accept_layer_identity(session& s, X509* cert) -> bool {
    auto id =
        layers::find_identity(layers::certificate_uri_sans(cert), "redis", _config._layer_cluster);
    if (!id) {
        return false;
    }
    // A peer's commands run with the internal user's scope, as a co-located
    // peer's do after AUTH; its roles decide which internal commands it may
    // send (peer_role_refusal).
    auto acl_id = _acl.identity_of(_config._internal_user);
    s._identity = acl_id ? std::move(*acl_id)
                         : redis_identity{_config._internal_user, redis_role::read_write, {""}};
    s._internal = true;
    s._peer_roles = id->roles;
    audit(s, "TLS", "layer identity " + id->to_uri());
    return true;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::server_tls_context()
    -> std::shared_ptr<boost::asio::ssl::context> {
    std::lock_guard<std::mutex> lock(_tls_mutex);
    const auto now = std::chrono::steady_clock::now();
    if (!_ssl_ctx || now - _server_tls_files._checked < _config._tls_reload_interval) {
        return _ssl_ctx;
    }
    _server_tls_files._checked = now;
    auto stamps = front_end::stamp_files(
        {_config._tls_cert_path, _config._tls_key_path, _config._tls_ca_path});
    if (stamps == _server_tls_files._stamps) {
        return _ssl_ctx;
    }
    // Requirement 19.5: connections accepted from now on present the new
    // certificate and trust the new CA; open ones keep their session.
    try {
        _ssl_ctx = std::make_shared<boost::asio::ssl::context>(build_ssl_context());
        _server_tls_files._stamps = std::move(stamps);
        _logger.log(log_level::info, "redis gateway: listener certificate reloaded", {});
    } catch (const std::exception& e) {
        _logger.log(log_level::warning, "redis gateway: listener certificate reload failed",
                    {{"error", e.what()}});
    }
    return _ssl_ctx;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::drain() -> void {
    if (!_running.load()) {
        return;
    }
    boost::system::error_code ec;
    for (const auto& acceptor : _acceptors) {
        (void)acceptor->close(ec);
    }
    for (const auto& acceptor : _tls_acceptors) {
        (void)acceptor->close(ec);
    }
    _logger.log(log_level::info, "redis gateway: draining",
                {{"timeout_ms", std::to_string(_config._drain_timeout.count())}});
    const auto deadline = std::chrono::steady_clock::now() + _config._drain_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        std::vector<std::shared_ptr<connection>> live;
        {
            std::lock_guard<std::mutex> lock(_connections_mutex);
            for (auto& [ptr, weak] : _connections) {
                if (auto c = weak.lock()) {
                    live.push_back(std::move(c));
                }
            }
        }
        if (std::all_of(live.begin(), live.end(), [](const auto& c) { return c->idle(); })) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    stop();
}

namespace redis_gateway_detail {

/// FNV-1a: stable across processes and builds, unlike std::hash, so a
/// connection's front end does not depend on which gateway binary runs.
inline auto fnv1a(std::string_view bytes, std::uint64_t h = 1469598103934665603ULL)
    -> std::uint64_t {
    for (const char c : bytes) {
        h ^= static_cast<unsigned char>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

/// The payload of one RESP bulk string reply, or nullopt for anything else.
inline auto bulk_payload(std::string_view reply) -> std::optional<std::string_view> {
    if (reply.size() < 4 || reply.front() != '$') {
        return std::nullopt;
    }
    const auto eol = reply.find("\r\n");
    if (eol == std::string_view::npos) {
        return std::nullopt;
    }
    std::size_t n = 0;
    const auto* first = reply.data() + 1;
    const auto* last = reply.data() + eol;
    const auto [end, ec] = std::from_chars(first, last, n);
    if (ec != std::errc{} || end != last || reply.size() != eol + 2 + n + 2 ||
        reply.substr(eol + 2 + n) != "\r\n") {
        return std::nullopt;
    }
    return reply.substr(eol + 2, n);
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::mark_front_end_down(const std::string& endpoint)
    -> void {
    std::lock_guard<std::mutex> lock(_front_end_mutex);
    // Long enough that the connections pinned to it move on together, short
    // enough that a restarted front end gets new connections soon.
    _front_end_down[endpoint] = std::chrono::steady_clock::now() +
                                std::max(std::chrono::milliseconds{1000}, _config._command_timeout);
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::pick_front_end(const session& s)
    -> std::optional<std::string> {
    const auto candidates = front_end_candidates();
    std::vector<std::string> live;
    {
        std::lock_guard<std::mutex> lock(_front_end_mutex);
        const auto now = std::chrono::steady_clock::now();
        for (const auto& fe : candidates) {
            auto it = _front_end_down.find(fe);
            if (it == _front_end_down.end() || it->second <= now) {
                live.push_back(fe);
            }
        }
    }
    if (live.empty()) {
        // Every front end failed lately: try them anyway rather than refuse.
        live = candidates;
    }
    if (live.empty()) {
        return std::nullopt;
    }
    if (!s._pinned.empty() && std::find(live.begin(), live.end(), s._pinned) != live.end()) {
        return s._pinned;
    }
    // Rendezvous hashing: a connection keeps its front end while that one
    // lives, and only the connections of a front end that leaves move.
    const auto id = std::to_string(s._conn_id);
    std::string best;
    std::uint64_t best_score = 0;
    for (const auto& fe : live) {
        const auto score = redis_gateway_detail::fnv1a(fe, redis_gateway_detail::fnv1a(id));
        if (best.empty() || score > best_score) {
            best = fe;
            best_score = score;
        }
    }
    return best;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::call_front_end(session& s, std::string_view upper,
                                                          const resp_command& cmd) -> std::string {
    redis_call_wire::call_state state;
    state.user = s._identity->_user;
    state.resp_version = static_cast<std::uint8_t>(s._writer.version());
    if (s._isolation) {
        state.isolation = static_cast<std::uint8_t>(*s._isolation);
    }
    state.in_multi = s._in_multi;
    state.multi_failed = s._multi_failed;
    state.watch_ts = s._watch_ts;
    state.watched.assign(s._watched.begin(), s._watched.end());
    if (upper == "EXEC") {
        // The queue travels whole, once, with EXEC (design "Connection
        // state on a split gateway").
        for (const auto& q : s._queued) {
            state.queued.push_back(q._argv);
        }
    }
    std::vector<std::string> argv;
    argv.reserve(cmd._argv.size() + 2);
    argv.emplace_back("KYTHIRA.CALL");
    argv.push_back(redis_call_wire::encode_state(state));
    argv.insert(argv.end(), cmd._argv.begin(), cmd._argv.end());

    // EXEC and DISCARD end the transaction whatever becomes of them, as in
    // Redis. When the gateway answers one itself (the front end was lost
    // or never reached), it must drop the MULTI state too: kept, every
    // later command on the connection answered +QUEUED, and a client that
    // read the error as the end of its transaction never found out.
    const bool ends_transaction = upper == "EXEC" || upper == "DISCARD";
    auto end_transaction = [&s] {
        s._in_multi = false;
        s._multi_failed = false;
        s._queued.clear();
        s._watched.clear();
        s._watch_ts = 0;
    };
    const auto attempts = std::max<std::size_t>(1, front_end_candidates().size());
    for (std::size_t attempt = 0; attempt < attempts; ++attempt) {
        auto fe = pick_front_end(s);
        if (!fe) {
            break;
        }
        if (s._pinned != *fe) {
            if (!s._pinned.empty()) {
                ++_stats._front_end_repins;
                emit("redis.front_end.repins", upper);
            }
            s._pinned = *fe;
        }
        ++_stats._front_end_calls;
        emit("redis.front_end.calls", upper);
        // The front end bounds each step of the command by the command
        // timeout, and a transaction takes several: give it room, so a slow
        // answer is not mistaken for a lost front end.
        auto r = this->exchange(argv, *fe, _config._command_timeout * 3);
        using kind = typename front_end::exchange_result::kind;
        if (r._kind == kind::not_sent) {
            // Nothing left this gateway: another front end may run it.
            _logger.log(log_level::warning, "redis gateway: front end unreachable",
                        {{"front_end", *fe}, {"error", r._error}});
            // Still the pin, so the move to the next one counts as a re-pin.
            mark_front_end_down(*fe);
            continue;
        }
        if (r._kind == kind::lost) {
            // The front end may have run it: never replay (Requirement
            // 17.2). The connection moves on at its next command.
            _logger.log(log_level::warning, "redis gateway: front end lost mid-call",
                        {{"front_end", *fe}, {"error", r._error}});
            mark_front_end_down(*fe);
            ++_stats._front_end_lost;
            if (ends_transaction) {
                end_transaction();
            } else if (s._in_multi) {
                s._multi_failed = true;
            }
            return s._writer.error("ERR outcome unknown, front end lost; it may have applied");
        }
        if (!r._reply.empty() && r._reply.front() == '-') {
            if (ends_transaction) {
                end_transaction();
            }
            return std::move(r._reply);  // the front end refused the call itself
        }
        const auto payload = redis_gateway_detail::bulk_payload(r._reply);
        auto answer = payload ? redis_call_wire::decode_answer(*payload) : std::nullopt;
        if (!answer) {
            _logger.log(log_level::warning, "redis gateway: malformed answer from front end",
                        {{"front_end", *fe}});
            if (ends_transaction) {
                end_transaction();
            }
            return s._writer.error("ERR malformed answer from front end " + *fe);
        }
        if (answer->state.isolation) {
            s._isolation = static_cast<txn_isolation>(*answer->state.isolation);
        } else {
            s._isolation.reset();
        }
        s._in_multi = answer->state.in_multi;
        s._multi_failed = answer->state.multi_failed;
        s._watch_ts = answer->state.watch_ts;
        s._watched =
            std::set<std::string>(answer->state.watched.begin(), answer->state.watched.end());
        if (answer->queued) {
            s._queued.push_back(cmd);
        }
        if (!s._in_multi) {
            s._queued.clear();
        }
        return std::move(answer->reply);
    }
    if (upper == "EXEC" && s._in_multi) {
        // Nothing ran, but a retried EXEC would find no transaction.
        end_transaction();
        return s._writer.error("EXECABORT Transaction discarded, no front end reachable");
    }
    if (ends_transaction) {
        end_transaction();
    }
    return s._writer.error("TRYAGAIN no front end reachable, retry");
}

// ---- layer membership (task 18, Requirement 20) -------------------------------

namespace redis_gateway_detail {

/// Milliseconds since the epoch: what members stamp their reports with.
inline auto epoch_ms() -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// `KYTHIRA_REDIS_FRONT_ENDS` entries (`host:port` or `id=host:port`) as
/// members of a configuration directory.
inline auto configured_front_ends(const std::vector<std::string>& entries)
    -> std::vector<layers::layer_member> {
    std::vector<layers::layer_member> out;
    for (const auto& e : entries) {
        layers::layer_member m;
        const auto eq = e.find('=');
        m.id = eq == std::string::npos ? e : e.substr(0, eq);
        m.address = eq == std::string::npos ? e : e.substr(eq + 1);
        m.roles = layers::role_set{layers::role::front_end};
        out.push_back(std::move(m));
    }
    return out;
}

/// How long a member may stay silent before it is not called: three
/// rounds, and room for the members' clocks to disagree.
inline auto member_stale_after(std::chrono::milliseconds interval) -> std::int64_t {
    return 3 * interval.count() + 2000;
}

}  // namespace redis_gateway_detail

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::start_membership() -> void {
    using mode = typename front_end::membership_mode;
    if (!_config._front_ends.empty()) {
        _configured_front_ends = std::make_shared<layers::static_member_directory>(
            redis_gateway_detail::configured_front_ends(_config._front_ends));
    }
    _listeners_closed = false;
    _idle_since.reset();
    this->_member_drain = layers::drain_state::serving;
    bool thread = false;
    if (!_config._membership_voters.empty() || _config._membership_local) {
        _group = std::make_unique<layers::replicated_layer_membership>(
            [this](std::vector<std::byte> command) {
                return propose_membership(std::move(command));
            },
            [this] {
                std::lock_guard<std::mutex> lock(_members_mutex);
                return _members_cache;
            });
        // Not owned: the group outlives every use of the alias.
        _directory =
            std::shared_ptr<layers::member_directory>(std::shared_ptr<void>{}, _group.get());
        this->_membership_mode = mode::group;
        thread = true;
    } else if (!_config._front_ends_dns.empty()) {
        auto found = std::make_shared<layers::static_member_directory>(
            redis_membership::discovered_front_ends(
                redis_membership::resolve_all(_config._front_ends_dns)));
        _directory = found;
        _next_discovery = std::chrono::steady_clock::now() + _config._discovery_interval;
        this->_membership_mode = mode::dns;
        thread = true;
    } else {
        _directory = _configured_front_ends;
        this->_membership_mode = mode::config;
    }
    if (!thread) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(_membership_wake_mutex);
        _membership_stopping = false;
    }
    _membership_thread = std::thread([this] { membership_loop(); });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::stop_membership() -> void {
    {
        std::lock_guard<std::mutex> lock(_membership_wake_mutex);
        _membership_stopping = true;
    }
    _membership_wake.notify_all();
    if (_membership_thread.joinable() &&
        _membership_thread.get_id() != std::this_thread::get_id()) {
        _membership_thread.join();
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::membership_loop() -> void {
    for (;;) {
        try {
            membership_tick();
        } catch (const std::exception& e) {
            ++_stats._membership_failures;
            _logger.log(log_level::warning, "redis gateway: layer membership round failed",
                        {{"error", e.what()}});
        }
        std::unique_lock<std::mutex> lock(_membership_wake_mutex);
        const auto interval =
            this->_membership_mode.load() == front_end::membership_mode::dns
                ? std::min(_config._discovery_interval, std::chrono::milliseconds{1000})
                : _config._membership_interval;
        if (_membership_wake.wait_for(lock, std::max(interval, std::chrono::milliseconds{1}),
                                      [this] { return _membership_stopping; })) {
            return;
        }
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::membership_tick() -> void {
    const auto now = std::chrono::steady_clock::now();
    if (!_config._front_ends_dns.empty() && !_group && now >= _next_discovery) {
        _next_discovery = now + _config._discovery_interval;
        auto found = redis_membership::resolve_all(_config._front_ends_dns);
        // A name that stops resolving keeps the last list: a DNS outage
        // must not empty the layer.
        if (!found.empty()) {
            static_cast<layers::static_member_directory&>(*_directory)
                .replace(redis_membership::discovered_front_ends(found));
        }
    }
    if (!_group) {
        return;
    }
    auto members = fetch_members();
    if (!members) {
        ++_stats._membership_failures;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(_members_mutex);
        _members_cache = *members;
    }
    // Data-only nodes are not members of the stateless layers: they leave
    // through evacuation (task 19), not a drain.
    const auto roles = _config._layer_roles;
    if (!roles.has(layers::role::gateway) && !roles.has(layers::role::front_end) &&
        !redis_migration_node(roles)) {
        return;
    }
    const auto self = self_member();
    const auto it = std::find_if(members->begin(), members->end(),
                                 [&](const auto& m) { return m.id == self.id; });
    if (it == members->end() || it->address != self.address || it->roles != self.roles ||
        it->index != self.index || it->placement_group != self.placement_group) {
        // New, changed, or forgotten by a group that lost its state: the
        // group keeps a re-announcing member's drain state.
        if (_group->announce(self)) {
            ++_stats._membership_announces;
        } else {
            ++_stats._membership_failures;
        }
    }
    redis_membership::load_meter::counters c;
    c.connections = _stats._connections_current.load();
    c.commands = _stats._commands.load();
    c.bytes_out = _stats._bytes_out.load();
    c.cpu_seconds = redis_membership::process_cpu_seconds();
    if (_group->report_load(self.id, _load_meter.sample(c, now),
                            redis_gateway_detail::epoch_ms())) {
        ++_stats._membership_reports;
    } else {
        ++_stats._membership_failures;
    }
    if (it != members->end()) {
        follow_drain(it->drain);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::fetch_members()
    -> std::optional<std::vector<layers::layer_member>> {
    if (_config._membership_local) {
        return _config._membership_local->_read();
    }
    for (const auto& voter : _config._membership_voters) {
        auto r = this->exchange({"KYTHIRA.MEMBERS", "LIST"}, voter);
        if (r._kind != front_end::exchange_result::kind::answered) {
            continue;
        }
        if (const auto payload = redis_gateway_detail::bulk_payload(r._reply)) {
            if (auto members = redis_membership::decode_members(*payload)) {
                return members;
            }
        }
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::propose_membership(std::vector<std::byte> command)
    -> std::optional<std::vector<std::byte>> {
    if (_config._membership_local) {
        if (auto answer = _config._membership_local->_propose(command)) {
            return answer;
        }
    }
    // Any voter takes it; one that cannot commit (not the leader) says so,
    // and the next is asked. A lost answer may still have committed, which
    // every membership command tolerates: announce and drain are
    // idempotent, and an older load report is refused.
    const std::string bytes(reinterpret_cast<const char*>(command.data()), command.size());
    for (const auto& voter : _config._membership_voters) {
        auto r = this->exchange({"KYTHIRA.MEMBERS", "PROPOSE", bytes}, voter);
        if (r._kind != front_end::exchange_result::kind::answered) {
            continue;
        }
        const auto payload = redis_gateway_detail::bulk_payload(r._reply);
        if (payload && payload->size() == 1) {
            return std::vector<std::byte>{static_cast<std::byte>(payload->front())};
        }
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::self_member() const -> layers::layer_member {
    layers::layer_member m;
    if (!_config._member_id.empty()) {
        m.id = _config._member_id;
    } else {
        std::ostringstream id;
        id << const_cast<redis_gateway*>(this)->_data.host().node_id();
        m.id = id.str();
    }
    m.roles = _config._layer_roles;
    if (!_config._advertise_address.empty()) {
        m.address = _config._advertise_address;
    } else {
        // The listener's own address when it names one, else this host's
        // name; the TLS listener when there is one.
        const auto& spec = _tls_port != 0 ? _config._tls_listen : _config._listen;
        auto host = spec.empty() ? std::string{} : redis_gateway_detail::parse_listen(spec).first;
        if (host.empty() || host == "0.0.0.0" || host == "::" || host == "[::]") {
            char name[256] = {};
            host = ::gethostname(name, sizeof(name) - 1) == 0 ? std::string(name) : "localhost";
        }
        m.address = host + ":" + std::to_string(_tls_port != 0 ? _tls_port : _port);
    }
    m.placement_group = _config._placement_group;
    m.index = _config._layer_roles.has(layers::role::front_end) ? _config._front_end_index : 0;
    m.announced_at_ms = redis_gateway_detail::epoch_ms();
    m.reported_at_ms = m.announced_at_ms;
    return m;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::nothing_in_flight() -> bool {
    if (_stats._calls_in_flight.load() != 0) {
        return false;
    }
    std::vector<std::shared_ptr<connection>> live;
    {
        std::lock_guard<std::mutex> lock(_connections_mutex);
        for (auto& [ptr, weak] : _connections) {
            if (auto c = weak.lock()) {
                live.push_back(std::move(c));
            }
        }
    }
    return std::all_of(live.begin(), live.end(), [](const auto& c) { return c->idle(); });
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::follow_drain(layers::drain_state state) -> void {
    const auto now = std::chrono::steady_clock::now();
    const auto previous = this->_member_drain.exchange(state);
    // Workers follow the drain: a draining node hands its jobs to the
    // others, a node back to serving claims again (redis-migration-tooling
    // Requirement 8.3).
    if (redis_runs_migration_workers(_config._layer_roles)) {
        this->set_migration_workers(state == layers::drain_state::serving);
    }
    if (state == layers::drain_state::serving) {
        _idle_since.reset();
        if (previous != layers::drain_state::serving && _listeners_closed) {
            _logger.log(log_level::warning,
                        "redis gateway: returned to serving after a drain closed the listeners; "
                        "restart the node to take client connections again");
        }
        return;
    }
    if (state == layers::drain_state::drained) {
        return;
    }
    // Draining (Requirement 20.3): gateways stop sending this node calls as
    // soon as they see it, so a front end only waits for the calls it has.
    // A gateway also stops taking connections and closes its clients' once
    // their commands are done. A node with replicas keeps its listener: the
    // data layer still calls it, and it leaves that layer by evacuation.
    if (previous != layers::drain_state::draining) {
        _logger.log(log_level::info, "redis gateway: draining (layer membership group)");
        _drain_started = now;
    }
    const auto roles = _config._layer_roles;
    const bool closes = roles.has(layers::role::gateway) && !roles.has(layers::role::data);
    if (closes && !_listeners_closed) {
        boost::system::error_code ec;
        for (const auto& acceptor : _acceptors) {
            (void)acceptor->close(ec);
        }
        for (const auto& acceptor : _tls_acceptors) {
            (void)acceptor->close(ec);
        }
        _listeners_closed = true;
    }
    const bool timed_out = closes && now - _drain_started >= _config._drain_timeout;
    // A front end's open SCAN cursors keep it serving their continuations
    // until they are done or the bound has passed (Requirement 21.5).
    const bool cursors_wait = roles.has(layers::role::front_end) && _config._cursors_open &&
                              _config._cursors_open() > 0 &&
                              now - _drain_started < _config._cursor_drain_bound;
    if ((!nothing_in_flight() || cursors_wait) && !timed_out) {
        _idle_since.reset();
        return;
    }
    if (!_idle_since) {
        _idle_since = now;
    }
    // Idle across two rounds, so a gateway that read the list just before
    // this node began draining has sent what it was going to.
    if (!timed_out && now - *_idle_since < 2 * _config._membership_interval) {
        return;
    }
    if (closes) {
        std::vector<std::shared_ptr<connection>> live;
        {
            std::lock_guard<std::mutex> lock(_connections_mutex);
            for (auto& [ptr, weak] : _connections) {
                if (auto c = weak.lock()) {
                    live.push_back(std::move(c));
                }
            }
        }
        for (auto& c : live) {
            c->close();
        }
    }
    if (_group->set_drain(self_member().id, layers::drain_state::drained)) {
        this->_member_drain = layers::drain_state::drained;
        _logger.log(log_level::info, "redis gateway: drained; the node may be stopped");
    } else {
        ++_stats._membership_failures;
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_members(session& s, const resp_command& cmd)
    -> std::string {
    if (!_config._membership_local) {
        return s._writer.error("TRYAGAIN this node holds no replica of the layer membership group");
    }
    const auto sub = cmd._argv.size() >= 2 ? resp_to_upper(cmd._argv[1]) : std::string{};
    if (sub == "LIST" && cmd._argv.size() == 2) {
        return s._writer.bulk(redis_membership::encode_members(_config._membership_local->_read()));
    }
    if (sub == "PROPOSE" && cmd._argv.size() == 3) {
        const auto& text = cmd._argv[2];
        std::vector<std::byte> command(text.size());
        std::transform(text.begin(), text.end(), command.begin(),
                       [](char c) { return static_cast<std::byte>(c); });
        const auto answer = _config._membership_local->_propose(std::move(command));
        if (!answer || answer->size() != 1) {
            return s._writer.error(
                "TRYAGAIN the layer membership group could not commit here; ask another voter");
        }
        return s._writer.bulk(std::string(1, static_cast<char>(answer->front())));
    }
    return s._writer.error("ERR syntax: KYTHIRA.MEMBERS LIST | PROPOSE <command>");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_layers(session& s, const resp_command& cmd)
    -> std::string {
    if (s._identity->_role != redis_role::admin) {
        audit(s, "KYTHIRA.LAYERS", "not an admin");
        return s._writer.error("NOPERM KYTHIRA.LAYERS needs an admin user");
    }
    const auto sub = cmd._argv.size() >= 2 ? resp_to_upper(cmd._argv[1]) : std::string{"LIST"};
    if (sub == "LIST" && cmd._argv.size() <= 2) {
        std::vector<layers::layer_member> members;
        if (_group) {
            std::lock_guard<std::mutex> lock(_members_mutex);
            members = _members_cache;
        } else if (_directory) {
            members = _directory->members();
        }
        std::vector<std::string> lines;
        lines.reserve(members.size());
        for (const auto& m : members) {
            std::ostringstream line;
            line << m.id << " " << m.address << " roles=" << m.roles.to_string()
                 << " drain=" << layers::to_string(m.drain) << " index=" << m.index
                 << " group=" << m.placement_group << " connections=" << m.load.open_streams
                 << " commands_per_sec=" << m.load.requests_per_second << " cpu=" << m.load.cpu;
            lines.push_back(s._writer.bulk(line.str()));
        }
        return s._writer.array(lines);
    }
    if ((sub == "DRAIN" || sub == "SERVE") && cmd._argv.size() == 3) {
        if (!_group) {
            return s._writer.error(
                "ERR draining a member needs the layer membership group "
                "(KYTHIRA_REDIS_MEMBERSHIP)");
        }
        const auto& id = cmd._argv[2];
        {
            std::lock_guard<std::mutex> lock(_members_mutex);
            if (std::none_of(_members_cache.begin(), _members_cache.end(),
                             [&](const auto& m) { return m.id == id; })) {
                return s._writer.error("ERR no member '" + id + "' in the layer membership group");
            }
        }
        audit(s, "KYTHIRA.LAYERS", sub + " " + id);
        if (!_group->set_drain(id, sub == "DRAIN" ? layers::drain_state::draining
                                                  : layers::drain_state::serving)) {
            return s._writer.error("TRYAGAIN the layer membership group did not commit, retry");
        }
        _membership_wake.notify_all();
        return s._writer.simple_string("OK");
    }
    return s._writer.error("ERR syntax: KYTHIRA.LAYERS [LIST | DRAIN <id> | SERVE <id>]");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_evacuate(session& s, const resp_command& cmd)
    -> std::string {
    if (!s._internal && s._identity->_role != redis_role::admin) {
        audit(s, "KYTHIRA.EVACUATE", "not an admin");
        return s._writer.error("NOPERM KYTHIRA.EVACUATE needs an admin user");
    }
    const std::vector<std::string> args(cmd._argv.begin() + 1, cmd._argv.end());
    if (!s._internal) {
        std::string words;
        for (const auto& a : args) {
            words += (words.empty() ? "" : " ") + a;
        }
        audit(s, "KYTHIRA.EVACUATE", words);
    }
    if (_config._evacuate) {
        const auto a = _config._evacuate(args, s._internal);
        switch (a._kind) {
            case redis_admin_answer::kind::error:
                return s._writer.error(a._lines.empty() ? std::string{"ERR failed"}
                                                        : a._lines.front());
            case redis_admin_answer::kind::ok:
                return s._writer.simple_string("OK");
            case redis_admin_answer::kind::bulk:
                return s._writer.bulk(a._lines.empty() ? std::string{} : a._lines.front());
            case redis_admin_answer::kind::lines: {
                std::vector<std::string> lines;
                lines.reserve(a._lines.size());
                for (const auto& l : a._lines) {
                    lines.push_back(s._writer.bulk(l));
                }
                return s._writer.array(lines);
            }
        }
    }
    // No data here. Another node's controller asking for this node's own
    // part (START/STATUS/CANCEL ... LOCAL) gets that answer, not a data
    // node's: forwarding it would restart a data node's job, or report its
    // view twice.
    if (s._internal) {
        return s._writer.error(std::string{k_evacuate_no_data});
    }
    // An admin's command: the next layer down takes it, the first that
    // answers. The reply passes through as it came; every form it can take (an
    // error, +OK, a bulk string, an array of bulk strings) reads the same
    // in RESP2 and RESP3.
    //
    // A data node answers START only after asking every other data node,
    // and a silent one costs it a whole forward deadline. Waiting just one
    // deadline here gave up on a START that had begun and sent it to the
    // next node as well, so the wait covers the fan-out and a margin.
    const auto next = this->remote_front_ends() ? front_end_candidates() : _config._data_nodes;
    const auto budget = 3 * _config._command_timeout;
    for (const auto& endpoint : next) {
        auto r = this->exchange(cmd._argv, endpoint, budget);
        if (r._kind == front_end::exchange_result::kind::answered) {
            return std::move(r._reply);
        }
    }
    return s._writer.error(next.empty() ? "ERR this node holds no data and knows no node that does"
                                        : "TRYAGAIN no node of the next layer answered");
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::front_end_candidates() -> std::vector<std::string> {
    std::vector<std::string> out;
    if (_directory) {
        const auto now_ms = redis_gateway_detail::epoch_ms();
        for (const auto& m : _directory->live_members(
                 layers::role_set{layers::role::front_end}, now_ms,
                 redis_gateway_detail::member_stale_after(_config._membership_interval))) {
            out.push_back(m.address);
        }
    }
    // A group (or a DNS name) that names no front end yet: the configured
    // ones still serve (Requirement 20.2).
    if (out.empty() && _configured_front_ends && _directory != _configured_front_ends) {
        for (const auto& m : _configured_front_ends->members()) {
            out.push_back(m.address);
        }
    }
    return out;
}

// ---- the Cluster protocol compatibility mode (task 32) ---------------------------

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::cluster_topology()
    -> std::pair<std::vector<redis_cluster::shard>, std::string> {
    // Over the ordered keyspace every gateway answers any key, so this one
    // is a whole cluster: every slot, itself as the primary, no replicas.
    // A client then sends each command here, and the gateway forwards as
    // it would for any client.
    const auto self = self_member();
    const auto id = redis_cluster::node_id_of(self.id);
    const auto& text = _config._cluster_announce.empty() ? self.address : _config._cluster_announce;
    const auto endpoint_of = [this](const std::string& address) {
        if (auto e = redis_cluster::parse_endpoint(address)) {
            return *e;
        }
        return redis_cluster::endpoint{._host = address,
                                       ._port = _tls_port != 0 ? _tls_port : _port};
    };
    const auto self_endpoint = endpoint_of(text);
    if (this->data().keyspace() == redis_keyspace::ordered) {
        redis_cluster::shard s;
        s._primary_id = id;
        s._primary = self_endpoint;
        return {{s}, id};
    }
    // The slot keyspace (Requirement 34.3): each group's slot range, its
    // leader's gateway the primary and its followers' gateways replicas, so
    // a cluster client sends a command straight to the node that applies
    // it. A node's gateway is the gateway member named by its node id (the
    // co-located layout's member id); a node whose gateway this one does
    // not know is served by this gateway instead, which is still true,
    // since any gateway answers any key.
    std::map<std::string, std::string> gateways;
    if (_directory) {
        for (const auto& m : _directory->live_members(
                 layers::role_set{layers::role::gateway}, redis_gateway_detail::epoch_ms(),
                 redis_gateway_detail::member_stale_after(_config._membership_interval))) {
            gateways.emplace(m.id, m.address);
        }
    }
    gateways[self.id] = text;
    // Without a membership group (or before it lists a node), the node's
    // forwarding endpoint: in the co-located layout that is its gateway.
    const auto gateway_of = [&](const node_id_type& n,
                                const std::string& member) -> std::optional<std::string> {
        if (auto it = gateways.find(member); it != gateways.end()) {
            return it->second;
        }
        if (_config._cluster_announce.empty()) {
            if (auto e = this->forward_endpoint(n)) {
                return gateways.emplace(member, *e).first->second;
            }
        }
        return std::nullopt;
    };
    const auto member_of = [](const node_id_type& n) {
        std::ostringstream out;
        out << n;
        return out.str();
    };
    std::vector<redis_cluster::shard> shards;
    for (const auto& r : this->data().routes(shard_range<std::string>{})) {
        redis_cluster::shard sh;
        sh._first = redis_slot_of_position(r._range._start.value_or(std::string{}));
        sh._last = r._range._end
                       ? static_cast<std::uint16_t>(redis_slot_of_position(*r._range._end) - 1)
                       : static_cast<std::uint16_t>(redis_cluster::k_slots - 1);
        const auto leader =
            r._leader_hint ? std::optional(member_of(*r._leader_hint)) : std::nullopt;
        const auto leader_gateway = leader ? gateway_of(*r._leader_hint, *leader) : std::nullopt;
        if (leader_gateway) {
            sh._primary_id = redis_cluster::node_id_of(*leader);
            sh._primary = endpoint_of(*leader_gateway);
        } else {
            sh._primary_id = id;
            sh._primary = self_endpoint;
        }
        for (const auto& v : r._voters) {
            const auto m = member_of(v);
            const auto nid = redis_cluster::node_id_of(m);
            if (nid == sh._primary_id) {
                continue;
            }
            if (auto g = gateway_of(v, m)) {
                sh._replicas.emplace_back(nid, endpoint_of(*g));
            }
        }
        shards.push_back(std::move(sh));
    }
    if (shards.empty()) {
        redis_cluster::shard s;  // routing still loading: all here
        s._primary_id = id;
        s._primary = self_endpoint;
        shards.push_back(std::move(s));
    }
    return {shards, id};
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::gateway_address_of(const node_id_type& node,
                                                              const std::string& member)
    -> std::optional<std::string> {
    if (member == self_member().id) {
        return std::nullopt;  // this gateway: nowhere else to send it
    }
    if (_directory) {
        for (const auto& m : _directory->live_members(
                 layers::role_set{layers::role::gateway}, redis_gateway_detail::epoch_ms(),
                 redis_gateway_detail::member_stale_after(_config._membership_interval))) {
            if (m.id == member) {
                return m.address;
            }
        }
    }
    return this->forward_endpoint(node);
}

/// A shipped command with keys, while a Kythira member runs here: one
/// `member_redirect` routes by slot (task 13c).
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::member_keyed(std::string_view upper,
                                                        const resp_command& cmd) const -> bool {
    if (this->cluster_member_view() == nullptr) {
        return false;
    }
    const auto* info = find_redis_command(upper);
    return info != nullptr && info->status == redis_command_status::shipped &&
           !redis_cluster::command_keys(*info, cmd._argv).empty();
}

/// Requirement 34.4: with redirects on, a single-slot command whose group
/// another node leads is answered `-MOVED slot host:port` naming that
/// node's gateway, as a Redis node answers for a slot it does not own;
/// the cluster client updates its slot map and sends it there. Served
/// here instead: inside MULTI (the transaction runs where it began), after
/// `ASKING` (once), a read on a `READONLY` connection to a replica's
/// gateway, a command without keys or across slots (`-CROSSSLOT` is the
/// front end's), and a slot whose leader or gateway this one cannot name.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::cluster_redirect(
    session& s, std::string_view upper, const resp_command& cmd,
    std::optional<redis_member_export_hold>& hold) -> std::optional<std::string> {
    const bool asking = std::exchange(s._cluster_asking, false);
    if (auto view = this->cluster_member_view(); view && !s._internal) {
        return member_redirect(s, upper, cmd, *view, asking || upper == "RESTORE-ASKING", hold);
    }
    // `ASKING` (and the `RESTORE-ASKING` a Redis node's `MIGRATE` sends)
    // comes from a Redis node moving a slot to the member, which may still
    // know an earlier holder's address: the keys are Kythira's, so any
    // gateway serves them.
    if (!s._internal && !asking && upper != "RESTORE-ASKING") {
        if (auto holder = this->cluster_member_elsewhere()) {
            // A cluster client still connected here after the member moved
            // to another gateway (this one was killed and came back, or
            // handed it over): what it writes here could land in a slot a
            // Redis node owns now, so every keyed command goes to the
            // holder, which serves it or sends it on.
            const auto* info = find_redis_command(upper);
            if (info == nullptr || info->status != redis_command_status::shipped) {
                return std::nullopt;
            }
            const auto keys = redis_cluster::command_keys(*info, cmd._argv);
            if (keys.empty()) {
                return std::nullopt;
            }
            const auto slot = redis_cluster::common_slot(keys);
            if (s._in_multi) {
                s._multi_failed = true;
            }
            if (!slot || !*slot) {
                return s._writer.error("CROSSSLOT Keys in request don't hash to the same slot");
            }
            if (holder->empty()) {
                return s._writer.error("TRYAGAIN the cluster member is moving between gateways");
            }
            return s._writer.error("MOVED " + std::to_string(**slot) + " " + *holder);
        }
    }
    if (!_config._cluster_compat_mode || !_config._cluster_redirects || s._internal ||
        s._in_multi || asking || this->data().keyspace() == redis_keyspace::ordered) {
        return std::nullopt;
    }
    const auto* info = find_redis_command(upper);
    if (info == nullptr || info->status != redis_command_status::shipped) {
        return std::nullopt;
    }
    const auto keys = redis_cluster::command_keys(*info, cmd._argv);
    const auto slot = keys.empty() ? std::nullopt : redis_cluster::common_slot(keys);
    if (!slot || !*slot) {
        return std::nullopt;
    }
    const std::string key(keys.front());
    const auto route = this->data().route(key);
    if (!route) {
        return std::nullopt;
    }
    const auto self = this->data().self();
    const auto& voters = route->voters();
    if (s._cluster_readonly && (info->flags & redis_command_flag::readonly) != 0 &&
        std::find(voters.begin(), voters.end(), self) != voters.end()) {
        return std::nullopt;
    }
    const auto leader = this->data().leader_of(key);
    if (!leader || *leader == self) {
        return std::nullopt;
    }
    std::ostringstream member;
    member << *leader;
    const auto address = gateway_address_of(*leader, member.str());
    if (!address) {
        return std::nullopt;
    }
    return s._writer.error("MOVED " + std::to_string(**slot) + " " + *address);
}

/// Task 13c: while a Kythira member runs here, this gateway is that
/// member to its clients (Requirement 15.1). A key whose slot a Kythira
/// member owns is served (every gateway serves every member's slots); a
/// slot a Redis node owns is `-MOVED` there and an unowned one is
/// `-CLUSTERDOWN`, as a Redis node answers. Keys in more than one slot are
/// `-CROSSSLOT`. Inside MULTI the error marks the transaction failed, so
/// `EXEC` answers `EXECABORT` as Redis's does. After `ASKING` (and for
/// `RESTORE-ASKING`, which a Redis node's `MIGRATE` sends) a slot a member
/// here is importing is served (task 14), as a Redis node serves its
/// `IMPORTING` slots.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::member_redirect(
    session& s, std::string_view upper, const resp_command& cmd, const redis_member_view& view,
    bool asking, std::optional<redis_member_export_hold>& hold) -> std::optional<std::string> {
    const auto* info = find_redis_command(upper);
    if (info == nullptr || info->status != redis_command_status::shipped) {
        return std::nullopt;
    }
    const auto keys = redis_cluster::command_keys(*info, cmd._argv);
    if (keys.empty()) {
        return std::nullopt;
    }
    const auto slot = redis_cluster::common_slot(keys);
    std::optional<std::string> error;
    if (!slot || !*slot) {
        error = "CROSSSLOT Keys in request don't hash to the same slot";
    } else if (asking && this->cluster_member_importing(static_cast<std::uint16_t>(**slot))) {
        return std::nullopt;
    } else if (auto e = this->member_export_redirect(s, static_cast<std::uint16_t>(**slot), keys,
                                                     hold)) {
        error = std::move(e);
    } else {
        // The view as it is now, not as it was when the command arrived:
        // an export publishes the view that gives the slot away before it
        // stops routing the slot itself, so a command that found no export
        // above but read the older view would be served here, for a slot
        // Redis owns now, and leave its key behind in Kythira.
        const auto now = this->cluster_member_view();
        error = (now ? *now : view).redirect(static_cast<std::uint16_t>(**slot));
    }
    if (!error) {
        return std::nullopt;
    }
    if (hold) {
        this->member_export_release(*hold);
        hold.reset();
    }
    if (s._in_multi) {
        s._multi_failed = true;
    }
    return s._writer.error(*error);
}

/// `CLUSTER` from a member's view (task 13c): the topology subcommands
/// answer what the member sees; the slot-content ones are Kythira's own;
/// the ones that change Redis's topology are refused, since `KYTHIRA.CLUSTER`
/// drives the member.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::member_cluster(session& s, std::string_view sub,
                                                          const redis_member_view& v)
    -> std::optional<std::string> {
    const auto& w = s._writer;
    if (sub == "MYID") {
        return w.bulk(v._self);
    }
    if (sub == "MYSHARDID") {
        return w.bulk(v._shard_id);
    }
    if (sub == "INFO") {
        return w.bulk(redis_member_view_info_text(v));
    }
    if (sub == "NODES") {
        return w.bulk(redis_member_view_nodes_text(v));
    }
    const auto node_entry = [&](const redis_member_view_node& n) {
        std::vector<std::string> meta;
        if (!n._hostname.empty()) {
            meta = {w.bulk("hostname"), w.bulk(n._hostname)};
        }
        return w.array({w.bulk(n._ip), w.integer(static_cast<std::int64_t>(n._port)), w.bulk(n._id),
                        w.array(meta)});
    };
    if (sub == "SLOTS") {
        std::vector<std::string> out;
        for (const auto& row : redis_member_view_slots(v)) {
            std::vector<std::string> r{w.integer(row._first), w.integer(row._last)};
            for (auto i : row._nodes) {
                r.push_back(node_entry(v._nodes[i]));
            }
            out.push_back(w.array(r));
        }
        return w.array(out);
    }
    if (sub == "SHARDS") {
        std::vector<std::string> out;
        for (const auto& shard : redis_member_view_shards(v)) {
            std::vector<std::string> slots;
            for (const auto& [first, last] : v._nodes[shard.front()]._ranges) {
                slots.push_back(w.integer(first));
                slots.push_back(w.integer(last));
            }
            std::vector<std::string> nodes;
            for (auto i : shard) {
                const auto& n = v._nodes[i];
                std::vector<std::pair<std::string, std::string>> f{
                    {"id", w.bulk(n._id)},
                    {"port", w.integer(static_cast<std::int64_t>(n._port))},
                    {"ip", w.bulk(n._ip)},
                    {"endpoint", w.bulk(n._ip)}};
                if (!n._hostname.empty()) {
                    f.emplace_back("hostname", w.bulk(n._hostname));
                }
                f.emplace_back("role", w.bulk(n.is_primary() ? "master" : "replica"));
                f.emplace_back("replication-offset",
                               w.integer(static_cast<std::int64_t>(n._offset)));
                f.emplace_back("health", w.bulk(redis_member_view_health(n)));
                nodes.push_back(w.map(f));
            }
            const std::vector<std::pair<std::string, std::string>> f{{"slots", w.array(slots)},
                                                                     {"nodes", w.array(nodes)}};
            out.push_back(w.map(f));
        }
        return w.array(out);
    }
    return std::nullopt;
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_cluster(session& s, std::string_view upper,
                                                          const resp_command& cmd) -> std::string {
    const auto view = this->cluster_member_view();
    if (!_config._cluster_compat_mode && !view) {
        return s._writer.error(std::string(redis_cluster::k_disabled_error));
    }
    if (auto e = this->authorize(s, upper, {})) {
        return *e;
    }
    const auto& a = cmd._argv;
    const auto wrong = [&] {
        return s._writer.error("ERR wrong number of arguments for '" +
                               redis_acl_admin::lower(a[0]) + "' command");
    };
    if (upper != "CLUSTER") {
        if (a.size() != 1) {
            return wrong();
        }
        if (upper == "READONLY") {
            s._cluster_readonly = true;
        } else if (upper == "READWRITE") {
            s._cluster_readonly = false;
        } else {
            s._cluster_asking = true;
        }
        return s._writer.simple_string("OK");
    }
    if (a.size() < 2) {
        return wrong();
    }
    const auto sub = resp_to_upper(a[1]);
    if (view && a.size() == 2) {
        if (auto answer = member_cluster(s, sub, *view)) {
            return *answer;
        }
    }
    if (sub == "HELP" && a.size() == 2) {
        std::vector<std::string> lines;
        for (const char* line :
             {"CLUSTER <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
              "COUNTKEYSINSLOT <slot>", "GETKEYSINSLOT <slot> <count>", "INFO", "KEYSLOT <key>",
              "MYID", "MYSHARDID", "NODES", "SHARDS", "SLOTS", "HELP",
              "Kythira keeps its own topology: the subcommands that change Redis's are refused."}) {
            lines.push_back(s._writer.simple_string(line));
        }
        return s._writer.array(lines);
    }
    if (sub == "KEYSLOT") {
        if (a.size() != 3) {
            return wrong();
        }
        return s._writer.integer(redis_cluster::key_slot(a[2]));
    }
    const auto [shards, self_id] = cluster_topology();
    if (sub == "MYID" && a.size() == 2) {
        return s._writer.bulk(self_id);
    }
    if (sub == "MYSHARDID" && a.size() == 2) {
        // One shard per primary: its id names the shard too.
        return s._writer.bulk(self_id);
    }
    if (sub == "INFO" && a.size() == 2) {
        return s._writer.bulk(redis_cluster::info_text(shards));
    }
    if (sub == "NODES" && a.size() == 2) {
        return s._writer.bulk(redis_cluster::nodes_text(shards, self_id));
    }
    const auto node_array = [&](const std::string& id, const redis_cluster::endpoint& e) {
        return s._writer.array({s._writer.bulk(e._host),
                                s._writer.integer(static_cast<std::int64_t>(e._port)),
                                s._writer.bulk(id)});
    };
    if (sub == "SLOTS" && a.size() == 2) {
        std::vector<std::string> out;
        for (const auto& sh : shards) {
            std::vector<std::string> row{s._writer.integer(sh._first), s._writer.integer(sh._last),
                                         node_array(sh._primary_id, sh._primary)};
            for (const auto& [id, e] : sh._replicas) {
                row.push_back(node_array(id, e));
            }
            out.push_back(s._writer.array(row));
        }
        return s._writer.array(out);
    }
    if (sub == "SHARDS" && a.size() == 2) {
        const auto node_map = [&](const std::string& id, const redis_cluster::endpoint& e,
                                  bool primary) {
            const bool tls = _tls_port != 0 && _config._cluster_announce.empty();
            const std::vector<std::pair<std::string, std::string>> f{
                {"id", s._writer.bulk(id)},
                {tls ? "tls-port" : "port", s._writer.integer(static_cast<std::int64_t>(e._port))},
                {"ip", s._writer.bulk(e._host)},
                {"endpoint", s._writer.bulk(e._host)},
                {"role", s._writer.bulk(primary ? "master" : "replica")},
                {"replication-offset", s._writer.integer(0)},
                {"health", s._writer.bulk("online")}};
            return s._writer.map(f);
        };
        std::vector<std::string> out;
        for (const auto& sh : redis_cluster::by_primary(shards)) {
            std::vector<std::string> nodes{node_map(sh._id, sh._endpoint, true)};
            for (const auto& [id, e] : sh._replicas) {
                nodes.push_back(node_map(id, e, false));
            }
            std::vector<std::string> slots;
            for (const auto& [first, last] : sh._ranges) {
                slots.push_back(s._writer.integer(first));
                slots.push_back(s._writer.integer(last));
            }
            const std::vector<std::pair<std::string, std::string>> f{
                {"slots", s._writer.array(slots)}, {"nodes", s._writer.array(nodes)}};
            out.push_back(s._writer.map(f));
        }
        return s._writer.array(out);
    }
    if (sub == "COUNTKEYSINSLOT" || sub == "GETKEYSINSLOT") {
        if (a.size() != (sub == "COUNTKEYSINSLOT" ? 3U : 4U)) {
            return wrong();
        }
        long long slot = -1;
        if (std::from_chars(a[2].data(), a[2].data() + a[2].size(), slot).ec != std::errc{} ||
            slot < 0 || slot >= redis_cluster::k_slots) {
            return s._writer.error("ERR Invalid slot");
        }
        if (this->data().keyspace() == redis_keyspace::ordered) {
            // The ordered keyspace keeps a slot's keys spread over every
            // group; counting them is a full scan, which a client's routine
            // call must not start. The slot keyspace answers from one group.
            return s._writer.error("ERR CLUSTER " + sub +
                                   " needs the slot keyspace (KYTHIRA.KEYSPACE MIGRATE TO slot); "
                                   "this cluster keeps keys in order");
        }
        long long limit = -1;
        if (sub == "GETKEYSINSLOT" &&
            (std::from_chars(a[3].data(), a[3].data() + a[3].size(), limit).ec != std::errc{} ||
             limit < 0)) {
            return s._writer.error("ERR Invalid number of keys");
        }
        // The slot's keys are one position range, inside one group unless
        // a split is moving it: page through it in routing order.
        const auto slot16 = static_cast<std::uint16_t>(slot);
        std::string from = redis_slot_boundary(slot16);
        const std::optional<std::string> to =
            slot16 + 1 < redis_cluster::k_slots
                ? std::optional(redis_slot_boundary(static_cast<std::uint16_t>(slot16 + 1)))
                : std::nullopt;
        const redis_scan_filter all;
        std::vector<std::string> keys;
        std::int64_t count = 0;
        for (;;) {
            std::string error;
            auto page = this->fetch_page(s, from, to, 1000, 0, all, error);
            if (!page) {
                return error;
            }
            count += static_cast<std::int64_t>(page->_keys.size());
            for (auto& k : page->_keys) {
                if (std::cmp_less(keys.size(), limit)) {
                    keys.push_back(std::move(k));
                }
            }
            if (sub == "GETKEYSINSLOT" && std::cmp_greater_equal(keys.size(), limit)) {
                break;
            }
            if (page->_last) {
                from = *page->_last + '\0';
            }
            if (page->_exhausted) {
                if (!page->_range_end || (to && *page->_range_end >= *to)) {
                    break;
                }
                from = std::max(from, *page->_range_end);
            }
        }
        if (sub == "COUNTKEYSINSLOT") {
            return s._writer.integer(count);
        }
        std::vector<std::string> out;
        out.reserve(keys.size());
        for (const auto& k : keys) {
            out.push_back(s._writer.bulk(k));
        }
        return s._writer.array(out);
    }
    return s._writer.error(std::string(redis_cluster::k_managed_error));
}

// ─────────────────────────────────────────────────────────────────────────────
// client-side caching, a gateway's half (task 46)
// ─────────────────────────────────────────────────────────────────────────────

/// `CLIENT TRACKING | CACHING | GETREDIR | TRACKINGINFO`, as Redis 7.4's
/// `clientCommand` answers them. A redirect names a connection on this
/// gateway: one on another gateway is refused as not existing.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::handle_tracking(session& s, const resp_command& cmd)
    -> std::string {
    const auto& a = cmd._argv;
    const auto sub = resp_to_upper(a[1]);
    const auto current = s._tracking ? s._tracking->mode() : redis_tracking::mode{};
    // Redis's subcommand arities: TRACKING -3, CACHING 3, the others 2.
    if ((sub == "TRACKING" && a.size() < 3) || (sub == "CACHING" && a.size() != 3) ||
        ((sub == "GETREDIR" || sub == "TRACKINGINFO") && a.size() != 2)) {
        std::string lower(sub);
        std::ranges::transform(lower, lower.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return s._writer.error("ERR wrong number of arguments for 'client|" + lower + "' command");
    }
    if (sub == "GETREDIR") {
        return s._writer.integer(current._on ? static_cast<std::int64_t>(current._redirect) : -1);
    }
    if (sub == "TRACKINGINFO") {
        // Redis answers the flags as a set.
        const auto names = redis_tracking::flags(current);
        std::string set =
            (s._writer.version() >= 3 ? "~" : "*") + std::to_string(names.size()) + "\r\n";
        for (const auto& n : names) {
            set += s._writer.bulk(n);
        }
        std::vector<std::string> prefixes;
        for (const auto& p : current._prefixes) {
            prefixes.push_back(s._writer.bulk(p));
        }
        return s._writer.map(
            {{"flags", set},
             {"redirect",
              s._writer.integer(current._on ? static_cast<std::int64_t>(current._redirect) : -1)},
             {"prefixes", s._writer.array(prefixes)}});
    }
    if (sub == "CACHING") {
        if (!s._tracking) {
            redis_tracking::mode off;
            return s._writer.error("ERR " + *redis_tracking::caching(off, a[2]));
        }
        std::lock_guard lock(s._tracking->_mu);
        if (auto why = redis_tracking::caching(s._tracking->_mode, a[2])) {
            return s._writer.error("ERR " + *why);
        }
        return s._writer.simple_string("OK");
    }
    if (this->remote_front_ends()) {
        // Nothing here sees the writes to tell a connection of.
        return s._writer.error(
            "ERR CLIENT TRACKING needs a gateway on a node with the Redis data role");
    }
    const std::span<const std::string> args(a.begin() + 2, a.end());
    auto parsed = redis_tracking::parse(
        args, current, [this](std::uint64_t id) { return tracking_target(id).first != nullptr; });
    if (auto* why = std::get_if<std::string>(&parsed)) {
        return s._writer.error("ERR " + *why);
    }
    auto next = std::get<redis_tracking::mode>(std::move(parsed));
    if (!next._on) {
        tracking_forget(s);
        return s._writer.simple_string("OK");
    }
    next._caching = current._on && current._caching;
    if (!s._tracking) {
        auto t = std::make_shared<redis_tracking_client>();
        t->_id = s._client_id;
        t->_link = s._link;
        t->_subscriber = s._subscriber;
        s._tracking = std::move(t);
    }
    const bool was_on = current._on;
    {
        std::lock_guard lock(s._tracking->_mu);
        s._tracking->_mode = next;
    }
    {
        std::lock_guard lock(_tracking_mu);
        _trackers[s._client_id] = s._tracking;
        if (next._bcast) {
            _tracking_bcast[s._client_id] = next._prefixes;
        }
        if (!was_on) {
            ++this->_stats._tracking_clients;
        }
        std::size_t prefixes = 0;
        for (const auto& [id, p] : _tracking_bcast) {
            prefixes += p.size();
        }
        this->_stats._tracking_prefixes = prefixes;
    }
    start_tracking();
    if (next._bcast) {
        tracking_register_prefixes();
    }
    return s._writer.simple_string("OK");
}

/// The keys a tracking connection's command reads, as Redis remembers
/// them: a read-only command's keys, a transaction's read-only commands'
/// at `EXEC`, and a script's declared keys (Redis takes the keys of the
/// reads the script makes; the declared ones cover those, and a key
/// remembered and never read only costs an extra invalidation).
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_before(session& s, std::string_view upper,
                                                           const resp_command& cmd,
                                                           std::vector<std::string>& failed,
                                                           std::uint64_t& started)
    -> std::vector<std::string> {
    const auto m = s._tracking->mode();
    if (!redis_tracking::remembers(m)) {
        return {};
    }
    if (s._in_multi && upper != "EXEC") {
        return {};  // queued: its keys count once it runs
    }
    std::vector<std::string> keys;
    auto add = [&keys](std::string_view name, const std::vector<std::string>& argv) {
        const auto* info = find_redis_command(name);
        if (info == nullptr) {
            return;
        }
        const bool script = name == "EVAL" || name == "EVALSHA" || name == "EVAL_RO" ||
                            name == "EVALSHA_RO" || name == "FCALL" || name == "FCALL_RO";
        const bool read = (info->flags & redis_command_flag::readonly) != 0 &&
                          (info->acl_categories & redis_acl_category::pubsub) == 0;
        if (!read && !script) {
            return;
        }
        for (const auto k : redis_cluster::command_keys(*info, argv)) {
            keys.emplace_back(k);
        }
    };
    if (upper == "EXEC") {
        for (const auto& q : s._queued) {
            add(resp_to_upper(q._argv[0]), q._argv);
        }
    } else {
        add(upper, cmd._argv);
    }
    std::ranges::sort(keys);
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    if (!keys.empty()) {
        {
            std::lock_guard lock(_tracking_mu);
            started = _tracking_seq;
            _tracking_inflight.insert(started);
        }
        failed = tracking_register(keys);
    }
    return keys;
}

/// After the read: remembers the keys for the connection; true when some
/// must be invalidated at once (in `failed`).
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_after(session& s,
                                                          const std::vector<std::string>& keys,
                                                          std::vector<std::string>& failed,
                                                          std::uint64_t started) -> bool {
    if (keys.empty()) {
        return false;
    }
    std::lock_guard lock(_tracking_mu);
    const bool flushed = _tracking_flush_seq > started;
    for (const auto& k : keys) {
        if (std::ranges::find(failed, k) != failed.end()) {
            continue;
        }
        auto recent = _tracking_recent.find(k);
        if (flushed || !_tracking_table.tracked(k) ||
            (recent != _tracking_recent.end() && recent->second > started)) {
            // Pruned, flushed or written while the read ran: nothing says
            // which value the read saw.
            failed.push_back(k);
            continue;
        }
        _tracking_table.remember(k, s._client_id);
    }
    if (auto it = _tracking_inflight.find(started); it != _tracking_inflight.end()) {
        _tracking_inflight.erase(it);
    }
    if (_tracking_inflight.empty()) {
        _tracking_recent.clear();
    }
    this->_stats._tracking_keys = _tracking_table.keys();
    this->_stats._tracking_items = _tracking_table.items();
    return !failed.empty();
}

/// Registers each key with its group's leader before the read, so a write
/// the read does not see is one the leader reports. A key already
/// registered with the group's current leader needs no call.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_register(const std::vector<std::string>& keys)
    -> std::vector<std::string> {
    std::vector<std::string> failed;
    const auto endpoint = this->block_endpoint();
    if (!endpoint) {
        return keys;
    }
    std::map<node_id_type, std::vector<std::string>> by_leader;
    {
        std::lock_guard lock(_tracking_mu);
        for (const auto& k : keys) {
            const auto group = this->data().group_of(k);
            const auto leader = this->data().leader_of(k);
            if (!group || !leader) {
                failed.push_back(k);
            } else if (!_tracking_table.registered(*group, k, *leader)) {
                by_leader[*leader].push_back(k);
            }
        }
    }
    const auto lease = redis_tracking::k_lease;
    for (auto& [leader, ks] : by_leader) {
        std::vector<std::optional<std::pair<group_id_type, std::uint64_t>>> got;
        if (leader == this->data().self() && !this->data().remote_for(ks.front())) {
            got = this->track_register(*endpoint, ks, lease);
        } else if (const auto to = this->forward_endpoint(leader); to && this->can_call_peers()) {
            std::vector<std::string> argv{"KYTHIRA.DATA", "TRACK", std::to_string(lease.count()),
                                          *endpoint};
            argv.insert(argv.end(), ks.begin(), ks.end());
            const auto r = this->exchange(argv, *to, std::chrono::milliseconds{1000});
            if (r._kind == front_end::exchange_result::kind::answered) {
                if (auto tree = parse_resp2_reply(r._reply);
                    tree && tree->_kind == redis_reply_kind::array &&
                    tree->_elements.size() == ks.size()) {
                    for (const auto& e : tree->_elements) {
                        if (e._kind == redis_reply_kind::array && e._elements.size() == 2) {
                            got.emplace_back(
                                std::pair{static_cast<group_id_type>(e._elements[0]._integer),
                                          static_cast<std::uint64_t>(e._elements[1]._integer)});
                        } else {
                            got.emplace_back();
                        }
                    }
                }
            }
        }
        got.resize(ks.size());
        std::lock_guard lock(_tracking_mu);
        for (std::size_t i = 0; i < ks.size(); ++i) {
            if (!got[i]) {
                failed.push_back(ks[i]);
                continue;
            }
            const auto& [group, term] = *got[i];
            _tracking_table.note_registered(group, leader, term,
                                            std::span<const std::string>(&ks[i], 1));
            _tracking_groups[group] = tracking_group{leader, term, ks[i]};
        }
    }
    return failed;
}

/// `BCAST`: every node is told the union of this gateway's prefixes,
/// since any of them may lead a group holding a key under one.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_register_prefixes() -> void {
    const auto endpoint = this->block_endpoint();
    if (!endpoint) {
        return;
    }
    std::set<std::string> all;
    {
        std::lock_guard lock(_tracking_mu);
        for (const auto& [id, p] : _tracking_bcast) {
            all.insert(p.begin(), p.end());
        }
        _tracking_prefixes_sent = all;
    }
    const auto lease = redis_tracking::k_lease;
    this->track_prefixes(*endpoint, all, lease);
    if (!this->can_call_peers()) {
        return;
    }
    std::vector<std::string> argv{"KYTHIRA.DATA", "TRACKPREFIX", std::to_string(lease.count()),
                                  *endpoint};
    argv.insert(argv.end(), all.begin(), all.end());
    for (const auto& peer : this->pubsub_peers()) {
        (void)this->exchange(argv, peer, std::chrono::milliseconds{1000});
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_target(std::uint64_t id)
    -> std::pair<std::shared_ptr<redis_session_link>, std::shared_ptr<redis_pubsub::subscriber>> {
    std::lock_guard<std::mutex> lock(_connections_mutex);
    for (auto& [ptr, weak] : _connections) {
        if (auto c = weak.lock(); c && c->client_id() == id) {
            return {c->session_link(), c->session_subscriber()};
        }
    }
    return {};
}

/// `sendTrackingMessage`: to the connection itself in RESP3, to its
/// redirect target (a push in RESP3, a `__redis__:invalidate` message to a
/// RESP2 one in pub/sub mode), or nowhere for RESP2 without a redirect. A
/// target gone marks the redirect broken and tells a RESP3 connection
/// once.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_send(redis_tracking_client& c,
                                                         const std::vector<std::string>* keys)
    -> void {
    std::uint64_t redirect = 0;
    bool first_break = false;
    {
        std::lock_guard lock(c._mu);
        if (!c._mode._on) {
            return;
        }
        redirect = c._mode._redirect;
    }
    if (redirect != 0) {
        auto [link, sub] = tracking_target(redirect);
        if (!link) {
            {
                std::lock_guard lock(c._mu);
                first_break = !c._mode._broken_redirect;
                c._mode._broken_redirect = true;
            }
            if (first_break && c._link && c._link->_protocol.load() >= 3) {
                (void)c._link->_push(redis_tracking::redirect_broken(redirect));
            }
            return;
        }
        if (link->_protocol.load() >= 3) {
            (void)link->_push(redis_tracking::push(keys));
        } else if (sub) {
            const auto n = this->_pubsub.counts(sub->id());
            if (n[0] + n[1] + n[2] != 0) {
                (void)link->_push(redis_tracking::message(keys));
            }
        }
        ++this->_stats._tracking_invalidations_pushed;
        return;
    }
    if (c._link && c._link->_protocol.load() >= 3) {
        {
            std::lock_guard lock(c._mu);
            if (c._busy) {
                c._pending += redis_tracking::push(keys);
                ++this->_stats._tracking_invalidations_pushed;
                return;
            }
        }
        (void)c._link->_push(redis_tracking::push(keys));
        ++this->_stats._tracking_invalidations_pushed;
    }
}

/// A leader's invalidation reaching this gateway: each connection holding
/// a key (or with a `BCAST` prefix over it) is told, and the keys are
/// forgotten, as Redis forgets them once it sent the message. A flush
/// (`keys` null) tells every tracking connection and forgets everything.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_deliver(const std::vector<std::string>* keys,
                                                            std::uint64_t origin) -> void {
    std::vector<std::pair<std::shared_ptr<redis_tracking_client>, std::vector<std::string>>> sends;
    std::vector<std::shared_ptr<redis_tracking_client>> flushes;
    {
        std::lock_guard lock(_tracking_mu);
        ++_tracking_seq;
        if (keys == nullptr) {
            _tracking_flush_seq = _tracking_seq;
        } else if (!_tracking_inflight.empty()) {
            for (const auto& k : *keys) {
                _tracking_recent[k] = _tracking_seq;
            }
        }
        if (keys == nullptr) {
            _tracking_table.clear();
            _tracking_groups.clear();
            for (auto& [id, weak] : _trackers) {
                if (auto c = weak.lock()) {
                    flushes.push_back(std::move(c));
                }
            }
        } else {
            for (auto& [id, held] : _tracking_table.invalidated(*keys)) {
                auto it = _trackers.find(id);
                auto c = it == _trackers.end() ? nullptr : it->second.lock();
                if (!c) {
                    continue;
                }
                const auto m = c->mode();
                if (m._bcast || (m._noloop && id == origin)) {
                    continue;
                }
                // One message per key, as trackingInvalidateKey sends.
                for (auto& k : held) {
                    sends.emplace_back(c, std::vector<std::string>{std::move(k)});
                }
            }
            // BCAST: one message per prefix with the keys under it.
            for (const auto& [id, prefixes] : _tracking_bcast) {
                auto it = _trackers.find(id);
                auto c = it == _trackers.end() ? nullptr : it->second.lock();
                if (!c) {
                    continue;
                }
                const auto m = c->mode();
                if (m._noloop && id == origin) {
                    continue;
                }
                for (const auto& p : prefixes) {
                    std::vector<std::string> hit;
                    for (const auto& k : *keys) {
                        if (k.starts_with(p)) {
                            hit.push_back(k);
                        }
                    }
                    if (!hit.empty()) {
                        sends.emplace_back(c, std::move(hit));
                    }
                }
            }
        }
        this->_stats._tracking_keys = _tracking_table.keys();
        this->_stats._tracking_items = _tracking_table.items();
    }
    for (auto& c : flushes) {
        tracking_send(*c, nullptr);
    }
    for (auto& [c, ks] : sends) {
        tracking_send(*c, &ks);
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_forget(session& s) -> void {
    if (!s._tracking) {
        return;
    }
    bool was_on = false;
    bool bcast = false;
    {
        std::lock_guard lock(s._tracking->_mu);
        was_on = s._tracking->_mode._on;
        bcast = s._tracking->_mode._bcast;
        s._tracking->_mode = redis_tracking::mode{};
    }
    {
        std::lock_guard lock(_tracking_mu);
        _trackers.erase(s._client_id);
        _tracking_bcast.erase(s._client_id);
        _tracking_table.forget(s._client_id);
        if (was_on && this->_stats._tracking_clients > 0) {
            --this->_stats._tracking_clients;
        }
        std::size_t prefixes = 0;
        for (const auto& [id, p] : _tracking_bcast) {
            prefixes += p.size();
        }
        this->_stats._tracking_prefixes = prefixes;
        this->_stats._tracking_keys = _tracking_table.keys();
        this->_stats._tracking_items = _tracking_table.items();
    }
    if (bcast) {
        _tracking_cv.notify_all();  // the loop withdraws the prefix
    }
}

template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::start_tracking() -> void {
    std::lock_guard lock(_tracking_mu);
    if (_tracking_thread.joinable() || _tracking_stopping) {
        return;
    }
    _tracking_thread = std::thread([this] { tracking_loop(); });
}

/// Every `k_leader_check`: flushes the keys of a group whose leader moved
/// in the routes. Every `k_renew`: renews with each leader, flushing the
/// groups it no longer holds under the registered term (D17), and
/// re-sends the `BCAST` prefixes.
template<typename Host, typename Logger, typename Metrics>
auto redis_gateway<Host, Logger, Metrics>::tracking_loop() -> void {
    auto last_renew = redis_tracking::clock::now();
    std::unique_lock lock(_tracking_mu);
    while (!_tracking_stopping) {
        _tracking_cv.wait_for(lock, redis_tracking::k_leader_check,
                              [this] { return _tracking_stopping; });
        if (_tracking_stopping) {
            break;
        }
        const auto now = redis_tracking::clock::now();
        const bool renew = now - last_renew >= redis_tracking::k_renew;
        std::vector<group_id_type> lost;
        std::map<node_id_type, std::vector<std::pair<group_id_type, std::uint64_t>>> by_leader;
        _tracking_table.prune();
        for (auto it = _tracking_groups.begin(); it != _tracking_groups.end();) {
            if (!_tracking_table.groups().contains(it->first)) {
                it = _tracking_groups.erase(it);
                continue;
            }
            const auto leader = this->data().leader_of(it->second._key);
            if (leader != std::optional(it->second._leader)) {
                lost.push_back(it->first);
            } else if (renew) {
                by_leader[it->second._leader].emplace_back(it->first, it->second._term);
            }
            ++it;
        }
        std::set<std::string> prefixes;
        for (const auto& [id, p] : _tracking_bcast) {
            prefixes.insert(p.begin(), p.end());
        }
        const bool prefixes_changed = prefixes != _tracking_prefixes_sent;
        lock.unlock();
        if (renew) {
            last_renew = now;
            const auto endpoint = this->block_endpoint();
            for (const auto& [leader, groups] : by_leader) {
                if (!endpoint) {
                    break;
                }
                if (leader == this->data().self()) {
                    for (const auto g :
                         this->track_renew(*endpoint, groups, redis_tracking::k_lease)) {
                        lost.push_back(g);
                    }
                    continue;
                }
                const auto to = this->forward_endpoint(leader);
                bool answered = false;
                if (to && this->can_call_peers()) {
                    std::vector<std::string> argv{"KYTHIRA.DATA", "TRACKRENEW",
                                                  std::to_string(redis_tracking::k_lease.count()),
                                                  *endpoint};
                    for (const auto& [g, t] : groups) {
                        argv.push_back(std::to_string(static_cast<std::uint64_t>(g)));
                        argv.push_back(std::to_string(t));
                    }
                    const auto r = this->exchange(argv, *to, std::chrono::milliseconds{1000});
                    if (r._kind == front_end::exchange_result::kind::answered) {
                        if (auto tree = parse_resp2_reply(r._reply);
                            tree && tree->_kind == redis_reply_kind::array) {
                            answered = true;
                            for (const auto& e : tree->_elements) {
                                lost.push_back(static_cast<group_id_type>(e._integer));
                            }
                        }
                    }
                }
                if (!answered) {
                    // A leader that does not answer may be gone with the
                    // registrations: nothing says its writes reach us.
                    for (const auto& [g, t] : groups) {
                        lost.push_back(g);
                    }
                }
            }
        }
        if (renew || prefixes_changed) {
            tracking_register_prefixes();
        }
        std::vector<std::string> flushed;
        lock.lock();
        for (const auto& g : lost) {
            auto keys = _tracking_table.drop_group(g);
            _tracking_groups.erase(g);
            flushed.insert(flushed.end(), keys.begin(), keys.end());
        }
        lock.unlock();
        if (!flushed.empty()) {
            tracking_deliver(&flushed, 0);
        }
        lock.lock();
    }
}

}  // namespace kythira
