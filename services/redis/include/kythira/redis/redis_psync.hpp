// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_psync.hpp
/// The replica side of Redis's replication protocol, for inbound
/// replication (.kiro/specs/redis-migration-tooling/ task 5, design
/// Component 3; Requirements 5.1-5.6).
///
///     REPLICAOF host port [USER name]
///               [PASSWORD secret | PASSWORD-FILE file | PASSWORD-ENV name]
///               [TLS [INSECURE] [CACERT file] [CERT file KEY file]]
///     REPLICAOF NO ONE
///
/// (`SLAVEOF` is the same command.) Redis takes the primary's credentials
/// from `masteruser`/`masterauth` and TLS from `tls-replication`; Kythira
/// takes them on the command, by reference where it can
/// (`redis_endpoint_credentials.hpp`), and never writes a secret into a
/// job record.
///
/// `redis_psync_client` speaks the protocol over a `redis_psync_link` (a
/// connected byte stream; the front end adapts its TCP/TLS link, tests a
/// scripted primary):
///
/// 1. `handshake()`: `PING`, `AUTH`, the caller's introduction
///    (`CLIENT SETINFO`, replies ignored) and `INFO server` when asked
///    (`redis_psync_hello`), `REPLCONF listening-port`,
///    `REPLCONF capa eof capa psync2`, then `PSYNC <replid> <offset>` (or
///    `PSYNC ? -1` the first time). The answer is `+FULLRESYNC <replid>
///    <offset>` or `+CONTINUE [<replid>]`.
/// 2. After `+FULLRESYNC`, `rdb()` is the snapshot as a byte source for the
///    RDB importer: `$<length>` bytes, or with the disk-less transfer
///    `$EOF:<40-byte mark>`, the bytes up to the mark. `finish_rdb()`
///    consumes whatever the reader left of it.
/// 3. `next()` then answers the command stream one command at a time, with
///    the bytes it took, so the caller can keep the offset of the last
///    command it applied; `ack()` sends `REPLCONF ACK <offset>`, which the
///    caller does every second and when the stream asks (`REPLCONF
///    GETACK`). A primary drops a replica that stays silent for
///    `repl-timeout`.
///
/// Offsets follow Redis: the replica's offset is the primary's offset of
/// the last stream byte it has processed; `+FULLRESYNC` sets it, and a
/// resume asks for the byte after it (`PSYNC <replid> <offset + 1>`).

#include <kythira/redis/redis_endpoint_credentials.hpp>
#include <kythira/redis/redis_rdb_file.hpp>
#include <kythira/redis/resp_protocol.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira {

/// A connected byte stream to the primary.
class redis_psync_link {
public:
    virtual ~redis_psync_link() = default;
    redis_psync_link() = default;
    redis_psync_link(const redis_psync_link&) = delete;
    auto operator=(const redis_psync_link&) -> redis_psync_link& = delete;

    /// Write every byte; throws when the link fails.
    virtual void write(std::string_view bytes) = 0;
    /// Read at least one byte into `out`; throws on end of stream, an error
    /// or a timeout.
    virtual auto read_some(std::span<char> out) -> std::size_t = 0;
    /// Whether a read would find bytes within `timeout`. True also when the
    /// link has failed, so the read that follows reports it.
    virtual auto wait_readable(std::chrono::milliseconds timeout) -> bool = 0;
};

/// The primary refused or broke the protocol. `_retry` marks an answer
/// that may change by itself (`-LOADING`, `-NOMASTERLINK`, `-MASTERDOWN`):
/// try again later rather than fail the job.
class redis_psync_error : public std::runtime_error {
public:
    explicit redis_psync_error(const std::string& what, bool retry = false)
        : std::runtime_error(what), _retry(retry) {}
    [[nodiscard]] auto retry() const noexcept -> bool { return _retry; }

private:
    bool _retry;
};

/// `REPLICAOF NO ONE`, or the primary to replicate from.
struct redis_replicaof_command {
    bool _no_one = false;
    redis_replicaof_options _options;
};

/// Parse `REPLICAOF`/`SLAVEOF ...` (`argv[0]` is the command). The error
/// text is the whole Redis error.
[[nodiscard]] inline auto parse_redis_replicaof(const std::vector<std::string>& argv)
    -> std::variant<redis_replicaof_command, std::string> {
    std::string name = argv.empty() ? std::string("replicaof") : argv[0];
    for (auto& c : name) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (argv.size() < 3) {
        return "ERR wrong number of arguments for '" + name + "' command";
    }
    redis_replicaof_command out;
    if (argv.size() == 3 && resp_iequals(argv[1], "NO") && resp_iequals(argv[2], "ONE")) {
        out._no_one = true;
        return out;
    }
    auto& o = out._options;
    o._host = argv[1];
    unsigned port = 0;
    const auto* end = argv[2].data() + argv[2].size();
    if (o._host.empty() || argv[2].empty() ||
        std::from_chars(argv[2].data(), end, port).ptr != end || port == 0 || port > 65535) {
        return std::string("ERR Invalid master port");
    }
    o._port = static_cast<std::uint16_t>(port);
    for (std::size_t i = 3; i < argv.size(); ++i) {
        if (!redis_take_endpoint_option(resp_to_upper(argv[i]), argv, i, o)) {
            return std::string("ERR syntax error");
        }
    }
    if (auto err = redis_check_endpoint_options(o)) {
        return *err;
    }
    return out;
}

/// How the primary answered `PSYNC`.
struct redis_psync_start {
    bool _full = false;
    std::string _replid;
    /// The replica's offset from here: the primary's offset at the
    /// snapshot (`+FULLRESYNC`), or the one asked to continue after.
    std::int64_t _offset = 0;
    /// The primary's `INFO server` text when `redis_psync_hello::_ask_info`
    /// was set and it answered (empty otherwise), for peer detection.
    std::string _info;
};

/// What the replica says about itself before `PSYNC`.
struct redis_psync_hello {
    /// Commands that name the replica (`CLIENT SETINFO ...`); their
    /// replies are read and ignored, since a server before Redis 7.2
    /// refuses `CLIENT SETINFO`.
    std::vector<std::vector<std::string>> _introduction;
    /// Ask `INFO server` (an error answer leaves `_info` empty).
    bool _ask_info = false;
};

/// One command of the stream and the stream bytes it took.
struct redis_psync_command {
    std::vector<std::string> _argv;
    std::size_t _bytes = 0;
};

class redis_psync_client {
public:
    /// Largest command the stream may carry (`proto-max-bulk-len`).
    static constexpr std::size_t k_max_bulk = 512U * 1024U * 1024U;

    explicit redis_psync_client(redis_psync_link& link) : _link(link), _rdb(*this) {}

    /// Authenticate and ask for the stream after `offset` of `replid`
    /// (`replid` empty: a full sync). Throws `redis_psync_error`.
    auto handshake(const redis_replicaof_options& o, std::uint16_t listening_port,
                   std::string_view replid, std::int64_t offset,
                   const redis_psync_hello& hello = {}) -> redis_psync_start {
        // PING first, as a Redis replica does: a primary that wants AUTH
        // answers -NOAUTH, which is fine here.
        send({"PING"});
        auto pong = line();
        if (pong.starts_with('-') && !pong.starts_with("-NOAUTH") && !pong.starts_with("-NOPERM") &&
            !pong.starts_with("-ERR operation not permitted")) {
            throw redis_psync_error("the primary answered PING with " + pong.substr(1));
        }
        if (o._password) {
            if (o._user) {
                send({"AUTH", *o._user, *o._password});
            } else {
                send({"AUTH", *o._password});
            }
            if (auto r = line(); r.starts_with('-')) {
                throw redis_psync_error("the primary refused AUTH: " + r.substr(1));
            }
        }
        // Name ourselves (Requirement 1.5) and learn who the primary is.
        for (const auto& cmd : hello._introduction) {
            send(cmd);
            (void)line();
        }
        std::string info;
        if (hello._ask_info) {
            send({"INFO", "server"});
            info = bulk_line();
        }
        // Both REPLCONFs are advisory: an old primary's error is ignored.
        if (listening_port != 0) {
            send({"REPLCONF", "listening-port", std::to_string(listening_port)});
            (void)line();
        }
        send({"REPLCONF", "capa", "eof", "capa", "psync2"});
        (void)line();
        const bool resume = !replid.empty();
        send({"PSYNC", resume ? std::string(replid) : std::string("?"),
              resume ? std::to_string(offset + 1) : std::string("-1")});
        std::string r;
        do {
            r = line();  // newlines may come first while the primary prepares
        } while (r.empty());
        redis_psync_start out;
        if (r.starts_with("+FULLRESYNC")) {
            const auto fields = words(r.substr(1));
            if (fields.size() != 3 || fields[1].size() != 40 || !parse_i64(fields[2])) {
                throw redis_psync_error("malformed reply to PSYNC: " + r);
            }
            out._full = true;
            out._replid = fields[1];
            out._offset = *parse_i64(fields[2]);
        } else if (r.starts_with("+CONTINUE")) {
            if (!resume) {
                throw redis_psync_error("the primary continued a stream never asked for");
            }
            const auto fields = words(r.substr(1));
            out._replid = fields.size() >= 2 ? fields[1] : std::string(replid);
            out._offset = offset;
        } else if (r.starts_with('-')) {
            const bool retry = r.starts_with("-LOADING") || r.starts_with("-NOMASTERLINK") ||
                               r.starts_with("-MASTERDOWN") || r.starts_with("-BUSY");
            throw redis_psync_error("the primary refused PSYNC: " + r.substr(1), retry);
        } else {
            throw redis_psync_error("unexpected reply to PSYNC: " + r);
        }
        _offset = out._offset;
        out._info = std::move(info);
        return out;
    }

    /// The snapshot after `+FULLRESYNC`, as a byte source.
    auto rdb() -> rdb_byte_source& {
        _rdb.start();
        return _rdb;
    }

    /// Consume the rest of the snapshot (the reader stops at its checksum)
    /// and the disk-less end mark.
    void finish_rdb() {
        std::array<std::uint8_t, 64U * 1024U> sink{};
        while (_rdb.read_some(sink) != 0) {
        }
        _rdb.close();
    }

    /// The next command of the stream, or nullopt when none is whole
    /// within `wait`. Throws when the link fails or the stream is not RESP.
    auto next(std::chrono::milliseconds wait) -> std::optional<redis_psync_command> {
        const auto until = std::chrono::steady_clock::now() + wait;
        resp_reply_limits limits;
        limits._max_bulk_len = k_max_bulk;
        limits._max_depth = 1;
        for (;;) {
            compact();
            const std::string_view rest(_buf.data() + _pos, _buf.size() - _pos);
            std::size_t len = 0;
            try {
                len = rest.empty() ? 0 : resp_reply_length(rest, limits);
            } catch (const std::exception& e) {
                throw redis_psync_error(std::string("malformed replication stream: ") + e.what(),
                                        true);
            }
            if (len != 0) {
                if (rest.front() != '*') {
                    throw redis_psync_error("the replication stream carried a non-command", true);
                }
                resp_parser_limits plimits;
                plimits._max_bulk_len = k_max_bulk;
                plimits._max_buffered_bytes = k_max_bulk + 64U * 1024U;
                resp_parser parser(plimits);
                auto cmds = parser.consume(rest.substr(0, len));
                if (cmds.size() != 1 || cmds.front()._argv.empty()) {
                    throw redis_psync_error("malformed command in the replication stream", true);
                }
                _pos += len;
                _offset += static_cast<std::int64_t>(len);
                return redis_psync_command{std::move(cmds.front()._argv), len};
            }
            const auto now = std::chrono::steady_clock::now();
            const auto left = now >= until
                                  ? std::chrono::milliseconds{0}
                                  : std::chrono::ceil<std::chrono::milliseconds>(until - now);
            if (!_link.wait_readable(left)) {
                return std::nullopt;
            }
            fill();
        }
    }

    /// `REPLCONF ACK <offset>`.
    void ack(std::int64_t offset) { send({"REPLCONF", "ACK", std::to_string(offset)}); }

    /// The primary's offset of the last stream byte read.
    [[nodiscard]] auto offset() const noexcept -> std::int64_t { return _offset; }

private:
    /// The snapshot: `$<length>` bytes, or the bytes up to a disk-less
    /// transfer's end mark. Bytes after the snapshot stay in the client's
    /// buffer for the stream.
    class rdb_payload final : public rdb_byte_source {
    public:
        explicit rdb_payload(redis_psync_client& c) : _c(c) {}

        void start() {
            // The primary sends newlines while it prepares the snapshot.
            std::string header;
            do {
                header = _c.line();
            } while (header.empty());
            if (header.starts_with('-')) {
                throw redis_psync_error("the primary failed the sync: " + header.substr(1), true);
            }
            if (!header.starts_with('$')) {
                throw redis_psync_error("malformed snapshot header: " + header);
            }
            _ended = false;
            if (header.starts_with("$EOF:")) {
                _mark = header.substr(5);
                if (_mark.size() != k_mark) {
                    throw redis_psync_error("malformed disk-less end mark");
                }
                _left.reset();
                _search_from = _c._pos;
            } else {
                auto n = parse_i64(std::string_view(header).substr(1));
                if (!n || *n < 0) {
                    throw redis_psync_error("malformed snapshot length: " + header);
                }
                _mark.clear();
                _left = static_cast<std::uint64_t>(*n);
            }
        }

        [[nodiscard]] auto read_some(std::span<std::uint8_t> out) -> std::size_t override {
            if (out.empty() || _ended) {
                return 0;
            }
            if (_left) {
                if (*_left == 0) {
                    _ended = true;
                    return 0;
                }
                if (_c._pos == _c._buf.size()) {
                    _c.compact();
                    _c.fill();
                }
                const auto n = static_cast<std::size_t>(
                    std::min<std::uint64_t>({out.size(), *_left, _c._buf.size() - _c._pos}));
                std::copy_n(_c._buf.data() + _c._pos, n, reinterpret_cast<char*>(out.data()));
                _c._pos += n;
                *_left -= n;
                return n;
            }
            for (;;) {
                // Look for the mark in what has not been searched yet; bytes
                // before it are the snapshot. Without it, everything but the
                // last mark's worth may go out.
                const auto& buf = _c._buf;
                const auto at = buf.find(_mark, std::max(_search_from, _c._pos));
                std::size_t avail = 0;
                if (at != std::string::npos) {
                    avail = at - _c._pos;
                    if (avail == 0) {
                        _c._pos = at + k_mark;
                        _ended = true;
                        return 0;
                    }
                } else {
                    _search_from = buf.size() >= k_mark ? buf.size() - k_mark + 1 : 0;
                    const std::size_t safe = buf.size() > k_mark ? buf.size() - k_mark : 0;
                    avail = safe > _c._pos ? safe - _c._pos : 0;
                }
                if (avail > 0) {
                    const std::size_t n = std::min(out.size(), avail);
                    std::copy_n(buf.data() + _c._pos, n, reinterpret_cast<char*>(out.data()));
                    _c._pos += n;
                    return n;
                }
                const auto before = _c._pos;
                _c.compact();
                _search_from -= std::min(_search_from, before - _c._pos);
                _c.fill();
            }
        }

        void close() { _ended = true; }

    private:
        static constexpr std::size_t k_mark = 40;
        redis_psync_client& _c;
        std::string _mark;
        std::optional<std::uint64_t> _left;
        std::size_t _search_from = 0;
        bool _ended = true;
    };

    [[nodiscard]] static auto parse_i64(std::string_view s) -> std::optional<std::int64_t> {
        std::int64_t v = 0;
        const auto* end = s.data() + s.size();
        if (s.empty() || std::from_chars(s.data(), end, v).ptr != end) {
            return std::nullopt;
        }
        return v;
    }

    [[nodiscard]] static auto words(std::string_view s) -> std::vector<std::string> {
        std::vector<std::string> out;
        std::size_t i = 0;
        while (i < s.size()) {
            while (i < s.size() && s[i] == ' ') {
                ++i;
            }
            const auto j = s.find(' ', i);
            const auto e = j == std::string_view::npos ? s.size() : j;
            if (e > i) {
                out.emplace_back(s.substr(i, e - i));
            }
            i = e;
        }
        return out;
    }

    void send(const std::vector<std::string>& argv) {
        resp_writer w;
        std::vector<std::string> parts;
        parts.reserve(argv.size());
        for (const auto& a : argv) {
            parts.push_back(w.bulk(a));
        }
        _link.write(w.array(parts));
    }

    /// One reply line without its CRLF ("" for a bare newline).
    auto line() -> std::string {
        constexpr std::size_t k_max_line = 64U * 1024U;
        for (;;) {
            const auto nl = _buf.find('\n', _pos);
            if (nl != std::string::npos) {
                auto end = nl;
                if (end > _pos && _buf[end - 1] == '\r') {
                    --end;
                }
                std::string out = _buf.substr(_pos, end - _pos);
                _pos = nl + 1;
                return out;
            }
            if (_buf.size() - _pos > k_max_line) {
                throw redis_psync_error("the primary sent an overlong line");
            }
            compact();
            fill();
        }
    }

    /// A bulk reply's text, or "" for any other reply (an error, a nil).
    auto bulk_line() -> std::string {
        constexpr std::int64_t k_max_info = 1024 * 1024;
        const auto head = line();
        if (!head.starts_with('$')) {
            return {};
        }
        const auto n = parse_i64(head.substr(1));
        if (!n || *n < 0) {
            return {};
        }
        if (*n > k_max_info) {
            throw redis_psync_error("the primary sent an overlong INFO reply");
        }
        const auto want = static_cast<std::size_t>(*n) + 2;
        while (_buf.size() - _pos < want) {
            fill();
        }
        std::string out = _buf.substr(_pos, static_cast<std::size_t>(*n));
        _pos += want;
        return out;
    }

    void fill() {
        std::array<char, 64U * 1024U> chunk{};
        const auto n = _link.read_some(chunk);
        if (n == 0) {
            throw redis_psync_error("the primary closed the connection", true);
        }
        _buf.append(chunk.data(), n);
    }

    void compact() {
        if (_pos > 0 && (_pos == _buf.size() || _pos >= 1024U * 1024U)) {
            _buf.erase(0, _pos);
            _pos = 0;
        }
    }

    redis_psync_link& _link;
    std::string _buf;
    std::size_t _pos = 0;
    std::int64_t _offset = 0;
    rdb_payload _rdb;
};

/// The `ROLE` reply of a replica: `slave`, host, port, link state, offset.
/// State names follow Redis: `connect`, `connecting`, `sync`, `connected`.
struct redis_replica_status {
    std::string _host;
    std::uint16_t _port = 0;
    std::string _state = "connect";
    std::int64_t _offset = -1;
    std::string _replid;
    bool _link_up = false;
    std::uint64_t _last_io_ms = 0;  ///< 0: never
    std::uint64_t _down_since_ms = 0;
    std::uint64_t _commands = 0;
    std::uint64_t _full_syncs = 0;
    std::uint64_t _partial_syncs = 0;
    std::string _last_error;
    std::string _job;
};

/// `INFO replication` for a replica (`now_ms` decides the ages).
[[nodiscard]] inline auto redis_replica_info(const redis_replica_status& r, std::uint64_t now_ms)
    -> std::string {
    std::string out;
    const auto field = [&](std::string_view k, const std::string& v) {
        out.append(k).append(":").append(v).append("\r\n");
    };
    field("role", "slave");
    field("master_host", r._host);
    field("master_port", std::to_string(r._port));
    field("master_link_status", r._link_up ? "up" : "down");
    field("master_last_io_seconds_ago",
          r._last_io_ms == 0
              ? "-1"
              : std::to_string((now_ms > r._last_io_ms ? now_ms - r._last_io_ms : 0) / 1000));
    field("master_sync_in_progress", r._state == "sync" ? "1" : "0");
    field("slave_read_repl_offset", std::to_string(std::max<std::int64_t>(r._offset, 0)));
    field("slave_repl_offset", std::to_string(std::max<std::int64_t>(r._offset, 0)));
    if (!r._link_up) {
        field("master_link_down_since_seconds",
              r._down_since_ms == 0
                  ? "-1"
                  : std::to_string((now_ms > r._down_since_ms ? now_ms - r._down_since_ms : 0) /
                                   1000));
    }
    field("slave_priority", "100");
    field("slave_read_only", "1");
    field("replica_announced", "1");
    field("connected_slaves", "0");
    field("master_replid", r._replid.empty() ? std::string(40, '0') : r._replid);
    field("master_repl_offset", std::to_string(std::max<std::int64_t>(r._offset, 0)));
    field("kythira_replication_job", r._job);
    field("kythira_replication_commands", std::to_string(r._commands));
    field("kythira_replication_full_syncs", std::to_string(r._full_syncs));
    field("kythira_replication_partial_syncs", std::to_string(r._partial_syncs));
    if (!r._last_error.empty()) {
        field("kythira_replication_last_error", r._last_error);
    }
    return out;
}

/// What a replicated command does with the replica's own state, beyond
/// being applied.
enum class redis_psync_action : std::uint8_t {
    apply,   ///< a write to apply as the command it is
    skip,    ///< `PING`, `REPLCONF` other than `GETACK`: offset only
    getack,  ///< `REPLCONF GETACK`: answer with the offset
    select,  ///< `SELECT n`
    multi,   ///< `MULTI`
    exec,    ///< `EXEC`
};

[[nodiscard]] inline auto redis_psync_classify(const std::vector<std::string>& argv)
    -> redis_psync_action {
    const auto& name = argv.front();
    if (resp_iequals(name, "PING")) {
        return redis_psync_action::skip;
    }
    if (resp_iequals(name, "REPLCONF")) {
        return argv.size() >= 2 && resp_iequals(argv[1], "GETACK") ? redis_psync_action::getack
                                                                   : redis_psync_action::skip;
    }
    if (resp_iequals(name, "SELECT")) {
        return redis_psync_action::select;
    }
    if (resp_iequals(name, "MULTI")) {
        return redis_psync_action::multi;
    }
    if (resp_iequals(name, "EXEC")) {
        return redis_psync_action::exec;
    }
    return redis_psync_action::apply;
}

}  // namespace kythira
