// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_migrate_tool_unit_test.cpp
/// @brief The stand-alone `kythira-redis-migrate` engine
///        (.kiro/specs/redis-migration-tooling/ task 8, Requirement 11.4):
///        its syntax and checkpoint file, and copies and imports against
///        in-memory RESP servers: standalone and cluster sides, deadlines,
///        databases, `ON-CONFLICT skip`, a stop and a resume from the
///        checkpoint, a target too old for the payload's RDB version, a
///        source that refuses `DUMP`, and a target whose slots moved;
///        exports to an RDB file and imports of it, verifications that
///        name each kind of difference, and function libraries.

#define BOOST_TEST_MODULE redis_migrate_tool_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_migrate_tool.hpp>

#include <algorithm>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <span>
#include <tuple>
#include <string>
#include <variant>
#include <vector>

#include <unistd.h>

using namespace kythira;

namespace {

// ── an in-memory RESP server ────────────────────────────────────────────────

auto resp(const redis_reply& r) -> std::string {
    switch (r._kind) {
        case redis_reply_kind::simple:
            return "+" + r._text + "\r\n";
        case redis_reply_kind::error:
            return "-" + r._text + "\r\n";
        case redis_reply_kind::integer:
            return ":" + std::to_string(r._integer) + "\r\n";
        case redis_reply_kind::bulk:
            return "$" + std::to_string(r._text.size()) + "\r\n" + r._text + "\r\n";
        case redis_reply_kind::array: {
            std::string out = "*" + std::to_string(r._elements.size()) + "\r\n";
            for (const auto& e : r._elements) {
                out += resp(e);
            }
            return out;
        }
        default:
            return "$-1\r\n";
    }
}

struct entry {
    std::string _dump;
    std::int64_t _deadline = 0;  ///< fake-clock ms, 0 none
};

struct fake_server {
    std::string _host = "127.0.0.1";
    std::uint16_t _port = 0;
    std::map<std::int64_t, std::map<std::string, entry>> _dbs;
    /// Cluster mode: the slots this node serves, and the CLUSTER SLOTS
    /// answer every node gives.
    std::optional<std::pair<std::uint16_t, std::uint16_t>> _slots;
    std::optional<redis_reply> _cluster_slots;
    /// Where a key outside `_slots` is (MOVED).
    std::string _moved_to;
    /// The newest DUMP version RESTORE takes.
    std::uint16_t _max_version = 12;
    bool _refuse_dump = false;
    /// Function libraries by name (code); a server before 7.0 has none.
    std::map<std::string, std::string> _functions;
    bool _no_functions = false;
    bool _foreign_function_dumps = false;  ///< refuses other servers' FUNCTION DUMP payloads
    std::uint64_t* _now = nullptr;
    std::vector<std::vector<std::string>> _log;

    auto exec(const std::vector<std::string>& a, std::int64_t& db) -> redis_reply {
        _log.push_back(a);
        auto cmd = a[0];
        for (auto& c : cmd) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        auto& keys = _dbs[db];
        const auto served = [&](const std::string& k) -> std::optional<redis_reply> {
            if (_slots) {
                const auto slot = redis_key_slot(k);
                if (slot < _slots->first || slot > _slots->second) {
                    return redis_reply::error("MOVED " + std::to_string(slot) + " " + _moved_to);
                }
            }
            return std::nullopt;
        };
        const auto live = [&](const std::string& k) -> entry* {
            auto it = keys.find(k);
            if (it == keys.end()) {
                return nullptr;
            }
            if (it->second._deadline != 0 &&
                it->second._deadline <= static_cast<std::int64_t>(*_now)) {
                keys.erase(it);
                return nullptr;
            }
            return &it->second;
        };
        if (cmd == "AUTH" || cmd == "CLIENT" || cmd == "ASKING") {
            return redis_reply::simple("OK");
        }
        if (cmd == "FUNCTION" && !_no_functions) {
            auto sub = a[1];
            for (auto& c : sub) {
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            }
            const auto name_of = [](const std::string& code) {
                const auto at = code.find("name=");
                return code.substr(at + 5, code.find('\n') - at - 5);
            };
            if (sub == "LIST") {
                std::vector<redis_reply> libs;
                for (const auto& [name, code] : _functions) {
                    std::vector<redis_reply> lib{
                        redis_reply::bulk("library_name"), redis_reply::bulk(name),
                        redis_reply::bulk("engine"),       redis_reply::bulk("LUA"),
                        redis_reply::bulk("functions"),    redis_reply::array({})};
                    if (a.size() > 2) {
                        lib.push_back(redis_reply::bulk("library_code"));
                        lib.push_back(redis_reply::bulk(code));
                    }
                    libs.push_back(redis_reply::array(std::move(lib)));
                }
                return redis_reply::array(std::move(libs));
            }
            if (sub == "DUMP") {
                std::string out;
                for (const auto& [name, code] : _functions) {
                    out += code + '\x01';
                }
                return redis_reply::bulk(out);
            }
            if (sub == "RESTORE" && _foreign_function_dumps) {
                return redis_reply::error("ERR payload version or checksum are wrong");
            }
            if (sub == "RESTORE") {
                std::string_view rest = a[2];
                while (!rest.empty()) {
                    const auto end = rest.find('\x01');
                    const std::string code(rest.substr(0, end));
                    _functions[name_of(code)] = code;
                    rest.remove_prefix(end + 1);
                }
                return redis_reply::simple("OK");
            }
            if (sub == "LOAD") {
                const auto& code = a.back();
                _functions[name_of(code)] = code;
                return redis_reply::bulk(name_of(code));
            }
        }
        if (cmd == "INFO") {
            std::string out = "# Keyspace\r\n";
            for (const auto& [n, k] : _dbs) {
                if (!k.empty()) {
                    out += "db" + std::to_string(n) + ":keys=" + std::to_string(k.size()) +
                           ",expires=0,avg_ttl=0\r\n";
                }
            }
            return redis_reply::bulk(out);
        }
        if (cmd == "DBSIZE") {
            return redis_reply::integer(static_cast<std::int64_t>(keys.size()));
        }
        if (cmd == "CLUSTER") {
            if (!_cluster_slots) {
                return redis_reply::error("ERR This instance has cluster support disabled");
            }
            return *_cluster_slots;
        }
        if (cmd == "SELECT") {
            if (_slots && a[1] != "0") {
                return redis_reply::error("ERR SELECT is not allowed in cluster mode");
            }
            db = std::stoll(a[1]);
            return redis_reply::simple("OK");
        }
        if (cmd == "SCAN") {
            std::vector<std::string> names;
            for (const auto& [k, e] : keys) {
                names.push_back(k);
            }
            std::erase_if(names, [&](const std::string& k) { return live(k) == nullptr; });
            std::string match;
            std::size_t count = 10;
            for (std::size_t i = 2; i + 1 < a.size(); i += 2) {
                if (a[i] == "MATCH") {
                    match = a[i + 1];
                } else if (a[i] == "COUNT") {
                    count = std::stoul(a[i + 1]);
                }
            }
            const auto start = std::stoul(a[1]);
            std::vector<redis_reply> out;
            std::size_t i = start;
            for (; i < names.size() && i < start + count; ++i) {
                if (match.empty() || (match.back() == '*' &&
                                      names[i].starts_with(match.substr(0, match.size() - 1)))) {
                    out.push_back(redis_reply::bulk(names[i]));
                }
            }
            const auto next = i >= names.size() ? 0 : i;
            return redis_reply::array(
                {redis_reply::bulk(std::to_string(next)), redis_reply::array(std::move(out))});
        }
        if (auto moved = served(a.size() > 1 ? a[1] : std::string())) {
            return *moved;
        }
        if (cmd == "EXISTS") {
            return redis_reply::integer(live(a[1]) == nullptr ? 0 : 1);
        }
        if (cmd == "PTTL") {
            auto* e = live(a[1]);
            if (e == nullptr) {
                return redis_reply::integer(-2);
            }
            return redis_reply::integer(
                e->_deadline == 0 ? -1 : e->_deadline - static_cast<std::int64_t>(*_now));
        }
        if (cmd == "DUMP") {
            if (_refuse_dump) {
                return redis_reply::error("NOPERM this user has no permissions to run 'dump'");
            }
            auto* e = live(a[1]);
            return e == nullptr ? redis_reply::null() : redis_reply::bulk(e->_dump);
        }
        if (cmd == "TYPE") {
            auto* e = live(a[1]);
            if (e == nullptr) {
                return redis_reply::simple("none");
            }
            const auto v = rdb_restore_value(e->_dump);
            return redis_reply::simple(v._kind == rdb_value_kind::string ? "string"
                                       : v._kind == rdb_value_kind::list ? "list"
                                       : v._kind == rdb_value_kind::set  ? "set"
                                                                         : "hash");
        }
        if (cmd == "GET") {
            auto* e = live(a[1]);
            return e == nullptr ? redis_reply::null()
                                : redis_reply::bulk(rdb_restore_value(e->_dump)._string);
        }
        if (cmd == "RPUSH") {
            auto* e = live(a[1]);
            auto v = e == nullptr ? rdb_value::make_list({}) : rdb_restore_value(e->_dump);
            v._elements.insert(v._elements.end(), a.begin() + 2, a.end());
            keys[a[1]]._dump = rdb_dump_value(v);
            return redis_reply::integer(static_cast<std::int64_t>(v._elements.size()));
        }
        if (cmd == "LRANGE") {
            auto* e = live(a[1]);
            std::vector<redis_reply> out;
            if (e != nullptr) {
                for (const auto& x : rdb_restore_value(e->_dump)._elements) {
                    out.push_back(redis_reply::bulk(x));
                }
            }
            return redis_reply::array(std::move(out));
        }
        if (cmd == "SET") {
            keys[a[1]] = entry{rdb_dump_value(rdb_value::make_string(a[2])), 0};
            return redis_reply::simple("OK");
        }
        if (cmd == "DEL") {
            return redis_reply::integer(keys.erase(a[1]) != 0 ? 1 : 0);
        }
        if (cmd == "PEXPIRE" || cmd == "PEXPIREAT") {
            auto* e = live(a[1]);
            if (e == nullptr) {
                return redis_reply::integer(0);
            }
            e->_deadline =
                std::stoll(a[2]) + (cmd == "PEXPIRE" ? static_cast<std::int64_t>(*_now) : 0);
            return redis_reply::integer(1);
        }
        if (cmd == "RENAME" || cmd == "RENAMENX") {
            auto* e = live(a[1]);
            if (e == nullptr) {
                return redis_reply::error("ERR no such key");
            }
            if (cmd == "RENAMENX" && live(a[2]) != nullptr) {
                return redis_reply::integer(0);
            }
            keys[a[2]] = *e;
            keys.erase(a[1]);
            return cmd == "RENAME" ? redis_reply::simple("OK") : redis_reply::integer(1);
        }
        if (cmd == "RESTORE") {
            const bool replace = std::ranges::find(a, "REPLACE") != a.end();
            const bool abs = std::ranges::find(a, "ABSTTL") != a.end();
            if (!replace && live(a[1]) != nullptr) {
                return redis_reply::error("BUSYKEY Target key name already exists.");
            }
            const auto& dump = a[3];
            const auto version = static_cast<std::uint16_t>(
                static_cast<unsigned char>(dump[dump.size() - 10]) |
                (static_cast<unsigned char>(dump[dump.size() - 9]) << 8U));
            if (version > _max_version) {
                return redis_reply::error("ERR DUMP payload version or checksum are wrong");
            }
            const auto ttl = std::stoll(a[2]);
            keys[a[1]] =
                entry{dump, ttl == 0 ? 0 : (abs ? ttl : ttl + static_cast<std::int64_t>(*_now))};
            return redis_reply::simple("OK");
        }
        return redis_reply::error("ERR unknown command '" + a[0] + "'");
    }

    [[nodiscard]] auto value(const std::string& k, std::int64_t db = 0) const
        -> std::optional<rdb_value> {
        auto d = _dbs.find(db);
        if (d == _dbs.end()) {
            return std::nullopt;
        }
        auto it = d->second.find(k);
        if (it == d->second.end()) {
            return std::nullopt;
        }
        return rdb_restore_value(it->second._dump);
    }
    [[nodiscard]] auto size(std::int64_t db = 0) const -> std::size_t {
        auto d = _dbs.find(db);
        return d == _dbs.end() ? 0 : d->second.size();
    }
};

class fake_link final : public redis_psync_link {
public:
    explicit fake_link(fake_server& s) : _s(s) {}
    void write(std::string_view bytes) override {
        _in.append(bytes);
        for (;;) {
            const auto len = resp_reply_length(_in);
            if (len == 0) {
                break;
            }
            auto cmd = parse_resp2_reply(std::string_view(_in).substr(0, len));
            _in.erase(0, len);
            std::vector<std::string> argv;
            for (const auto& e : cmd->_elements) {
                argv.push_back(e._text);
            }
            _out += resp(_s.exec(argv, _db));
        }
    }
    auto read_some(std::span<char> out) -> std::size_t override {
        if (_out.empty()) {
            throw redis_psync_error("fake: nothing to read");
        }
        const auto n = std::min(out.size(), _out.size());
        std::copy_n(_out.data(), n, out.data());
        _out.erase(0, n);
        return n;
    }
    auto wait_readable(std::chrono::milliseconds) -> bool override { return !_out.empty(); }

private:
    fake_server& _s;
    std::string _in;
    std::string _out;
    std::int64_t _db = 0;
};

class fake_conn final : public redis_migrate_conn {
public:
    explicit fake_conn(fake_server& s) : _link(s), _client(_link) {}
    auto client() -> redis_remote_client& override { return _client; }

private:
    fake_link _link;
    redis_remote_client _client;
};

/// Servers by port, a clock, and a saved checkpoint.
struct world {
    std::map<std::uint16_t, fake_server> _servers;
    std::uint64_t _now = 1'000'000;
    std::optional<redis_migrate_checkpoint> _saved;
    int _stop_after = -1;  ///< stop when the save hook has run this often
    int _saves = 0;

    auto server(std::uint16_t port) -> fake_server& {
        auto& s = _servers[port];
        s._port = port;
        s._now = &_now;
        return s;
    }

    auto hooks() -> redis_migrate_hooks {
        redis_migrate_hooks h;
        h._connect = [this](const redis_replicaof_options&, const std::string&,
                            std::uint16_t port) -> std::unique_ptr<redis_migrate_conn> {
            auto it = _servers.find(port);
            if (it == _servers.end()) {
                throw redis_psync_error("connection refused");
            }
            return std::make_unique<fake_conn>(it->second);
        };
        // Each call moves the clock, so every batch may save.
        h._now_ms = [this] { return _now += 400; };
        h._sleep_ms = [this](std::uint64_t ms) { _now += ms; };
        h._save = [this](const redis_migrate_checkpoint& c) {
            _saved = c;
            ++_saves;
        };
        h._stop = [this] { return _stop_after >= 0 && _saves >= _stop_after; };
        return h;
    }
};

auto args(const std::vector<std::string>& argv) -> redis_migrate_args {
    auto p = parse_redis_migrate_args(argv);
    if (const auto* e = std::get_if<std::string>(&p)) {
        BOOST_FAIL(*e);
    }
    return std::get<redis_migrate_args>(p);
}

auto str(const std::string& v, std::uint16_t version = 11) -> std::string {
    return rdb_dump_value(rdb_value::make_string(v), rdb_format{rdb_magic::redis, version});
}

auto count(const redis_migrate_result& r, const std::string& name) -> std::uint64_t {
    auto it = r._checkpoint._counts.find(name);
    return it == r._checkpoint._counts.end() ? 0 : it->second;
}

auto slots_reply(const std::vector<std::tuple<int, int, std::uint16_t>>& ranges) -> redis_reply {
    std::vector<redis_reply> out;
    for (const auto& [lo, hi, port] : ranges) {
        out.push_back(redis_reply::array(
            {redis_reply::integer(lo), redis_reply::integer(hi),
             redis_reply::array({redis_reply::bulk("127.0.0.1"), redis_reply::integer(port),
                                 redis_reply::bulk("id")})}));
    }
    return redis_reply::array(std::move(out));
}

}  // namespace

BOOST_AUTO_TEST_CASE(syntax) {
    auto a = args({"copy",
                   "FROM",
                   "redis://ops@src:6379",
                   "PASSWORD-ENV",
                   "KYTHIRA_MIGRATE_SRC",
                   "TO",
                   "rediss://dst:6380",
                   "CACERT",
                   "ca.pem",
                   "DB",
                   "3",
                   "MATCH",
                   "user:*",
                   "COUNT",
                   "50",
                   "RATE",
                   "100",
                   "ON-CONFLICT",
                   "skip",
                   "CHECKPOINT",
                   "cp"});
    BOOST_CHECK((a._kind == redis_migrate_kind::copy));
    BOOST_CHECK_EQUAL(a._from._host, "src");
    BOOST_CHECK_EQUAL(a._from._user.value_or(""), "ops");
    BOOST_CHECK_EQUAL(a._from._password_env, "KYTHIRA_MIGRATE_SRC");
    BOOST_CHECK(!a._from._tls);
    BOOST_CHECK(a._to._tls);
    BOOST_CHECK_EQUAL(a._to._ca_file, "ca.pem");
    BOOST_CHECK_EQUAL(a._db.value_or(-1), 3);
    BOOST_CHECK_EQUAL(a._match, "user:*");
    BOOST_CHECK_EQUAL(a._count, 50U);
    BOOST_CHECK_EQUAL(a._rate, 100U);
    BOOST_CHECK(!a._replace);
    BOOST_CHECK_EQUAL(a._checkpoint, "cp");
    BOOST_CHECK_EQUAL(redis_migrate_job_name(a), "copy src:6379 to dst:6380 db 3 match user:*");

    auto i = args({"import", "dump.rdb", "to", "127.0.0.1:7000"});
    BOOST_CHECK((i._kind == redis_migrate_kind::import));
    BOOST_CHECK_EQUAL(i._file, "dump.rdb");
    BOOST_CHECK_EQUAL(i._to._port, 7000);

    const auto refused = [](const std::vector<std::string>& argv) {
        auto p = parse_redis_migrate_args(argv);
        return std::holds_alternative<std::string>(p) ? std::get<std::string>(p) : std::string();
    };
    BOOST_CHECK(refused({}).starts_with("ERR name a command"));
    BOOST_CHECK(refused({"move"}).starts_with("ERR unknown command"));
    BOOST_CHECK_EQUAL(refused({"copy", "TO", "a:1"}), "ERR name the source with FROM <endpoint>");
    BOOST_CHECK_EQUAL(refused({"import", "f.rdb"}), "ERR name the target with TO <endpoint>");
    BOOST_CHECK(
        refused({"copy", "FROM", "a:1", "PASSWORD", "x", "TO", "b:2"}).find("process list") !=
        std::string::npos);
    BOOST_CHECK(refused({"copy", "FROM", "redis://u:pw@a:1", "TO", "b:2"}).find("not the URL") !=
                std::string::npos);
    BOOST_CHECK_EQUAL(refused({"copy", "FROM", "a:1", "TO", "b:2", "DB", "16"}),
                      "ERR DB must be 0 to 15");
    BOOST_CHECK_EQUAL(refused({"copy", "FROM", "a:1", "TO", "b:2", "ON-CONFLICT", "fail"}),
                      "ERR ON-CONFLICT must be replace or skip");
    BOOST_CHECK(refused({"copy", "FROM", "nohost", "TO", "b:2"}).starts_with("ERR the endpoint"));
    BOOST_CHECK(refused({"import", "f.rdb", "TO", "b:2", "MATCH", "x"}).starts_with("ERR unknown"));
    BOOST_CHECK_EQUAL(refused({"copy", "FROM", "a:1", "TO", "b:2", "CACERT", "x"}),
                      "ERR CACERT, CERT, KEY and INSECURE need TLS");

    auto e = args({"export", "out.rdb", "FROM", "rediss://src:6380", "INSECURE", "DB", "ALL",
                   "VERSION", "80", "MATCH", "a*", "CHECKPOINT", "cp"});
    BOOST_CHECK((e._kind == redis_migrate_kind::export_));
    BOOST_CHECK_EQUAL(e._file, "out.rdb");
    BOOST_CHECK(e._from._insecure);
    BOOST_CHECK(!e._db);
    BOOST_CHECK((e._format == rdb_format{rdb_magic::valkey, 80}));
    BOOST_CHECK_EQUAL(redis_migrate_job_name(e), "export src:6380 to out.rdb version 80 match a*");
    BOOST_CHECK_EQUAL(args({"export", "o.rdb", "FROM", "a:1", "DB", "4"})._db.value_or(-1), 4);
    BOOST_CHECK_EQUAL(refused({"export", "o.rdb", "FROM", "a:1", "TO", "b:2"}),
                      "ERR unknown or incomplete option 'TO'");
    BOOST_CHECK_EQUAL(refused({"export", "o.rdb", "FROM", "a:1", "VERSION", "9"}),
                      "ERR VERSION must be 10, 11, 12 or 80");
    BOOST_CHECK_EQUAL(refused({"export", "o.rdb"}), "ERR name the source with FROM <endpoint>");
    BOOST_CHECK_EQUAL(refused({"export"}), "ERR export needs an RDB file");
    BOOST_CHECK(refused({"export", "o.rdb", "FROM", "a:1", "ON-CONFLICT", "skip"})
                    .starts_with("ERR unknown"));

    auto v = args({"verify", "FROM", "a:1", "TO", "b:2", "SAMPLE", "500", "TOLERANCE", "50",
                   "LIMIT", "3", "DB", "1"});
    BOOST_CHECK((v._kind == redis_migrate_kind::verify));
    BOOST_CHECK_EQUAL(v._sample, 500U);
    BOOST_CHECK_EQUAL(v._tolerance_ms, 50U);
    BOOST_CHECK_EQUAL(v._limit, 3U);
    BOOST_CHECK_EQUAL(args({"verify", "FROM", "a:1", "TO", "b:2", "SAMPLE", "5", "FULL"})._sample,
                      0U);
    BOOST_CHECK(refused({"verify", "FROM", "a:1", "TO", "b:2", "CHECKPOINT", "cp"})
                    .starts_with("ERR unknown"));
    BOOST_CHECK_EQUAL(refused({"verify", "FROM", "a:1"}), "ERR name the target with TO <endpoint>");
    BOOST_CHECK_EQUAL(refused({"verify", "FROM", "a:1", "TO", "b:2", "SAMPLE", "0"}),
                      "ERR SAMPLE must be a positive number of keys");
}

BOOST_AUTO_TEST_CASE(checkpoint_file) {
    redis_migrate_checkpoint c;
    c._job = "copy a:1 to b:2 match user:*";
    c._cursors["a:1"] = 42;
    c._done.insert("a:3");
    c._position = 7;
    c._counts["keys-written"] = 9;
    const auto text = encode_redis_migrate_checkpoint(c);
    auto back = decode_redis_migrate_checkpoint(text);
    BOOST_REQUIRE(back);
    BOOST_CHECK((*back == c));
    BOOST_CHECK(!decode_redis_migrate_checkpoint(text.substr(0, text.size() - 3)));
    BOOST_CHECK(!decode_redis_migrate_checkpoint("not a checkpoint\n"));
    BOOST_CHECK(!decode_redis_migrate_checkpoint(""));

    const auto path =
        (std::filesystem::temp_directory_path() / ("krm-cp-" + std::to_string(::getpid())))
            .string();
    save_redis_migrate_checkpoint(path, c);
    std::ifstream in(path);
    std::stringstream buf;
    buf << in.rdbuf();
    BOOST_CHECK(decode_redis_migrate_checkpoint(buf.str()) == c);
    BOOST_CHECK(!std::filesystem::exists(path + ".tmp"));
    std::filesystem::remove(path);
}

BOOST_AUTO_TEST_CASE(copy_between_standalone_servers) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    for (int i = 0; i < 30; ++i) {
        src._dbs[0]["k" + std::to_string(i)] = entry{str("v" + std::to_string(i)), 0};
    }
    src._dbs[0]["ttl"] = entry{str("t"), 5'000'000};
    src._dbs[0]["gone"] = entry{str("g"), 1};  // expired at the source
    src._dbs[2]["other"] = entry{str("o"), 0};

    redis_migrate_runner run(
        args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "COUNT", "7"}), w.hooks());
    auto r = run.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK(r._checkpoint._finished);
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 31U);
    BOOST_CHECK_EQUAL(dst.size(), 31U);
    BOOST_CHECK_EQUAL(dst.value("k3")->_string, "v3");
    // Within the fake clock's steps (400 ms a reading).
    BOOST_CHECK_LE(std::abs(dst._dbs[0]["ttl"]._deadline - 5'000'000), 1000);
    BOOST_CHECK(r._checkpoint._done.contains("127.0.0.1:1"));
    // Deadlines go out relative.
    const auto restored = std::ranges::find_if(
        dst._log, [](const auto& c) { return c[0] == "RESTORE" && c[1] == "ttl"; });
    BOOST_REQUIRE(restored != dst._log.end());
    BOOST_CHECK(std::ranges::find(*restored, "ABSTTL") == restored->end());

    // Database 2, only keys matching.
    src._dbs[2]["user:1"] = entry{str("u"), 0};
    redis_migrate_runner db2(
        args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "DB", "2", "MATCH", "user:*"}),
        w.hooks());
    r = db2.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(dst.size(2), 1U);
    BOOST_CHECK(dst.value("user:1", 2));
}

BOOST_AUTO_TEST_CASE(a_stopped_copy_resumes_from_its_checkpoint) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    for (int i = 0; i < 100; ++i) {
        src._dbs[0]["k" + std::to_string(1000 + i)] = entry{str("v"), 0};
    }
    const auto a = args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "COUNT", "10"});
    w._stop_after = 3;
    redis_migrate_runner first(a, w.hooks());
    auto r = first.run();
    BOOST_CHECK(r._stopped);
    BOOST_REQUIRE(w._saved);
    BOOST_CHECK(!w._saved->_finished);
    const auto cursor = w._saved->_cursors.at("127.0.0.1:1");
    BOOST_CHECK_GT(cursor, 0U);
    BOOST_CHECK_LT(dst.size(), 100U);

    w._stop_after = -1;
    redis_migrate_runner second(a, w.hooks(), *w._saved);
    r = second.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK(r._checkpoint._finished);
    BOOST_CHECK_EQUAL(dst.size(), 100U);
    // The second run started at the cursor, not at 0.
    const auto first_scan = std::ranges::find_if(
        src._log, [&](const auto& c) { return c[0] == "SCAN" && c[1] == std::to_string(cursor); });
    BOOST_CHECK(first_scan != src._log.end());
    BOOST_CHECK_EQUAL(count(r, "keys-read"), 100U);

    // A finished job does nothing more.
    redis_migrate_runner third(a, w.hooks(), r._checkpoint);
    const auto before = src._log.size();
    (void)third.run();
    BOOST_CHECK_EQUAL(src._log.size(), before);
}

BOOST_AUTO_TEST_CASE(skip_leaves_existing_keys) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    src._dbs[0]["a"] = entry{str("new"), 0};
    src._dbs[0]["b"] = entry{str("new"), 0};
    dst._dbs[0]["a"] = entry{str("old"), 0};
    redis_migrate_runner run(
        args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "ON-CONFLICT", "skip"}),
        w.hooks());
    auto r = run.run();
    BOOST_CHECK_EQUAL(count(r, "keys-skipped"), 1U);
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 1U);
    BOOST_CHECK_EQUAL(dst.value("a")->_string, "old");
    BOOST_CHECK_EQUAL(dst.value("b")->_string, "new");
}

BOOST_AUTO_TEST_CASE(an_older_target_and_a_source_without_dump_go_type_by_type) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    dst._max_version = 9;  // Redis 6-era target
    src._dbs[0]["s"] = entry{str("text", 12), 9'000'000};
    src._dbs[0]["l"] =
        entry{rdb_dump_value(rdb_value::make_list({"x", "y"}), {rdb_magic::redis, 12}), 0};
    redis_migrate_runner run(args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2"}), w.hooks());
    auto r = run.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 2U);
    BOOST_CHECK_EQUAL(count(r, "keys-written-by-type"), 2U);
    BOOST_CHECK_EQUAL(dst.value("s")->_string, "text");
    BOOST_CHECK_LE(std::abs(dst._dbs[0]["s"]._deadline - 9'000'000), 1000);
    BOOST_CHECK((dst.value("l")->_elements == std::vector<std::string>{"x", "y"}));
    BOOST_CHECK_EQUAL(dst.size(), 2U);  // no temporary key left

    // A source that refuses DUMP is read with GET / LRANGE.
    world w2;
    auto& src2 = w2.server(1);
    auto& dst2 = w2.server(2);
    src2._refuse_dump = true;
    src2._dbs[0]["s"] = entry{str("plain"), 0};
    src2._dbs[0]["l"] = entry{rdb_dump_value(rdb_value::make_list({"p"})), 0};
    redis_migrate_runner run2(args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2"}),
                              w2.hooks());
    r = run2.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 2U);
    BOOST_CHECK_EQUAL(dst2.value("s")->_string, "plain");
    BOOST_CHECK((dst2.value("l")->_elements == std::vector<std::string>{"p"}));
}

BOOST_AUTO_TEST_CASE(cluster_sides_and_moved_slots) {
    world w;
    // Source: two primaries.
    auto& s1 = w.server(11);
    auto& s2 = w.server(12);
    const auto src_slots = slots_reply({{0, 8191, 11}, {8192, 16383, 12}});
    for (auto* s : {&s1, &s2}) {
        s->_cluster_slots = src_slots;
    }
    s1._slots = {{0, 8191}};
    s2._slots = {{8192, 16383}};
    int on1 = 0;
    for (int i = 0; i < 40; ++i) {
        const auto k = "key" + std::to_string(i);
        auto& s = redis_key_slot(k) <= 8191 ? s1 : s2;
        on1 += &s == &s1 ? 1 : 0;
        s._dbs[0][k] = entry{str(k), 0};
    }
    BOOST_REQUIRE(on1 > 0 && on1 < 40);
    // Target: its CLUSTER SLOTS says node 21 serves everything, but 21
    // has handed slots 8192+ to node 22 (MOVED), which the tool follows
    // by asking for the slots again.
    auto& t1 = w.server(21);
    auto& t2 = w.server(22);
    t1._cluster_slots = slots_reply({{0, 16383, 21}});
    t1._slots = {{0, 8191}};
    t1._moved_to = "127.0.0.1:22";
    t2._cluster_slots = slots_reply({{0, 8191, 21}, {8192, 16383, 22}});
    t2._slots = {{8192, 16383}};
    redis_migrate_runner run(args({"copy", "FROM", "127.0.0.1:11", "TO", "127.0.0.1:21"}),
                             w.hooks());
    auto r = run.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    for (const auto& x : r._refusals) {
        BOOST_TEST_MESSAGE(x);
    }
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 40U);
    BOOST_CHECK_EQUAL(t1.size() + t2.size(), 40U);
    BOOST_CHECK_EQUAL(t1.size(), static_cast<std::size_t>(on1));
    BOOST_CHECK(r._checkpoint._done.contains("127.0.0.1:11"));
    BOOST_CHECK(r._checkpoint._done.contains("127.0.0.1:12"));

    // A cluster holds only database 0.
    redis_migrate_runner db1(
        args({"copy", "FROM", "127.0.0.1:11", "TO", "127.0.0.1:21", "DB", "1"}), w.hooks());
    BOOST_CHECK(db1.run()._error.find("only database 0") != std::string::npos);
}

#ifdef KYTHIRA_REDIS_RDB_GOLDEN_DIR
BOOST_AUTO_TEST_CASE(import_an_rdb_file) {
    const std::string file = std::string(KYTHIRA_REDIS_RDB_GOLDEN_DIR) + "/redis-7.2.rdb";
    std::uint64_t keys = 0;
    std::set<std::uint64_t> dbs;
    {
        rdb_file_source src(file);
        rdb_reader reader(src);
        while (auto rec = reader.next()) {
            if (const auto* k = std::get_if<rdb_key>(&*rec)) {
                ++keys;
                dbs.insert(k->_db);
            }
        }
    }
    BOOST_REQUIRE_GT(keys, 0U);
    world w;
    auto& dst = w.server(2);
    const auto a = args({"import", file, "TO", "127.0.0.1:2"});
    w._stop_after = 0;  // stop at the first chance, then resume
    redis_migrate_runner first(a, w.hooks());
    auto r = first.run();
    BOOST_CHECK(r._stopped);
    w._stop_after = -1;
    redis_migrate_runner second(a, w.hooks(), r._checkpoint);
    r = second.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK(r._checkpoint._finished);
    BOOST_CHECK_EQUAL(r._checkpoint._position, keys);
    BOOST_CHECK_EQUAL(count(r, "keys-read"), keys);
    BOOST_CHECK_EQUAL(count(r, "keys-written") + count(r, "keys-expired"), keys);
    std::size_t held = 0;
    for (auto db : dbs) {
        held += dst.size(static_cast<std::int64_t>(db));
    }
    BOOST_CHECK_EQUAL(held, count(r, "keys-written"));
    // Deadlines go out absolute.
    for (const auto& c : dst._log) {
        if (c[0] == "RESTORE" && c[2] != "0") {
            BOOST_CHECK(std::ranges::find(c, "ABSTTL") != c.end());
        }
    }
}
#endif

namespace {

auto temp_file(const std::string& name) -> std::string {
    return (std::filesystem::temp_directory_path() /
            ("krm-" + name + "-" + std::to_string(::getpid())))
        .string();
}

const std::string k_lib = "#!lua name=mylib\nredis.register_function('f', function() return 1 end)";

}  // namespace

BOOST_AUTO_TEST_CASE(export_to_a_file_and_import_it_back) {
    world w;
    auto& src = w.server(1);
    for (int i = 0; i < 25; ++i) {
        src._dbs[0]["k" + std::to_string(i)] = entry{str("v" + std::to_string(i), 12), 0};
    }
    src._dbs[0]["ttl"] = entry{str("t"), 9'000'000};
    src._dbs[3]["list"] =
        entry{rdb_dump_value(rdb_value::make_list({"a", "b"}), {rdb_magic::redis, 12}), 0};
    src._functions["mylib"] = k_lib;
    const auto file = temp_file("export.rdb");
    std::filesystem::remove(file);

    // A stop leaves no file behind, not even the partial one.
    w._stop_after = 1;
    redis_migrate_runner stopped(
        args({"export", file, "FROM", "127.0.0.1:1", "VERSION", "10", "COUNT", "5"}), w.hooks());
    auto r = stopped.run();
    BOOST_CHECK(r._stopped);
    BOOST_CHECK(!std::filesystem::exists(file));
    BOOST_CHECK(!std::filesystem::exists(file + ".partial"));

    w._stop_after = -1;
    redis_migrate_runner run(
        args({"export", file, "FROM", "127.0.0.1:1", "VERSION", "10", "COUNT", "5"}), w.hooks());
    r = run.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK(r._checkpoint._finished);
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 27U);
    BOOST_CHECK_EQUAL(count(r, "functions-written"), 1U);
    BOOST_CHECK_GT(count(r, "bytes-written"), 0U);
    BOOST_CHECK(!std::filesystem::exists(file + ".partial"));

    // The file is RDB 10, holds both databases, the deadline and the library.
    std::map<std::uint64_t, std::size_t> per_db;
    std::size_t functions = 0;
    {
        rdb_file_source in(file);
        rdb_reader reader(in);
        BOOST_CHECK_EQUAL(reader.format()._version, 10);
        while (auto rec = reader.next()) {
            if (const auto* k = std::get_if<rdb_key>(&*rec)) {
                ++per_db[k->_db];
                if (k->_key == "ttl") {
                    BOOST_CHECK_LE(std::abs(k->_expire_ms.value_or(0) - 9'000'000), 1000);
                }
            } else if (const auto* f = std::get_if<rdb_function>(&*rec)) {
                ++functions;
                BOOST_CHECK_EQUAL(f->_code, k_lib);
            }
        }
    }
    BOOST_CHECK_EQUAL(per_db[0], 26U);
    BOOST_CHECK_EQUAL(per_db[3], 1U);
    BOOST_CHECK_EQUAL(functions, 1U);

    // And an import of it gives the same keys, values and library.
    auto& dst = w.server(2);
    redis_migrate_runner back(args({"import", file, "TO", "127.0.0.1:2"}), w.hooks());
    r = back.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 27U);
    BOOST_CHECK_EQUAL(count(r, "functions-copied"), 1U);
    BOOST_CHECK_EQUAL(dst.value("k7")->_string, "v7");
    BOOST_CHECK((dst.value("list", 3)->_elements == std::vector<std::string>{"a", "b"}));
    BOOST_CHECK_EQUAL(dst._functions.at("mylib"), k_lib);

    // One database only.
    redis_migrate_runner one(args({"export", file, "FROM", "127.0.0.1:1", "DB", "3"}), w.hooks());
    r = one.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 1U);
    std::filesystem::remove(file);
}

BOOST_AUTO_TEST_CASE(verify_names_every_kind_of_difference) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    for (int i = 0; i < 20; ++i) {
        const auto k = "same" + std::to_string(i);
        src._dbs[0][k] = entry{str("v"), 0};
        dst._dbs[0][k] = entry{rdb_dump_value(rdb_value::make_string("v"), {rdb_magic::redis, 10}),
                               0};  // another payload version, the same value
    }
    src._dbs[0]["missing"] = entry{str("m"), 0};
    dst._dbs[0]["extra"] = entry{str("x"), 0};
    src._dbs[0]["value"] = entry{str("one"), 0};
    dst._dbs[0]["value"] = entry{str("two"), 0};
    src._dbs[0]["type"] = entry{str("s"), 0};
    dst._dbs[0]["type"] = entry{rdb_dump_value(rdb_value::make_list({"s"})), 0};
    src._dbs[0]["ttl"] = entry{str("t"), 9'000'000};
    dst._dbs[0]["ttl"] = entry{str("t"), 0};
    src._dbs[0]["near"] = entry{str("n"), 9'000'000};
    dst._dbs[0]["near"] = entry{str("n"), 9'000'300};  // within the tolerance

    redis_migrate_runner run(
        args({"verify", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "COUNT", "4"}), w.hooks());
    auto r = run.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK_EQUAL(count(r, "differences"), 5U);
    for (const auto* kind : {"missing", "extra", "value", "type", "ttl"}) {
        BOOST_CHECK_MESSAGE(count(r, std::string("diff.") + kind) == 1U, kind);
    }
    std::set<std::string> named;
    for (const auto& d : r._differences) {
        named.insert(d.substr(0, d.find(' ')));
    }
    BOOST_CHECK((named == std::set<std::string>{"missing", "extra", "value", "type", "ttl"}));
    // 25 keys on the target, then the one the source alone holds.
    BOOST_CHECK_EQUAL(count(r, "keys-checked"), 26U);

    // LIMIT caps the names, not the counts.
    redis_migrate_runner limited(
        args({"verify", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "LIMIT", "2"}), w.hooks());
    r = limited.run();
    BOOST_CHECK_EQUAL(r._differences.size(), 2U);
    BOOST_CHECK_EQUAL(count(r, "differences"), 5U);

    // A source that refuses DUMP is compared by type-specific reads.
    src._refuse_dump = true;
    redis_migrate_runner by_type(args({"verify", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2"}),
                                 w.hooks());
    r = by_type.run();
    BOOST_REQUIRE_MESSAGE(r._error.empty(), r._error);
    BOOST_CHECK_EQUAL(count(r, "differences"), 5U);
    src._refuse_dump = false;

    // SAMPLE checks about that many keys a side.
    for (int i = 0; i < 400; ++i) {
        const auto k = "bulk" + std::to_string(i);
        src._dbs[0][k] = entry{str("b"), 0};
        dst._dbs[0][k] = entry{str("b"), 0};
    }
    redis_migrate_runner sample(
        args({"verify", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2", "SAMPLE", "40"}), w.hooks());
    r = sample.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_GT(count(r, "keys-checked"), 5U);
    BOOST_CHECK_LT(count(r, "keys-checked"), 200U);
}

BOOST_AUTO_TEST_CASE(a_copy_carries_the_function_libraries) {
    world w;
    auto& src = w.server(1);
    auto& dst = w.server(2);
    src._functions["mylib"] = k_lib;
    src._dbs[0]["k"] = entry{str("v"), 0};
    redis_migrate_runner run(args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:2"}), w.hooks());
    auto r = run.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "functions-copied"), 1U);
    BOOST_CHECK_EQUAL(dst._functions.at("mylib"), k_lib);

    // A target without functions counts them as refused and goes on.
    auto& old = w.server(3);
    old._no_functions = true;
    redis_migrate_runner to_old(args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:3"}),
                                w.hooks());
    r = to_old.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "functions-refused"), 1U);
    BOOST_CHECK_EQUAL(count(r, "keys-written"), 1U);

    // A target that refuses the source's payload (Kythira and Redis each
    // dump libraries in their own format) gets each library's code.
    auto& other = w.server(4);
    other._foreign_function_dumps = true;
    redis_migrate_runner to_other(args({"copy", "FROM", "127.0.0.1:1", "TO", "127.0.0.1:4"}),
                                  w.hooks());
    r = to_other.run();
    BOOST_REQUIRE(r._error.empty());
    BOOST_CHECK_EQUAL(count(r, "functions-copied"), 1U);
    BOOST_CHECK_EQUAL(other._functions.at("mylib"), k_lib);
}
