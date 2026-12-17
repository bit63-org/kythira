// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_psync_unit_test.cpp
/// @brief The replica side of the replication protocol against a scripted
///        primary (.kiro/specs/redis-migration-tooling/ task 5;
///        Requirements 5.1-5.3).
///
/// The scripted primary hands its bytes out in chunks of a chosen size (one
/// byte at a time, too), so every framing boundary is crossed: the
/// handshake, a `$<length>` snapshot and a disk-less `$EOF:` one with the
/// stream right behind the mark, the stream's offsets, `GETACK`, a resume
/// with `+CONTINUE`, refusals, and the `REPLICAOF` parser.

#define BOOST_TEST_MODULE redis_psync_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_peer.hpp>
#include <kythira/redis/redis_psync.hpp>
#include <kythira/redis/redis_rdb_file.hpp>

#include <deque>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef KYTHIRA_REDIS_RDB_GOLDEN_DIR
#error "KYTHIRA_REDIS_RDB_GOLDEN_DIR must name services/redis/tests/golden/rdb"
#endif

using namespace kythira;

namespace {

/// A primary that answers from a script, `chunk` bytes per read.
class scripted_link final : public redis_psync_link {
public:
    explicit scripted_link(std::string script, std::size_t chunk = 1U << 20U)
        : _in(std::move(script)), _chunk(chunk) {}

    void write(std::string_view bytes) override { _written.append(bytes); }

    auto read_some(std::span<char> out) -> std::size_t override {
        if (_pos == _in.size()) {
            throw std::runtime_error("end of script");
        }
        const auto n = std::min({out.size(), _chunk, _in.size() - _pos});
        std::copy_n(_in.data() + _pos, n, out.data());
        _pos += n;
        return n;
    }

    auto wait_readable(std::chrono::milliseconds) -> bool override { return _pos < _in.size(); }

    void append(std::string_view more) { _in.append(more); }
    [[nodiscard]] auto written() const -> const std::string& { return _written; }

private:
    std::string _in;
    std::size_t _chunk;
    std::size_t _pos = 0;
    std::string _written;
};

auto resp(const std::vector<std::string>& argv) -> std::string {
    std::string out = "*" + std::to_string(argv.size()) + "\r\n";
    for (const auto& a : argv) {
        out += "$" + std::to_string(a.size()) + "\r\n" + a + "\r\n";
    }
    return out;
}

auto golden(const std::string& name) -> std::string {
    std::ifstream in(std::filesystem::path(KYTHIRA_REDIS_RDB_GOLDEN_DIR) / name, std::ios::binary);
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

/// Keys the reader finds in a snapshot.
auto read_keys(rdb_byte_source& src) -> std::size_t {
    rdb_reader reader(src);
    std::size_t keys = 0;
    while (auto r = reader.next()) {
        if (std::holds_alternative<rdb_key>(*r)) {
            ++keys;
        }
    }
    return keys;
}

const std::string k_replid = "8b7c1e2f9a0d3c4b5a6f7e8d9c0b1a2f3e4d5c6b";
const std::string k_mark = "0123456789abcdef0123456789abcdef01234567";

auto keys_in(const std::string& rdb) -> std::size_t {
    rdb_memory_source src(rdb);
    return read_keys(src);
}

auto handshake_replies() -> std::string {
    return "+PONG\r\n+OK\r\n+OK\r\n";
}

}  // namespace

BOOST_AUTO_TEST_CASE(full_sync_with_length_then_stream) {
    const auto rdb = golden("redis-8.4.rdb");
    const auto stream = resp({"SELECT", "0"}) + resp({"SET", "k", "v"}) + resp({"MULTI"}) +
                        resp({"INCR", "n"}) + resp({"EXEC"}) + resp({"PING"}) +
                        resp({"REPLCONF", "GETACK", "*"});
    for (std::size_t chunk :
         {std::size_t{1}, std::size_t{7}, std::size_t{4096}, std::size_t{1} << 20U}) {
        scripted_link link(handshake_replies() + "+FULLRESYNC " + k_replid + " 1000\r\n\n\n$" +
                               std::to_string(rdb.size()) + "\r\n" + rdb + stream,
                           chunk);
        redis_psync_client c(link);
        const auto start = c.handshake({}, 6380, "", -1);
        BOOST_TEST(start._full);
        BOOST_TEST(start._replid == k_replid);
        BOOST_TEST(start._offset == 1000);
        BOOST_TEST(read_keys(c.rdb()) == keys_in(rdb));
        c.finish_rdb();
        std::int64_t offset = start._offset;
        std::vector<std::string> names;
        while (auto cmd = c.next(std::chrono::milliseconds{0})) {
            names.push_back(cmd->_argv.front());
            offset += static_cast<std::int64_t>(cmd->_bytes);
        }
        BOOST_TEST(names == (std::vector<std::string>{"SELECT", "SET", "MULTI", "INCR", "EXEC",
                                                      "PING", "REPLCONF"}),
                   boost::test_tools::per_element());
        BOOST_TEST(offset == 1000 + static_cast<std::int64_t>(stream.size()));
        BOOST_TEST(c.offset() == offset);
        c.ack(offset);
        BOOST_TEST(link.written() == resp({"PING"}) + resp({"REPLCONF", "listening-port", "6380"}) +
                                         resp({"REPLCONF", "capa", "eof", "capa", "psync2"}) +
                                         resp({"PSYNC", "?", "-1"}) +
                                         resp({"REPLCONF", "ACK", std::to_string(offset)}));
    }
}

BOOST_AUTO_TEST_CASE(diskless_snapshot_ends_at_the_mark) {
    const auto rdb = golden("valkey-9.0.rdb");
    const auto stream = resp({"SET", "after", "mark"}) + resp({"DEL", "x"});
    for (std::size_t chunk : {std::size_t{1}, std::size_t{3}, std::size_t{39}, std::size_t{40},
                              std::size_t{41}, std::size_t{65536}, std::size_t{1} << 20U}) {
        scripted_link link(handshake_replies() + "+FULLRESYNC " + k_replid +
                               " 0\r\n$EOF:" + k_mark + "\r\n" + rdb + k_mark + stream,
                           chunk);
        redis_psync_client c(link);
        (void)c.handshake({}, 6380, "", -1);
        BOOST_TEST(read_keys(c.rdb()) == keys_in(rdb));
        c.finish_rdb();
        auto first = c.next(std::chrono::milliseconds{0});
        BOOST_REQUIRE(first);
        BOOST_TEST(first->_argv == (std::vector<std::string>{"SET", "after", "mark"}),
                   boost::test_tools::per_element());
        auto second = c.next(std::chrono::milliseconds{0});
        BOOST_REQUIRE(second);
        BOOST_TEST(second->_argv.front() == "DEL");
        BOOST_TEST(!c.next(std::chrono::milliseconds{0}));
        BOOST_TEST(c.offset() == static_cast<std::int64_t>(stream.size()));
    }
}

BOOST_AUTO_TEST_CASE(a_reader_that_stops_early_is_drained) {
    // finish_rdb() consumes whatever the reader did not, in both framings.
    const std::string body(1000, 'x');
    {
        scripted_link link(handshake_replies() + "+FULLRESYNC " + k_replid + " 5\r\n$" +
                           std::to_string(body.size()) + "\r\n" + body + resp({"PING"}));
        redis_psync_client c(link);
        (void)c.handshake({}, 1, "", -1);
        std::array<std::uint8_t, 10> some{};
        BOOST_TEST(c.rdb().read_some(some) == 10U);
        c.finish_rdb();
        BOOST_TEST(c.next(std::chrono::milliseconds{0})->_argv.front() == "PING");
    }
    {
        scripted_link link(handshake_replies() + "+FULLRESYNC " + k_replid +
                               " 5\r\n$EOF:" + k_mark + "\r\n" + body + k_mark + resp({"PING"}),
                           13);
        redis_psync_client c(link);
        (void)c.handshake({}, 1, "", -1);
        std::array<std::uint8_t, 10> some{};
        BOOST_TEST(c.rdb().read_some(some) > 0U);  // a short read is fine
        c.finish_rdb();
        BOOST_TEST(c.next(std::chrono::milliseconds{0})->_argv.front() == "PING");
    }
}

BOOST_AUTO_TEST_CASE(resume_continues_after_the_offset) {
    scripted_link link("+PONG\r\n+OK\r\n+OK\r\n+OK\r\n+CONTINUE " + std::string(40, 'f') + "\r\n" +
                       resp({"SET", "a", "1"}));
    redis_psync_client c(link);
    redis_replicaof_options o;
    o._user = "repl";
    o._password = "secret";
    const auto start = c.handshake(o, 7000, k_replid, 41);
    BOOST_TEST(!start._full);
    BOOST_TEST(start._replid == std::string(40, 'f'));
    BOOST_TEST(start._offset == 41);
    BOOST_TEST(link.written() == resp({"PING"}) + resp({"AUTH", "repl", "secret"}) +
                                     resp({"REPLCONF", "listening-port", "7000"}) +
                                     resp({"REPLCONF", "capa", "eof", "capa", "psync2"}) +
                                     resp({"PSYNC", k_replid, "42"}));
    auto cmd = c.next(std::chrono::milliseconds{0});
    BOOST_REQUIRE(cmd);
    BOOST_TEST(c.offset() == 41 + static_cast<std::int64_t>(cmd->_bytes));
}

BOOST_AUTO_TEST_CASE(the_replica_names_itself_and_reads_the_primary_info) {
    const std::string info = "# Server\r\nredis_version:7.0.15\r\nrun_id:x\r\n";
    // Redis 7.0 refuses CLIENT SETINFO; the handshake goes on regardless.
    scripted_link link(
        "+PONG\r\n-ERR unknown subcommand 'SETINFO'\r\n"
        "-ERR unknown subcommand 'SETINFO'\r\n$" +
        std::to_string(info.size()) + "\r\n" + info + "\r\n+OK\r\n+OK\r\n+CONTINUE\r\n");
    redis_psync_client c(link);
    redis_psync_hello hello;
    hello._introduction = redis_peer_introduction("1.2 3");
    hello._ask_info = true;
    const auto start = c.handshake({}, 6380, k_replid, 9, hello);
    BOOST_TEST(start._info == info);
    BOOST_TEST(redis_peer_describe(redis_detect_peer(start._info, "h", false)) == "redis 7.0.15");
    BOOST_TEST(link.written() ==
               resp({"PING"}) + resp({"CLIENT", "SETINFO", "LIB-NAME", "kythira-migrate"}) +
                   resp({"CLIENT", "SETINFO", "LIB-VER", "1.2-3"}) + resp({"INFO", "server"}) +
                   resp({"REPLCONF", "listening-port", "6380"}) +
                   resp({"REPLCONF", "capa", "eof", "capa", "psync2"}) +
                   resp({"PSYNC", k_replid, "10"}));
}

BOOST_AUTO_TEST_CASE(an_info_refusal_leaves_the_info_empty) {
    scripted_link link("+PONG\r\n-NOPERM no INFO for you\r\n" + std::string("+OK\r\n+OK\r\n") +
                       "+CONTINUE\r\n");
    redis_psync_client c(link);
    redis_psync_hello hello;
    hello._ask_info = true;
    const auto start = c.handshake({}, 1, k_replid, 9, hello);
    BOOST_TEST(start._info.empty());
    BOOST_TEST(start._replid == k_replid);
}

BOOST_AUTO_TEST_CASE(continue_without_a_new_replid_keeps_the_old_one) {
    scripted_link link(handshake_replies() + "+CONTINUE\r\n");
    redis_psync_client c(link);
    const auto start = c.handshake({}, 1, k_replid, 9);
    BOOST_TEST(start._replid == k_replid);
}

BOOST_AUTO_TEST_CASE(refusals) {
    {
        scripted_link link("-NOAUTH Authentication required.\r\n-WRONGPASS invalid\r\n");
        redis_psync_client c(link);
        redis_replicaof_options o;
        o._password = "bad";
        BOOST_CHECK_EXCEPTION(
            c.handshake(o, 0, "", -1), redis_psync_error, [](const redis_psync_error& e) {
                return !e.retry() && std::string(e.what()).find("AUTH") != std::string::npos;
            });
    }
    {
        scripted_link link(handshake_replies() + "-LOADING Redis is loading\r\n");
        redis_psync_client c(link);
        BOOST_CHECK_EXCEPTION(c.handshake({}, 1, "", -1), redis_psync_error,
                              [](const redis_psync_error& e) { return e.retry(); });
    }
    {
        // An old primary without PSYNC.
        scripted_link link(handshake_replies() + "-ERR unknown command 'PSYNC'\r\n");
        redis_psync_client c(link);
        BOOST_CHECK_EXCEPTION(c.handshake({}, 1, "", -1), redis_psync_error,
                              [](const redis_psync_error& e) { return !e.retry(); });
    }
    {
        scripted_link link(handshake_replies() + "+FULLRESYNC short 1\r\n");
        redis_psync_client c(link);
        BOOST_CHECK_THROW(c.handshake({}, 1, "", -1), redis_psync_error);
    }
    {
        // A stream that is not commands.
        scripted_link link(handshake_replies() + "+CONTINUE\r\n+OK\r\n");
        redis_psync_client c(link);
        (void)c.handshake({}, 1, k_replid, 1);
        BOOST_CHECK_THROW((void)c.next(std::chrono::milliseconds{0}), redis_psync_error);
    }
    {
        // The primary failing the sync before the snapshot.
        scripted_link link(handshake_replies() + "+FULLRESYNC " + k_replid +
                           " 1\r\n\n-ERR fork failed\r\n");
        redis_psync_client c(link);
        (void)c.handshake({}, 1, "", -1);
        BOOST_CHECK_THROW((void)c.rdb(), redis_psync_error);
    }
}

BOOST_AUTO_TEST_CASE(a_partial_command_waits_for_the_rest) {
    const auto set = resp({"SET", "key", "value"});
    scripted_link link(handshake_replies() + "+CONTINUE\r\n" + set.substr(0, 10));
    redis_psync_client c(link);
    (void)c.handshake({}, 1, k_replid, 0);
    BOOST_TEST(!c.next(std::chrono::milliseconds{0}));
    BOOST_TEST(c.offset() == 0);
    link.append(set.substr(10));
    auto cmd = c.next(std::chrono::milliseconds{0});
    BOOST_REQUIRE(cmd);
    BOOST_TEST(cmd->_bytes == set.size());
}

BOOST_AUTO_TEST_CASE(classify) {
    BOOST_TEST((redis_psync_classify({"ping"}) == redis_psync_action::skip));
    BOOST_TEST((redis_psync_classify({"REPLCONF", "GETACK", "*"}) == redis_psync_action::getack));
    BOOST_TEST((redis_psync_classify({"REPLCONF", "ACK", "1"}) == redis_psync_action::skip));
    BOOST_TEST((redis_psync_classify({"select", "1"}) == redis_psync_action::select));
    BOOST_TEST((redis_psync_classify({"MULTI"}) == redis_psync_action::multi));
    BOOST_TEST((redis_psync_classify({"exec"}) == redis_psync_action::exec));
    BOOST_TEST((redis_psync_classify({"SET", "a", "b"}) == redis_psync_action::apply));
}

BOOST_AUTO_TEST_CASE(parse_replicaof) {
    auto no_one = parse_redis_replicaof({"REPLICAOF", "no", "one"});
    BOOST_REQUIRE(std::holds_alternative<redis_replicaof_command>(no_one));
    BOOST_TEST(std::get<redis_replicaof_command>(no_one)._no_one);

    auto full =
        parse_redis_replicaof({"SLAVEOF", "primary.example", "6379", "USER", "repl", "PASSWORD",
                               "pw", "TLS", "CACERT", "ca.pem", "CERT", "c.pem", "KEY", "k.pem"});
    BOOST_REQUIRE(std::holds_alternative<redis_replicaof_command>(full));
    const auto& o = std::get<redis_replicaof_command>(full)._options;
    BOOST_TEST(o._host == "primary.example");
    BOOST_TEST(o._port == 6379);
    BOOST_TEST(*o._user == "repl");
    BOOST_TEST(*o._password == "pw");
    BOOST_TEST(o._tls);
    BOOST_TEST(o._ca_file == "ca.pem");
    BOOST_TEST(o._key_file == "k.pem");

    const auto error = [](std::vector<std::string> argv) {
        auto r = parse_redis_replicaof(argv);
        return std::holds_alternative<std::string>(r) ? std::get<std::string>(r) : std::string{};
    };
    BOOST_TEST(error({"REPLICAOF", "h"}) ==
               "ERR wrong number of arguments for 'replicaof' command");
    BOOST_TEST(error({"REPLICAOF", "h", "0"}) == "ERR Invalid master port");
    BOOST_TEST(error({"REPLICAOF", "h", "70000"}) == "ERR Invalid master port");
    BOOST_TEST(error({"REPLICAOF", "h", "x"}) == "ERR Invalid master port");
    BOOST_TEST(error({"REPLICAOF", "h", "1", "BOGUS"}) == "ERR syntax error");
    BOOST_TEST(error({"REPLICAOF", "h", "1", "USER", "u"}) == "ERR USER needs PASSWORD");
    BOOST_TEST(error({"REPLICAOF", "h", "1", "TLS", "CERT", "c"}) ==
               "ERR CERT and KEY go together");
    BOOST_TEST(error({"REPLICAOF", "h", "1", "CACERT", "c"}) ==
               "ERR CACERT, CERT, KEY and INSECURE need TLS");
}

BOOST_AUTO_TEST_CASE(info_replication) {
    redis_replica_status r;
    r._host = "10.0.0.1";
    r._port = 6379;
    r._state = "connected";
    r._link_up = true;
    r._offset = 1234;
    r._replid = k_replid;
    r._last_io_ms = 9000;
    const auto text = redis_replica_info(r, 12500);
    BOOST_TEST(text.find("role:slave\r\n") != std::string::npos);
    BOOST_TEST(text.find("master_link_status:up\r\n") != std::string::npos);
    BOOST_TEST(text.find("master_last_io_seconds_ago:3\r\n") != std::string::npos);
    BOOST_TEST(text.find("slave_repl_offset:1234\r\n") != std::string::npos);
    BOOST_TEST(text.find("master_replid:" + k_replid) != std::string::npos);
    r._link_up = false;
    r._down_since_ms = 10000;
    BOOST_TEST(redis_replica_info(r, 12500).find("master_link_down_since_seconds:2\r\n") !=
               std::string::npos);
}
