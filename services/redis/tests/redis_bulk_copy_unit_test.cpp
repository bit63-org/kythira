// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_bulk_copy_unit_test.cpp
/// @brief The pieces of `KYTHIRA.MIGRATE FROM` that need no server
///        (.kiro/specs/redis-migration-tooling/ task 7; Requirements
///        7.1-7.5): the option parser, endpoints, Redis Cluster key slots
///        and `CLUSTER SLOTS` replies, `MOVED`/`ASK` redirects, the
///        keyspace-notification flags and messages, the type-by-type
///        fallback reads, the pacer, and the pipelined client over a
///        scripted link (replies split one byte at a time).

#define BOOST_TEST_MODULE redis_bulk_copy_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_bulk_copy.hpp>

#include <string>
#include <variant>
#include <vector>

using namespace kythira;

namespace {

auto parse(std::vector<std::string> argv) -> std::variant<redis_copy_options, std::string> {
    argv.insert(argv.begin(), {"KYTHIRA.MIGRATE", "FROM"});
    return parse_redis_copy_from(argv);
}

auto error_of(const std::variant<redis_copy_options, std::string>& r) -> std::string {
    return std::holds_alternative<std::string>(r) ? std::get<std::string>(r) : std::string();
}

/// A server that answers from a script, `chunk` bytes per read.
class scripted_link final : public redis_psync_link {
public:
    explicit scripted_link(std::string script, std::size_t chunk)
        : _in(std::move(script)), _chunk(chunk) {}

    void write(std::string_view bytes) override { _written.append(bytes); }

    auto read_some(std::span<char> out) -> std::size_t override {
        if (_pos == _in.size()) {
            return 0;  // the server closed the connection
        }
        const auto n = std::min({out.size(), _chunk, _in.size() - _pos});
        std::copy_n(_in.data() + _pos, n, out.data());
        _pos += n;
        return n;
    }

    auto wait_readable(std::chrono::milliseconds) -> bool override { return _pos < _in.size(); }

    [[nodiscard]] auto written() const -> const std::string& { return _written; }

private:
    std::string _in;
    std::size_t _chunk;
    std::size_t _pos = 0;
    std::string _written;
};

auto bulk_array(const std::vector<std::string>& items) -> redis_reply {
    std::vector<redis_reply> e;
    for (const auto& i : items) {
        e.push_back(redis_reply::bulk(i));
    }
    return redis_reply::array(std::move(e));
}

auto slot_range(std::int64_t lo, std::int64_t hi, const std::string& host, std::int64_t port)
    -> redis_reply {
    return redis_reply::array(
        {redis_reply::integer(lo), redis_reply::integer(hi),
         redis_reply::array(
             {redis_reply::bulk(host), redis_reply::integer(port), redis_reply::bulk("id")}),
         redis_reply::array({redis_reply::bulk("replica"), redis_reply::integer(port + 1000),
                             redis_reply::bulk("id2")})});
}

}  // namespace

BOOST_AUTO_TEST_CASE(endpoints) {
    auto a = redis_parse_endpoint("cache.example:6379");
    BOOST_REQUIRE(a);
    BOOST_TEST(a->first == "cache.example");
    BOOST_TEST(a->second == 6379);
    auto b = redis_parse_endpoint("[::1]:7000");
    BOOST_REQUIRE(b);
    BOOST_TEST(b->first == "::1");
    BOOST_TEST(b->second == 7000);
    for (const char* bad : {"", "host", ":6379", "host:", "host:0", "host:65536", "host:12x",
                            "[::1:7000", "[]:7000"}) {
        BOOST_TEST_INFO(bad);
        BOOST_TEST(!redis_parse_endpoint(bad));
    }
}

BOOST_AUTO_TEST_CASE(options_defaults_and_every_option) {
    auto d = parse({"10.0.0.1:6379"});
    BOOST_REQUIRE(std::holds_alternative<redis_copy_options>(d));
    const auto& o = std::get<redis_copy_options>(d);
    BOOST_TEST(o._endpoint._host == "10.0.0.1");
    BOOST_TEST(o._endpoint._port == 6379);
    BOOST_TEST(o._db == 0);
    BOOST_TEST(o._count == 1000U);
    BOOST_TEST(o._keys_per_second == 0U);
    BOOST_TEST(o._bytes_per_second == 0U);
    BOOST_TEST((o._on_conflict == redis_on_conflict::replace));
    BOOST_TEST((o._notify == redis_copy_notify::automatic));
    BOOST_TEST(!o._prefix);
    BOOST_TEST(!o._wait);

    auto f = parse({"src:6380", "user",        "app",    "password", "s3cret", "tls",  "cacert",
                    "/ca.pem",  "cert",        "/c.pem", "key",      "/k.pem", "db",   "3",
                    "match",    "user:*",      "count",  "500",      "rate",   "2000", "bytes",
                    "1048576",  "on-conflict", "skip",   "prefix",   "old:",   "new:", "notify",
                    "enable",   "threshold",   "10",     "wait"});
    BOOST_REQUIRE_MESSAGE(std::holds_alternative<redis_copy_options>(f), error_of(f));
    const auto& g = std::get<redis_copy_options>(f);
    BOOST_TEST(*g._endpoint._user == "app");
    BOOST_TEST(*g._endpoint._password == "s3cret");
    BOOST_TEST(g._endpoint._tls);
    BOOST_TEST(g._endpoint._ca_file == "/ca.pem");
    BOOST_TEST(g._endpoint._cert_file == "/c.pem");
    BOOST_TEST(g._endpoint._key_file == "/k.pem");
    BOOST_TEST(g._db == 3);
    BOOST_TEST(g._match == "user:*");
    BOOST_TEST(g._count == 500U);
    BOOST_TEST(g._keys_per_second == 2000U);
    BOOST_TEST(g._bytes_per_second == 1048576U);
    BOOST_TEST((g._on_conflict == redis_on_conflict::skip));
    BOOST_REQUIRE(g._prefix);
    BOOST_TEST(g._prefix->first == "old:");
    BOOST_TEST(g._prefix->second == "new:");
    BOOST_TEST((g._notify == redis_copy_notify::enable));
    BOOST_TEST(g._threshold == 10U);
    BOOST_TEST(g._wait);
}

BOOST_AUTO_TEST_CASE(options_refused) {
    BOOST_TEST(error_of(parse_redis_copy_from({"KYTHIRA.MIGRATE", "FROM"})) ==
               "ERR wrong number of arguments for 'kythira.migrate|from' command");
    BOOST_TEST(error_of(parse({"nohost"})) == "ERR the source must be host:port");
    BOOST_TEST(error_of(parse({"h:1", "COUNT", "0"})) == "ERR COUNT must be 1 to 100000");
    BOOST_TEST(error_of(parse({"h:1", "COUNT", "100001"})) == "ERR COUNT must be 1 to 100000");
    BOOST_TEST(error_of(parse({"h:1", "DB", "x"})) == "ERR DB must be a database number");
    BOOST_TEST(error_of(parse({"h:1", "RATE", "-1"})) == "ERR RATE must be keys per second");
    BOOST_TEST(error_of(parse({"h:1", "BYTES", "1k"})) == "ERR BYTES must be bytes per second");
    BOOST_TEST(error_of(parse({"h:1", "ON-CONFLICT", "merge"})) ==
               "ERR ON-CONFLICT must be replace, skip or fail");
    BOOST_TEST(error_of(parse({"h:1", "NOTIFY", "yes"})) ==
               "ERR NOTIFY must be auto, enable or off");
    BOOST_TEST(error_of(parse({"h:1", "THRESHOLD", "lots"})) ==
               "ERR THRESHOLD must be a key count");
    BOOST_TEST(error_of(parse({"h:1", "USER", "a"})) == "ERR USER needs PASSWORD");
    BOOST_TEST(error_of(parse({"h:1", "TLS", "CERT", "c"})) == "ERR CERT and KEY go together");
    BOOST_TEST(error_of(parse({"h:1", "CACERT", "ca"})) ==
               "ERR CACERT, CERT, KEY and INSECURE need TLS");
    BOOST_TEST(error_of(parse({"h:1", "PREFIX", "only-one"})) == "ERR syntax error");
    BOOST_TEST(error_of(parse({"h:1", "MATCH"})) == "ERR syntax error");
    BOOST_TEST(error_of(parse({"h:1", "BOGUS"})) == "ERR syntax error");
    BOOST_TEST(error_of(parse({"h:1", "PREFIX", "a", "b", "VERIFY"})) ==
               "ERR VERIFY compares keys by name; it cannot follow PREFIX");
    auto verified = parse({"h:1", "VERIFY"});
    BOOST_REQUIRE_EQUAL(error_of(verified), "");
    BOOST_TEST(std::get<redis_copy_options>(verified)._verify);
}

BOOST_AUTO_TEST_CASE(notify_names_round_trip) {
    for (auto n :
         {redis_copy_notify::automatic, redis_copy_notify::enable, redis_copy_notify::off}) {
        auto back = parse_redis_copy_notify(redis_copy_notify_name(n));
        BOOST_REQUIRE(back);
        BOOST_TEST((*back == n));
    }
    BOOST_TEST((*parse_redis_copy_notify("AUTO") == redis_copy_notify::automatic));
}

BOOST_AUTO_TEST_CASE(key_slots_match_redis_cluster) {
    // Values from `CLUSTER KEYSLOT` on Redis 7.
    BOOST_TEST(redis_key_slot("") == 0);
    BOOST_TEST(redis_key_slot("foo") == 12182);
    BOOST_TEST(redis_key_slot("bar") == 5061);
    BOOST_TEST(redis_key_slot("123456789") == 12739);
    // A hash tag picks the slot; an empty tag or no closing brace does not.
    BOOST_TEST(redis_key_slot("{user1000}.following") == redis_key_slot("user1000"));
    BOOST_TEST(redis_key_slot("{user1000}.followers") == redis_key_slot("user1000"));
    BOOST_TEST(redis_key_slot("foo{}{bar}") == redis_key_slot("foo{}{bar}"));
    BOOST_TEST(redis_key_slot("foo{}{bar}") != redis_key_slot("bar"));
    BOOST_TEST(redis_key_slot("foo{{bar}}zap") == redis_key_slot("{bar"));
    BOOST_TEST(redis_key_slot("{bar") != redis_key_slot("bar"));
}

BOOST_AUTO_TEST_CASE(cluster_slots_to_shards) {
    // Three primaries; the second serves two ranges; the third has no
    // address of its own and is reached at the host the copier dialled.
    const auto reply = redis_reply::array({
        slot_range(10923, 16383, "", 7002),
        slot_range(0, 5460, "10.0.0.1", 7000),
        slot_range(5461, 8000, "10.0.0.2", 7001),
        slot_range(8001, 10922, "10.0.0.2", 7001),
    });
    const auto shards = redis_cluster_shards(reply, "seed");
    BOOST_REQUIRE(shards.size() == 3U);
    BOOST_TEST(shards[0]._host == "10.0.0.1");
    BOOST_TEST(shards[0]._port == 7000);
    BOOST_TEST(shards[1]._host == "10.0.0.2");
    BOOST_TEST(shards[1]._slots.size() == 2U);
    BOOST_TEST(shards[2]._host == "seed");
    BOOST_TEST(shards[2]._port == 7002);
    BOOST_TEST(*redis_shard_of(shards, 0) == 0U);
    BOOST_TEST(*redis_shard_of(shards, 9000) == 1U);
    BOOST_TEST(*redis_shard_of(shards, 16383) == 2U);
    BOOST_TEST(redis_cluster_shards(redis_reply::error("ERR This instance has cluster support "
                                                       "disabled"),
                                    "seed")
                   .empty());
    const auto partial =
        redis_cluster_shards(redis_reply::array({slot_range(0, 100, "a", 1)}), "s");
    BOOST_TEST(!redis_shard_of(partial, 101));
}

BOOST_AUTO_TEST_CASE(redirects) {
    auto m = redis_parse_redirect(redis_reply::error("MOVED 3999 127.0.0.1:6381"));
    BOOST_REQUIRE(m);
    BOOST_TEST(!m->_ask);
    BOOST_TEST(m->_host == "127.0.0.1");
    BOOST_TEST(m->_port == 6381);
    auto a = redis_parse_redirect(redis_reply::error("ASK 3999 [fe80::1]:6382"));
    BOOST_REQUIRE(a);
    BOOST_TEST(a->_ask);
    BOOST_TEST(a->_host == "fe80::1");
    BOOST_TEST(!redis_parse_redirect(redis_reply::error("ERR unknown command")));
    BOOST_TEST(!redis_parse_redirect(redis_reply::bulk("MOVED 1 h:1")));
    BOOST_TEST(!redis_parse_redirect(redis_reply::error("MOVED 1 nowhere")));
}

BOOST_AUTO_TEST_CASE(notification_flags) {
    BOOST_TEST(redis_notify_covers_writes("KA"));
    BOOST_TEST(redis_notify_covers_writes("AKE"));
    BOOST_TEST(redis_notify_covers_writes("Kg$lshzxetd"));
    BOOST_TEST(!redis_notify_covers_writes(""));
    BOOST_TEST(!redis_notify_covers_writes("EA"));          // keyevent only
    BOOST_TEST(!redis_notify_covers_writes("Kx"));          // expiries only
    BOOST_TEST(!redis_notify_covers_writes("Kg$lshzxet"));  // no `d`
}

BOOST_AUTO_TEST_CASE(keyspace_messages) {
    auto k = redis_keyspace_key(
        bulk_array({"pmessage", "__keyspace@0__:*", "__keyspace@0__:user:1", "set"}));
    BOOST_REQUIRE(k);
    BOOST_TEST(*k == "user:1");
    // A key may itself hold `__:`.
    BOOST_TEST(*redis_keyspace_key(bulk_array({"pmessage", "p", "__keyspace@12__:a__:b", "del"})) ==
               "a__:b");
    BOOST_TEST(!redis_keyspace_key(bulk_array({"psubscribe", "__keyspace@0__:*"})));
    BOOST_TEST(!redis_keyspace_key(bulk_array({"pmessage", "p", "__keyevent@0__:set", "user:1"})));
    BOOST_TEST(!redis_keyspace_key(bulk_array({"message", "c", "__keyspace@0__:k", "set"})));
}

BOOST_AUTO_TEST_CASE(fallback_reads) {
    BOOST_TEST((*redis_copy_fallback_read("string", "k") == std::vector<std::string>{"GET", "k"}));
    BOOST_TEST(
        (*redis_copy_fallback_read("hash", "k") == std::vector<std::string>{"HGETALL", "k"}));
    BOOST_TEST(
        (*redis_copy_fallback_read("set", "k") == std::vector<std::string>{"SMEMBERS", "k"}));
    BOOST_TEST((*redis_copy_fallback_read("list", "k") ==
                std::vector<std::string>{"LRANGE", "k", "0", "-1"}));
    for (const char* t : {"zset", "stream", "ReJSON-RL", "none"}) {
        BOOST_TEST_INFO(t);
        BOOST_TEST(!redis_copy_fallback_read(t, "k"));
    }

    auto s = redis_copy_fallback_value("string", redis_reply::bulk("v"));
    BOOST_REQUIRE(s);
    BOOST_TEST((s->_kind == rdb_value_kind::string));
    BOOST_TEST(s->_string == "v");
    auto h = redis_copy_fallback_value("hash", bulk_array({"f1", "v1", "f2", "v2"}));
    BOOST_REQUIRE(h);
    BOOST_TEST((h->_kind == rdb_value_kind::hash));
    BOOST_REQUIRE(h->_fields.size() == 2U);
    BOOST_TEST(h->_fields[1]._field == "f2");
    BOOST_TEST(h->_fields[1]._value == "v2");
    auto st = redis_copy_fallback_value("set", bulk_array({"a", "b"}));
    BOOST_REQUIRE(st);
    BOOST_TEST((st->_kind == rdb_value_kind::set));
    BOOST_TEST(st->_elements.size() == 2U);
    auto l = redis_copy_fallback_value("list", bulk_array({"x", "y", "x"}));
    BOOST_REQUIRE(l);
    BOOST_TEST((l->_kind == rdb_value_kind::list));
    BOOST_TEST((l->_elements == std::vector<std::string>{"x", "y", "x"}));
    // A key that went away between TYPE and the read.
    BOOST_TEST(!redis_copy_fallback_value("string", redis_reply::null()));
    BOOST_TEST(!redis_copy_fallback_value("list", bulk_array({})));
    BOOST_TEST(!redis_copy_fallback_value("string", redis_reply::error("WRONGTYPE x")));
}

BOOST_AUTO_TEST_CASE(pacer) {
    const redis_copy_pacer off(0, 1000);
    BOOST_TEST(off.wait_ms(1000000, 1000) == 0U);
    const redis_copy_pacer p(100, 1000);  // 100 per second from t=1000ms
    BOOST_TEST(p.wait_ms(0, 1000) == 0U);
    BOOST_TEST(p.wait_ms(50, 1000) == 500U);
    BOOST_TEST(p.wait_ms(50, 1200) == 300U);
    BOOST_TEST(p.wait_ms(50, 1600) == 0U);
    BOOST_TEST(p.wait_ms(200, 2500) == 500U);
}

BOOST_AUTO_TEST_CASE(pipelined_client_over_any_split) {
    const std::string script =
        "+OK\r\n"
        ":-1\r\n"
        "$5\r\nhello\r\n"
        "*2\r\n$1\r\n0\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n"
        "-ERR DUMP is disabled\r\n"
        "*4\r\n$8\r\npmessage\r\n$1\r\np\r\n$16\r\n__keyspace@0__:k\r\n$3\r\nset\r\n";
    for (const std::size_t chunk : {std::size_t{1}, std::size_t{3}, std::size_t{4096}}) {
        BOOST_TEST_CONTEXT("chunk " << chunk) {
            scripted_link link(script, chunk);
            redis_remote_client c(link);
            BOOST_TEST(c.call({"AUTH", "pw"})._text == "OK");
            auto replies = c.pipeline({{"PTTL", "k"}, {"GET", "k"}, {"SCAN", "0"}});
            BOOST_REQUIRE(replies.size() == 3U);
            BOOST_TEST(replies[0]._integer == -1);
            BOOST_TEST(replies[1]._text == "hello");
            BOOST_TEST(replies[2]._elements[0]._text == "0");
            BOOST_TEST(replies[2]._elements[1]._elements.size() == 2U);
            auto err = c.read();
            BOOST_TEST(err.is_error());
            BOOST_TEST(err._text == "ERR DUMP is disabled");
            auto pushed = c.poll(std::chrono::milliseconds(0));
            BOOST_REQUIRE(pushed);
            BOOST_TEST(*redis_keyspace_key(*pushed) == "k");
            BOOST_TEST(!c.poll(std::chrono::milliseconds(0)));
            // The server hanging up is a retryable link error.
            try {
                (void)c.read();
                BOOST_FAIL("read past the end of the script");
            } catch (const redis_psync_error& e) {
                BOOST_TEST(e.retry());
            }
            BOOST_TEST(
                link.written().starts_with("*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n*2\r\n$4\r\nPTTL"));
        }
    }
}

BOOST_AUTO_TEST_CASE(options_for_a_copy_out) {
    auto to =
        parse_redis_copy_from({"KYTHIRA.MIGRATE", "TO", "target:6379", "MATCH", "a*", "WAIT"});
    BOOST_REQUIRE(std::holds_alternative<redis_copy_options>(to));
    BOOST_TEST(std::get<redis_copy_options>(to)._out);
    BOOST_TEST(!std::get<redis_copy_options>(parse({"h:1"}))._out);
    BOOST_TEST(error_of(parse_redis_copy_from({"KYTHIRA.MIGRATE", "to"})) ==
               "ERR wrong number of arguments for 'kythira.migrate|to' command");
    BOOST_TEST(error_of(parse_redis_copy_from({"KYTHIRA.MIGRATE", "TO", "x"})) ==
               "ERR the target must be host:port");
    for (const char* opt : {"NOTIFY", "THRESHOLD"}) {
        BOOST_TEST(error_of(parse_redis_copy_from({"KYTHIRA.MIGRATE", "TO", "h:1", opt, "1"})) ==
                   "ERR NOTIFY and THRESHOLD are for KYTHIRA.MIGRATE FROM");
    }
}

BOOST_AUTO_TEST_CASE(restore_version_refusals) {
    BOOST_TEST(redis_restore_version_refused("ERR DUMP payload version or checksum are wrong"));
    BOOST_TEST(redis_restore_version_refused("ERR Bad data format"));
    BOOST_TEST(!redis_restore_version_refused("BUSYKEY Target key name already exists."));
    BOOST_TEST(!redis_restore_version_refused("NOPERM this user has no permissions"));
}

BOOST_AUTO_TEST_CASE(temporary_names_keep_the_slot) {
    for (const std::string key : {"plain", "{user1}.cart", "a{b"}) {
        BOOST_TEST_CONTEXT(key) {
            auto t = redis_copy_temp_key(key, "abc", true);
            BOOST_REQUIRE(t);
            BOOST_TEST(*t != key);
            BOOST_TEST(t->find("kythira-copy-abc") != std::string::npos);
            BOOST_TEST(redis_key_slot(*t) == redis_key_slot(key));
        }
    }
    BOOST_TEST(*redis_copy_temp_key("plain", "t", true) == "{plain}.kythira-copy-t");
    BOOST_TEST(*redis_copy_temp_key("{u}k", "t", true) == "{u}k.kythira-copy-t");
    // A standalone target has no slots: the key with a suffix.
    BOOST_TEST(*redis_copy_temp_key("x}y", "t", false) == "x}y.kythira-copy-t");
    // Braces that make every suffix move the key: no temporary name.
    for (const char* key : {"", "x}y", "{}tail", "a{}b}"}) {
        BOOST_TEST_INFO(key);
        BOOST_TEST(!redis_copy_temp_key(key, "t", true));
    }
}

BOOST_AUTO_TEST_CASE(type_by_type_writes) {
    using cmds = std::vector<std::vector<std::string>>;
    BOOST_TEST((redis_copy_fallback_writes("k", rdb_value::make_string("v"), 2) ==
                cmds{{"SET", "k", "v"}}));
    BOOST_TEST((redis_copy_fallback_writes("k", rdb_value::make_list({"a", "b", "c"}), 2) ==
                cmds{{"RPUSH", "k", "a", "b"}, {"RPUSH", "k", "c"}}));
    BOOST_TEST((redis_copy_fallback_writes("k", rdb_value::make_set({"a"}), 0) ==
                cmds{{"SADD", "k", "a"}}));
    BOOST_TEST((redis_copy_fallback_writes(
                    "k", rdb_value::make_hash({{"f", "1", 0}, {"g", "2", 0}, {"h", "3", 0}}), 2) ==
                cmds{{"HSET", "k", "f", "1", "g", "2"}, {"HSET", "k", "h", "3"}}));
    // Field deadlines follow, one HPEXPIREAT per deadline.
    BOOST_TEST((redis_copy_fallback_writes(
                    "k",
                    rdb_value::make_hash(
                        {{"f", "1", 7000}, {"g", "2", 0}, {"h", "3", 5000}, {"i", "4", 7000}}),
                    8) == cmds{{"HSET", "k", "f", "1", "g", "2", "h", "3", "i", "4"},
                               {"HPEXPIREAT", "k", "5000", "FIELDS", "1", "h"},
                               {"HPEXPIREAT", "k", "7000", "FIELDS", "2", "f", "i"}}));
    // A stream: each entry with its ID, then XSETID for the metadata; an
    // empty one is made by an XADD that keeps nothing.
    rdb_stream st;
    st._entries = {{{1, 1}, {"a", "1"}}, {{2, 0}, {"b", "2", "c", "3"}}};
    st._last_id = {5, 0};
    st._entries_added = 3;
    st._max_deleted_id = {1, 5};
    BOOST_TEST((redis_copy_fallback_writes("k", rdb_value::make_stream(st), 2) ==
                cmds{{"XADD", "k", "1-1", "a", "1"},
                     {"XADD", "k", "2-0", "b", "2", "c", "3"},
                     {"XSETID", "k", "5-0", "ENTRIESADDED", "3", "MAXDELETEDID", "1-5"}}));
    st._entries.clear();
    BOOST_TEST((redis_copy_fallback_writes("k", rdb_value::make_stream(st), 2) ==
                cmds{{"XADD", "k", "MAXLEN", "0", "0-1", "f", "v"},
                     {"XSETID", "k", "5-0", "ENTRIESADDED", "3", "MAXDELETEDID", "1-5"}}));
}
