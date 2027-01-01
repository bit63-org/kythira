// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Client-side caching's pieces (.kiro/specs/redis-general-data-types/
/// task 46, redis_tracking.hpp): `CLIENT TRACKING` and `CACHING` answer
/// as Redis 7.4 does (every error text below was read from Redis 7.4.12),
/// and the leader's and gateway's tables keep what the design says.

#define BOOST_TEST_MODULE redis_tracking_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_tracking.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

using namespace kythira::redis_tracking;
using namespace std::chrono_literals;

namespace {

/// The error `CLIENT TRACKING <args>` answers from `current`, or "" when
/// it is taken.
auto refusal(const std::vector<std::string>& args, const mode& current = {}) -> std::string {
    auto r = parse(args, current, [](std::uint64_t id) { return id == 7; });
    if (auto* why = std::get_if<std::string>(&r)) {
        return *why;
    }
    return "";
}

auto taken(const std::vector<std::string>& args, const mode& current = {}) -> mode {
    auto r = parse(args, current, [](std::uint64_t id) { return id == 7; });
    BOOST_REQUIRE(std::holds_alternative<mode>(r));
    return std::get<mode>(r);
}

}  // namespace

BOOST_AUTO_TEST_CASE(tracking_options_are_refused_as_redis_refuses_them) {
    BOOST_TEST(refusal({"maybe"}) == "syntax error");
    BOOST_TEST(refusal({"on", "nonsense"}) == "syntax error");
    BOOST_TEST(refusal({"on", "redirect"}) == "syntax error");
    BOOST_TEST(refusal({"on", "prefix", "a"}) == "PREFIX option requires BCAST mode to be enabled");
    BOOST_TEST(refusal({"on", "bcast", "optin"}) ==
               "OPTIN and OPTOUT are not compatible with BCAST");
    BOOST_TEST(refusal({"on", "optin", "optout"}) ==
               "You can't specify both OPTIN mode and OPTOUT mode");
    BOOST_TEST(refusal({"on", "redirect", "x"}) == "value is not an integer or out of range");
    BOOST_TEST(refusal({"off", "redirect", "x"}) == "value is not an integer or out of range");
    BOOST_TEST(refusal({"on", "redirect", "999999"}) ==
               "The client ID you want redirect to does not exist");
    BOOST_TEST(refusal({"on", "redirect", "0"}) ==
               "The client ID you want redirect to does not exist");
    BOOST_TEST(refusal({"on", "redirect", "7", "redirect", "7"}) ==
               "A client can only redirect to a single other client");
    BOOST_TEST(refusal({"on", "bcast", "prefix", "ab", "prefix", "a"}) ==
               "Prefix 'ab' overlaps with another provided prefix 'a'. Prefixes for a single "
               "client must not overlap.");

    const auto bcast = taken({"on", "bcast", "prefix", "a"});
    BOOST_TEST(refusal({"on", "bcast", "prefix", "ab"}, bcast) ==
               "Prefix 'ab' overlaps with an existing prefix 'a'. Prefixes for a single client "
               "must not overlap.");
    BOOST_TEST(refusal({"on", "optin"}, bcast) ==
               "You can't switch BCAST mode on/off before disabling tracking for this client, "
               "and then re-enabling it with a different mode.");
    const auto optin = taken({"on", "optin"});
    BOOST_TEST(refusal({"on", "optout"}, optin) ==
               "You can't switch OPTIN/OPTOUT mode before disabling tracking for this client, "
               "and then re-enabling it with a different mode.");
}

BOOST_AUTO_TEST_CASE(tracking_modes_replace_and_prefixes_add_up) {
    const auto plain = taken({"ON", "REDIRECT", "7", "NOLOOP"});
    BOOST_TEST(plain._on);
    BOOST_TEST(plain._redirect == 7U);
    BOOST_TEST(plain._noloop);
    BOOST_TEST((flags(plain) == std::vector<std::string>{"on", "noloop"}));
    // Turning it on again replaces the options, as enableTracking does.
    const auto again = taken({"on"}, plain);
    BOOST_TEST(again._redirect == 0U);
    BOOST_TEST(!again._noloop);
    // BCAST without a prefix takes every key; prefixes given later add up.
    const auto all = taken({"on", "bcast"});
    BOOST_TEST((all._prefixes == std::set<std::string>{""}));
    const auto two = taken({"on", "bcast", "prefix", "b"}, taken({"on", "bcast", "prefix", "a"}));
    BOOST_TEST((two._prefixes == std::set<std::string>{"a", "b"}));
    BOOST_TEST((flags(two) == std::vector<std::string>{"on", "bcast"}));
    BOOST_TEST(!taken({"off"}, two)._on);
    BOOST_TEST((flags(mode{}) == std::vector<std::string>{"off"}));
}

BOOST_AUTO_TEST_CASE(caching_answers_as_redis_and_decides_what_is_remembered) {
    mode off;
    BOOST_TEST(caching(off, "yes").value() ==
               "CLIENT CACHING can be called only when the client is in tracking mode with OPTIN "
               "or OPTOUT mode enabled");
    auto optin = taken({"on", "optin"});
    BOOST_TEST(caching(optin, "no").value() ==
               "CLIENT CACHING NO is only valid when tracking is enabled in OPTOUT mode.");
    BOOST_TEST(caching(optin, "maybe").value() == "syntax error");
    BOOST_TEST(!remembers(optin));
    BOOST_TEST(!caching(optin, "YES").has_value());
    BOOST_TEST(remembers(optin));
    BOOST_TEST((flags(optin) == std::vector<std::string>{"on", "optin", "caching-yes"}));
    auto optout = taken({"on", "optout"});
    BOOST_TEST(caching(optout, "yes").value() ==
               "CLIENT CACHING YES is only valid when tracking is enabled in OPTIN mode.");
    BOOST_TEST(remembers(optout));
    BOOST_TEST(!caching(optout, "no").has_value());
    BOOST_TEST(!remembers(optout));
    BOOST_TEST((flags(optout) == std::vector<std::string>{"on", "optout", "caching-no"}));
    BOOST_TEST(!remembers(taken({"on", "bcast"})));
    BOOST_TEST(remembers(taken({"on"})));
}

BOOST_AUTO_TEST_CASE(a_leader_tells_each_gateway_of_the_keys_it_registered) {
    leader_table<std::uint64_t> t;
    const auto now = clock::now();
    const std::vector<std::string> ab{"a", "b"};
    t.track("g1", 1, 5, ab, now + 10s);
    t.track("g2", 1, 5, std::vector<std::string>{"b"}, now + 10s);
    t.track_prefixes("g3", {"c"}, now + 10s);
    const std::vector<std::string> written{"b", "cat", "z"};
    auto hit = t.modified(std::uint64_t{1}, written, now);
    BOOST_TEST(hit.size() == 3U);
    BOOST_TEST((hit["g1"] == std::vector<std::string>{"b"}));
    BOOST_TEST((hit["g2"] == std::vector<std::string>{"b"}));
    BOOST_TEST((hit["g3"] == std::vector<std::string>{"cat"}));
    // Registrations last until their lease: a write under another group
    // or an expired one tells nobody (prefixes still match).
    BOOST_TEST(t.modified(std::uint64_t{2}, std::vector<std::string>{"a"}, now).empty());
    BOOST_TEST(t.term_of("g1", 1, now).value() == 5U);
    // A new term starts the group's keys afresh.
    t.track("g1", 1, 6, std::vector<std::string>{"c"}, now + 10s);
    BOOST_TEST(t.term_of("g1", 1, now).value() == 6U);
    BOOST_TEST(!t.modified(std::uint64_t{1}, std::vector<std::string>{"a"}, now).contains("g1"));
    BOOST_TEST(t.renew("g1", now + 20s, now));
    BOOST_TEST(!t.renew("nobody", now + 20s, now));
    BOOST_TEST(t.endpoints(now).size() == 3U);
    BOOST_TEST(t.endpoints(now + 15s).size() == 1U);  // only g1 was renewed
    BOOST_TEST(!t.term_of("g2", 1, now + 15s).has_value());
    t.track_prefixes("g1", {}, now + 10s);
    BOOST_TEST(t.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_gateway_forgets_keys_once_it_invalidated_them) {
    gateway_table<std::uint64_t, std::uint64_t> t;
    const std::vector<std::string> ab{"a", "b"};
    t.note_registered(1, 3, 5, ab);
    BOOST_TEST(t.registered(1, "a", 3));
    BOOST_TEST(!t.registered(1, "a", 2));  // another leader: register again
    BOOST_TEST(!t.registered(1, "c", 3));
    t.remember("a", 10);
    t.remember("a", 11);
    t.remember("a", 11);
    t.remember("b", 10);
    BOOST_TEST(t.keys() == 2U);
    BOOST_TEST(t.items() == 3U);
    auto out = t.invalidated(std::vector<std::string>{"a", "zzz"});
    BOOST_TEST(out.size() == 2U);
    BOOST_TEST((out[10] == std::vector<std::string>{"a"}));
    BOOST_TEST((out[11] == std::vector<std::string>{"a"}));
    BOOST_TEST(t.invalidated(std::vector<std::string>{"a"}).empty());
    BOOST_TEST(t.items() == 1U);
    // Keys nobody holds stop being renewed; a lost group names its keys.
    t.prune();
    BOOST_TEST(!t.tracked("a"));
    BOOST_TEST(t.tracked("b"));
    BOOST_TEST((t.drop_group(1) == std::vector<std::string>{"b"}));
    BOOST_TEST(t.groups().empty());
    t.remember("c", 12);
    t.forget(12);
    BOOST_TEST(t.keys() == 1U);  // connection 10 still holds b
    t.forget(10);
    BOOST_TEST(t.keys() == 0U);
    BOOST_TEST(t.items() == 0U);
}

BOOST_AUTO_TEST_CASE(invalidation_messages_are_redis_bytes) {
    const std::vector<std::string> keys{"k1", "key2"};
    BOOST_TEST(push(&keys) == ">2\r\n$10\r\ninvalidate\r\n*2\r\n$2\r\nk1\r\n$4\r\nkey2\r\n");
    BOOST_TEST(push(nullptr) == ">2\r\n$10\r\ninvalidate\r\n_\r\n");
    BOOST_TEST(message(&keys) ==
               "*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n*2\r\n$2\r\nk1\r\n$4\r\n"
               "key2\r\n");
    BOOST_TEST(message(nullptr) == "*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n$-1\r\n");
    BOOST_TEST(redirect_broken(42) == ">2\r\n$21\r\ntracking-redir-broken\r\n:42\r\n");
    BOOST_TEST(under({"a", "bc"}, "bcd"));
    BOOST_TEST(!under({"a", "bc"}, "b"));
    BOOST_TEST(under({""}, "anything"));
}
