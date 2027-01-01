// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_acl_unit_test.cpp
/// @brief ACL tests (.kiro/specs/redis-compatible-kv/ task 4,
///        Requirements 10.1-10.7, 11.1-11.5).

#define BOOST_TEST_MODULE redis_acl_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_acl.hpp>

#include <string>
#include <vector>

using namespace kythira;

namespace {

// Small iteration counts keep the suite fast; the format is what is under
// test, not the cost.
constexpr std::uint32_t test_iters = 1000;

auto load_acl(redis_acl& acl) -> void {
    std::string text =
        "# comment line\n"
        "\n"
        "user farm " +
        redis_acl::hash_secret("farm-secret", test_iters) +
        " read_write sccache/ \n"
        "user reader " +
        redis_acl::hash_secret("reader-secret", test_iters) +
        " read_only sccache/\n"
        "user ops " +
        redis_acl::hash_secret("ops-secret", test_iters) +
        " admin * cert=CN=ops.example\n"
        "user nokeys " +
        redis_acl::hash_secret("nokeys-secret", test_iters) +
        " read_write\n"
        "user off disabled read_write sccache/\n"
        "user open nopass read_only public/ cert=CN=open.example\n";
    acl.reload(text);
}

}  // namespace

BOOST_AUTO_TEST_CASE(hash_and_verify_round_trip, *boost::unit_test::timeout(30)) {
    auto record = redis_acl::hash_secret("hunter2", test_iters);
    BOOST_CHECK(record.rfind("pbkdf2-sha256$1000$", 0) == 0);
    BOOST_CHECK(redis_acl::verify_secret(record, "hunter2"));
    BOOST_CHECK(!redis_acl::verify_secret(record, "hunter3"));
    BOOST_CHECK(!redis_acl::verify_secret(record, ""));
    // Two hashes of the same secret differ (fresh salt each time).
    BOOST_CHECK(record != redis_acl::hash_secret("hunter2", test_iters));
    // Malformed records never verify.
    BOOST_CHECK(!redis_acl::verify_secret("pbkdf2-sha256$0$abcd$abcd", "hunter2"));
    BOOST_CHECK(!redis_acl::verify_secret("plain:hunter2", "hunter2"));
    BOOST_CHECK(!redis_acl::verify_secret("pbkdf2-sha256$1000$!!!!$abcd", "hunter2"));
}

BOOST_AUTO_TEST_CASE(authenticate_accepts_only_correct_pairs, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    load_acl(acl);
    auto id = acl.authenticate("farm", "farm-secret");
    BOOST_REQUIRE(id.has_value());
    BOOST_CHECK_EQUAL(id->_user, "farm");
    BOOST_CHECK(id->_role == redis_role::read_write);
    BOOST_CHECK(id->_key_prefixes == (std::vector<std::string>{"sccache/"}));

    BOOST_CHECK(!acl.authenticate("farm", "wrong").has_value());
    BOOST_CHECK(!acl.authenticate("nobody", "farm-secret").has_value());
    BOOST_CHECK(!acl.authenticate("off", "anything").has_value());
}

// Audit H1: a `nopass` user is certificate-only. AUTH with any password —
// empty, arbitrary, or the user's own name — must be refused, or anyone who
// can reach the plaintext listener gets that user's role.
BOOST_AUTO_TEST_CASE(nopass_user_rejects_password_auth, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    acl.reload("user ops nopass admin * cert=CN=ops\n");
    BOOST_CHECK(!acl.authenticate("ops", "").has_value());
    BOOST_CHECK(!acl.authenticate("ops", "x").has_value());
    BOOST_CHECK(!acl.authenticate("ops", "ops").has_value());

    // The certificate path still works.
    auto id = acl.authenticate_certificate("CN=ops");
    BOOST_REQUIRE(id.has_value());
    BOOST_CHECK_EQUAL(id->_user, "ops");
    BOOST_CHECK(id->_role == redis_role::admin);

    // A table built directly (bypassing the parser) is held to the same rule.
    redis_acl direct({redis_acl_user{"raw", "", true, redis_role::admin, {""}, {}}});
    BOOST_CHECK(!direct.authenticate("raw", "").has_value());
    BOOST_CHECK(!direct.authenticate("raw", "anything").has_value());
}

BOOST_AUTO_TEST_CASE(parse_rejects_nopass_without_cert, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_THROW(redis_acl::parse("user ops nopass admin *\n"), redis_acl_parse_error);
    BOOST_CHECK_NO_THROW(redis_acl::parse("user ops nopass admin * cert=CN=ops\n"));
    // `disabled` needs no certificate: nobody can authenticate as it anyway.
    BOOST_CHECK_NO_THROW(redis_acl::parse("user off disabled read_only\n"));
}

BOOST_AUTO_TEST_CASE(certificate_subject_maps_to_user, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    load_acl(acl);
    auto id = acl.authenticate_certificate("CN=ops.example");
    BOOST_REQUIRE(id.has_value());
    BOOST_CHECK_EQUAL(id->_user, "ops");
    BOOST_CHECK(id->_role == redis_role::admin);
    BOOST_CHECK(!acl.authenticate_certificate("CN=stranger").has_value());
}

BOOST_AUTO_TEST_CASE(authorize_by_role_and_prefix, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    load_acl(acl);
    auto farm = *acl.authenticate("farm", "farm-secret");
    auto reader = *acl.authenticate("reader", "reader-secret");
    auto ops = *acl.authenticate("ops", "ops-secret");
    auto nokeys = *acl.authenticate("nokeys", "nokeys-secret");

    BOOST_CHECK(redis_acl::authorize(farm, "SET", {"sccache/abc"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(farm, "GET", {"sccache/abc"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(farm, "SET", {"other/abc"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(farm, "INFO", {}) == acl_decision::deny_command);

    BOOST_CHECK(redis_acl::authorize(reader, "GET", {"sccache/abc"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(reader, "SET", {"sccache/abc"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(reader, "DEL", {"sccache/abc"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(reader, "PING", {}) == acl_decision::allow);

    BOOST_CHECK(redis_acl::authorize(ops, "INFO", {}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(ops, "SET", {"anything"}) == acl_decision::allow);

    // A user with no prefixes may run key-less commands but reach no key.
    BOOST_CHECK(redis_acl::authorize(nokeys, "PING", {}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(nokeys, "GET", {"sccache/abc"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(nokeys, "GET", {""}) == acl_decision::deny_key);

    // Commands outside the closure are command denials.
    BOOST_CHECK(redis_acl::authorize(ops, "PFSELFTEST", {}) == acl_decision::deny_command);
}

BOOST_AUTO_TEST_CASE(parse_rejects_malformed_lines, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_THROW(redis_acl::parse("user\n"), redis_acl_parse_error);
    BOOST_CHECK_THROW(redis_acl::parse("account a nopass read_only\n"), redis_acl_parse_error);
    BOOST_CHECK_THROW(redis_acl::parse("user a plaintext read_only\n"), redis_acl_parse_error);
    BOOST_CHECK_THROW(redis_acl::parse("user a nopass god\n"), redis_acl_parse_error);
    BOOST_CHECK_THROW(redis_acl::parse("user a nopass read_only cert=\n"), redis_acl_parse_error);
    BOOST_CHECK_THROW(redis_acl::parse("user a disabled read_only\nuser a disabled admin\n"),
                      redis_acl_parse_error);
    // The error names the line.
    try {
        (void)redis_acl::parse("user a disabled read_only\n\nuser b disabled nope\n");
        BOOST_FAIL("expected parse error");
    } catch (const redis_acl_parse_error& e) {
        BOOST_CHECK(std::string(e.what()).find("line 3") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(reload_failure_keeps_prior_table, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    load_acl(acl);
    BOOST_CHECK_THROW(acl.reload("user broken\n"), redis_acl_parse_error);
    BOOST_CHECK(acl.authenticate("farm", "farm-secret").has_value());

    // A successful reload swaps in the new table wholesale.
    acl.reload("user solo nopass read_only x/ cert=CN=solo\n");
    BOOST_CHECK(!acl.authenticate("farm", "farm-secret").has_value());
    BOOST_CHECK(acl.authenticate_certificate("CN=solo").has_value());
}

BOOST_AUTO_TEST_CASE(empty_acl_denies_everyone, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    BOOST_CHECK(acl.empty());
    BOOST_CHECK(!acl.authenticate("anyone", "anything").has_value());
}

BOOST_AUTO_TEST_CASE(role_names_round_trip, *boost::unit_test::timeout(30)) {
    BOOST_CHECK(parse_redis_role("read_only") == redis_role::read_only);
    BOOST_CHECK(parse_redis_role("rw") == redis_role::read_write);
    BOOST_CHECK(parse_redis_role("admin") == redis_role::admin);
    BOOST_CHECK(!parse_redis_role("root").has_value());
    BOOST_CHECK_EQUAL(redis_role_name(redis_role::read_write), "read_write");
}

// IAM task 21 (Requirement 13.1): `auth=` is a reserved attribute, like
// `cert=`, not the key prefix it was before (redis-gateway-module task 1
// pinned that reading here). An `auth=iam` user has no password, whatever
// its record says; `auth=both` keeps it.
BOOST_AUTO_TEST_CASE(auth_attribute_is_reserved_not_a_key_prefix, *boost::unit_test::timeout(30)) {
    redis_acl acl;
    acl.reload("user farm " + redis_acl::hash_secret("farm-secret", test_iters) +
               " read_write auth=iam sccache/\n" + "user both " +
               redis_acl::hash_secret("both-secret", test_iters) +
               " read_only sccache/ auth=both\n" + "user plain " +
               redis_acl::hash_secret("plain-secret", test_iters) + " read_only sccache/\n" +
               "user explicit " + redis_acl::hash_secret("explicit-secret", test_iters) +
               " read_only sccache/ auth=password\n");

    const auto users =
        redis_acl::parse("user farm " + redis_acl::hash_secret("farm-secret", test_iters) +
                         " read_write auth=iam sccache/\n");
    BOOST_REQUIRE_EQUAL(users.size(), 1U);
    BOOST_CHECK(users[0]._key_prefixes == (std::vector<std::string>{"sccache/"}));
    BOOST_CHECK(users[0]._auth == kythira::redis_auth_mode::iam);

    BOOST_CHECK(!acl.authenticate("farm", "farm-secret").has_value());
    BOOST_CHECK(acl.auth_mode_of("farm") == kythira::redis_auth_mode::iam);
    auto farm = acl.identity_of("farm");
    BOOST_REQUIRE(farm.has_value());
    BOOST_CHECK(farm->_key_prefixes == (std::vector<std::string>{"sccache/"}));

    BOOST_CHECK(acl.authenticate("both", "both-secret").has_value());
    BOOST_CHECK(acl.auth_mode_of("both") == kythira::redis_auth_mode::both);
    BOOST_CHECK(acl.authenticate("plain", "plain-secret").has_value());
    BOOST_CHECK(acl.auth_mode_of("plain") == kythira::redis_auth_mode::password);
    BOOST_CHECK(acl.auth_mode_of("explicit") == kythira::redis_auth_mode::password);
    BOOST_CHECK(!acl.auth_mode_of("nobody").has_value());
}

BOOST_AUTO_TEST_CASE(auth_attribute_rejects_repeated_and_unknown_values,
                     *boost::unit_test::timeout(30)) {
    const auto secret = redis_acl::hash_secret("s", test_iters);
    BOOST_CHECK_THROW(
        (void)redis_acl::parse("user u " + secret + " read_only p/ auth=iam auth=iam"),
        kythira::redis_acl_parse_error);
    BOOST_CHECK_THROW(
        (void)redis_acl::parse("user u " + secret + " read_only p/ auth=iam auth=password"),
        kythira::redis_acl_parse_error);
    BOOST_CHECK_THROW((void)redis_acl::parse("user u " + secret + " read_only p/ auth=IAM"),
                      kythira::redis_acl_parse_error);
    BOOST_CHECK_THROW((void)redis_acl::parse("user u " + secret + " read_only p/ auth="),
                      kythira::redis_acl_parse_error);
    BOOST_CHECK_THROW((void)redis_acl::parse("user u " + secret + " read_only p/ auth=token"),
                      kythira::redis_acl_parse_error);
    // A bad edit keeps the table in force.
    redis_acl acl;
    acl.reload("user u " + secret + " read_only p/\n");
    BOOST_CHECK_THROW(acl.reload("user u " + secret + " read_only p/ auth=nope\n"),
                      kythira::redis_acl_parse_error);
    BOOST_CHECK(acl.authenticate("u", "s").has_value());
}

// `nopass` and `disabled` for a user that is not `password`: no `cert=` is
// needed, and `disabled` means no password rather than no login. An older
// gateway refuses a `disabled` user outright, which is how an IAM-only user
// stays IAM-only while the gateways roll (Requirement 13.1).
BOOST_AUTO_TEST_CASE(an_iam_user_needs_no_password_and_disabled_keeps_it_iam_only,
                     *boost::unit_test::timeout(30)) {
    redis_acl acl;
    acl.reload(
        "user a nopass read_only p/ auth=iam\nuser b disabled read_write p/ auth=iam\n"
        "user c disabled read_only p/\nuser d disabled read_only p/ auth=both\n");
    BOOST_CHECK(acl.identity_of("a").has_value());
    BOOST_CHECK(acl.identity_of("b").has_value());
    BOOST_CHECK(acl.auth_mode_of("b") == kythira::redis_auth_mode::iam);
    BOOST_CHECK(!acl.authenticate("b", "disabled").has_value());
    BOOST_CHECK(!acl.identity_of("c").has_value());
    BOOST_CHECK(!acl.auth_mode_of("c").has_value());
    BOOST_CHECK(acl.identity_of("d").has_value());
    BOOST_CHECK(!acl.authenticate("d", "").has_value());
    // A password user with `nopass` still needs a certificate.
    BOOST_CHECK_THROW((void)redis_acl::parse("user e nopass read_only p/\n"),
                      kythira::redis_acl_parse_error);
}

// ── categories, single commands, scopes, mutable prefixes ──────────────────
// (.kiro/specs/redis-general-data-types/ task 5, Requirements 5.2, 15.1-15.3)

namespace {
auto only_user(const std::string& rest) -> redis_identity {
    auto users = redis_acl::parse("user u disabled " + rest + "\n");
    BOOST_REQUIRE_EQUAL(users.size(), 1U);
    return redis_identity_of(users[0]);
}
}  // namespace

BOOST_AUTO_TEST_CASE(roles_are_category_sets, *boost::unit_test::timeout(30)) {
    // Every shipped command: the role grants it exactly when the category
    // set the documentation gives for the role does.
    const auto ro = only_user("read_only *");
    const auto rw = only_user("read_write *");
    const auto ad = only_user("admin *");
    const auto ro_rules = only_user("admin * +@all -@write -@admin -@dangerous");
    const auto rw_rules = only_user("admin * +@all -@admin -@dangerous");
    for (const auto& c : k_redis_commands) {
        if (c.status != redis_command_status::shipped || c.name == "KYTHIRA.ADVISE" ||
            c.name == "KYTHIRA.INSTALL" || c.name == "KYTHIRA.TXN" || c.name == "EVAL" ||
            c.name == "EVALSHA" || c.name == "SCRIPT" || c.name == "FUNCTION" ||
            c.name == "FCALL") {
            continue;
        }
        BOOST_TEST_CONTEXT(c.name) {
            BOOST_CHECK_EQUAL(redis_acl::command_allowed(ro, c.name),
                              redis_acl::command_allowed(ro_rules, c.name));
            BOOST_CHECK_EQUAL(redis_acl::command_allowed(rw, c.name),
                              redis_acl::command_allowed(rw_rules, c.name));
            BOOST_CHECK(redis_acl::command_allowed(ad, c.name));
        }
    }
    // A script or function may write, SCRIPT changes the cache every client
    // shares and FUNCTION the library catalog, so they are in the read_write
    // set although their categories (@scripting @slow) name no write; the
    // _RO forms stay in read_only.
    for (const auto* name : {"EVAL", "EVALSHA", "SCRIPT", "FUNCTION", "FCALL"}) {
        BOOST_TEST_CONTEXT(name) {
            BOOST_CHECK(!redis_acl::command_allowed(ro, name));
            BOOST_CHECK(redis_acl::command_allowed(rw, name));
            BOOST_CHECK(redis_acl::command_allowed(ad, name));
        }
    }
    BOOST_CHECK(redis_acl::command_allowed(ro, "EVAL_RO"));
    BOOST_CHECK(redis_acl::command_allowed(ro, "EVALSHA_RO"));
    BOOST_CHECK(redis_acl::command_allowed(ro, "FCALL_RO"));
    // The internal hop is in the read_write set whatever its categories.
    BOOST_CHECK(redis_acl::command_allowed(rw, "KYTHIRA.TXN"));
    BOOST_CHECK(!redis_acl::command_allowed(ro, "KYTHIRA.TXN"));
}

BOOST_AUTO_TEST_CASE(later_command_rules_win, *boost::unit_test::timeout(30)) {
    const auto u = only_user("read_only app: +@write -set -SETEX +incr");
    BOOST_CHECK(redis_acl::authorize(u, "INCR", {"app:n"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "APPEND", {"app:n"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "SET", {"app:n"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(u, "SETEX", {"app:n"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(u, "GET", {"app:n"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "INFO", {}) == acl_decision::deny_command);

    const auto v = only_user("admin * nocommands +@read +@connection");
    BOOST_CHECK(redis_acl::authorize(v, "GET", {"k"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(v, "PING", {}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(v, "SET", {"k"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(v, "INFO", {}) == acl_decision::deny_command);

    // allcommands never reaches a command this build does not ship. A rule
    // naming one that Redis knows is accepted and matches nothing (a line
    // written for another server parses, Requirement 25.3); a name no
    // server knows is refused at parse time.
    const auto w = only_user("admin * allcommands +pfselftest");
    BOOST_CHECK(redis_acl::authorize(w, "PFSELFTEST", {}) == acl_decision::deny_command);
    BOOST_CHECK_THROW(redis_acl::parse("user w disabled admin * allcommands +shutdwon\n"),
                      redis_acl_parse_error);
    // Categories with no command yet are accepted and match nothing.
    const auto x = only_user("read_only * -@pubsub -@sortedset");
    BOOST_CHECK(redis_acl::authorize(x, "GET", {"k"}) == acl_decision::allow);
}

BOOST_AUTO_TEST_CASE(read_and_write_scopes, *boost::unit_test::timeout(30)) {
    const auto u = only_user("read_write %R~shared:* %W~inbox: ~own:");
    // Reads need a read scope, writes a write scope, and a write that
    // returns the old value needs both.
    BOOST_CHECK(redis_acl::authorize(u, "GET", {"shared:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "SET", {"shared:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "SET", {"inbox:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "GET", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "INCR", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "GETDEL", {"own:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "EXPIRE", {"inbox:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "SET", {"inbox:a"},
                                     redis_key_access::read | redis_key_access::write) ==
                acl_decision::deny_key);
    // Metadata reads accept either scope. The TTL family is a read, as in
    // Redis (key spec `RO ACCESS`).
    BOOST_CHECK(redis_acl::authorize(u, "TTL", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "TTL", {"shared:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "TYPE", {"inbox:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "EXISTS", {"shared:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "EXISTS", {"other:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "MGET", {"shared:a", "own:b"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "MGET", {"shared:a", "inbox:b"}) == acl_decision::deny_key);
    // XGROUP's keyed subcommands insert, update or delete (Redis 7.4 key
    // specs `RW INSERT`/`UPDATE`/`DELETE`), so they need a write scope; a
    // read scope alone is refused, though the container has no flags.
    for (const char* sub : {"XGROUP|CREATE", "XGROUP|SETID", "XGROUP|DESTROY",
                            "XGROUP|CREATECONSUMER", "XGROUP|DELCONSUMER"}) {
        BOOST_CHECK_MESSAGE(redis_acl::authorize(u, sub, {"shared:a"}) == acl_decision::deny_key,
                            sub);
        BOOST_CHECK_MESSAGE(redis_acl::authorize(u, sub, {"inbox:a"}) == acl_decision::allow, sub);
    }
    // HyperLogLogs as Redis's ACL sees them (key specs `RW INSERT`, `RW
    // ACCESS`, and for PFMERGE `RW ACCESS INSERT` then `RO ACCESS`): PFADD
    // only writes, PFCOUNT only reads, PFMERGE reads and writes its
    // destination and reads its sources. SETBIT reads and writes.
    BOOST_CHECK(redis_acl::authorize(u, "PFADD", {"inbox:a"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "PFADD", {"shared:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "PFCOUNT", {"shared:a", "own:b"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "PFCOUNT", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "PFMERGE", {"own:a", "shared:b"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "PFMERGE", {"inbox:a", "shared:b"}) ==
                acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "PFMERGE", {"own:a", "inbox:b"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "SETBIT", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "SETBIT", {"own:a"}) == acl_decision::allow);
    // PFMERGE naming only its destination checks no key: Redis's second
    // key spec is then an empty range, which fails its key extraction
    // (Redis 7.2-8 and Valkey 8 allow it, found by the access-string
    // probes).
    BOOST_CHECK(redis_acl::authorize(u, "PFMERGE", {"other:a"}) == acl_decision::allow);
    // XINFO's subcommands read (key spec `RO ACCESS`).
    BOOST_CHECK(redis_acl::authorize(u, "XINFO|CONSUMERS", {"inbox:a"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "XINFO|STREAM", {"shared:a"}) == acl_decision::allow);

    const auto all = only_user("read_only allkeys");
    BOOST_CHECK(redis_acl::authorize(all, "GET", {"anything"}) == acl_decision::allow);
    const auto rw = only_user("read_only %RW~a:");
    BOOST_CHECK(redis_acl::authorize(rw, "GET", {"a:1"}) == acl_decision::allow);
}

BOOST_AUTO_TEST_CASE(mutable_prefixes, *boost::unit_test::timeout(30)) {
    const auto u = only_user("read_write * mutable~counters:* mutable~app:");
    BOOST_CHECK(redis_acl::key_is_mutable(u, "counters:x"));
    BOOST_CHECK(redis_acl::key_is_mutable(u, "app:"));
    BOOST_CHECK(!redis_acl::key_is_mutable(u, "sccache/x"));
    BOOST_CHECK(!redis_acl::key_is_mutable(only_user("admin *"), "x"));
    // A mutable prefix grants no access by itself.
    const auto v = only_user("read_write mutable~app:");
    BOOST_CHECK(redis_acl::authorize(v, "SET", {"app:x"}) == acl_decision::deny_key);
}

BOOST_AUTO_TEST_CASE(new_syntax_refuses_what_it_cannot_honour, *boost::unit_test::timeout(30)) {
    for (const auto* bad : {"read_only ~a*b", "read_only %R~a?", "read_only %X~a", "read_only %R",
                            "read_only +@nosuch", "read_only +nosuch", "read_only +client|list",
                            "read_only mutable~[ab]"}) {
        BOOST_TEST_CONTEXT(bad) {
            BOOST_CHECK_THROW((void)redis_acl::parse(std::string("user u disabled ") + bad + "\n"),
                              redis_acl_parse_error);
        }
    }
}

BOOST_AUTO_TEST_CASE(channel_permissions, *boost::unit_test::timeout(30)) {
    // Redis 7's default: no channel without a grant.
    const auto none = only_user("admin *");
    BOOST_CHECK(!redis_acl::channel_permitted(none, "a"));
    BOOST_CHECK(!redis_acl::pattern_permitted(none, "*"));
    const auto all = only_user("read_only * allchannels");
    BOOST_CHECK(redis_acl::channel_permitted(all, "anything"));
    BOOST_CHECK(redis_acl::pattern_permitted(all, "any*"));
    // A channel matches a pattern as a glob; a PSUBSCRIBE pattern must be
    // one of the user's own.
    const auto some = only_user("read_only * &chat:* &news");
    BOOST_CHECK(redis_acl::channel_permitted(some, "chat:1"));
    BOOST_CHECK(redis_acl::channel_permitted(some, "news"));
    BOOST_CHECK(!redis_acl::channel_permitted(some, "newsx"));
    BOOST_CHECK(redis_acl::pattern_permitted(some, "chat:*"));
    BOOST_CHECK(!redis_acl::pattern_permitted(some, "chat:1*"));
    // resetchannels clears what came before it.
    const auto reset = only_user("read_only * allchannels &x resetchannels &y");
    BOOST_CHECK(!redis_acl::channel_permitted(reset, "x"));
    BOOST_CHECK(redis_acl::channel_permitted(reset, "y"));
    BOOST_CHECK_THROW((void)redis_acl::parse("user u disabled read_only &\n"),
                      redis_acl_parse_error);
    BOOST_CHECK(redis_anonymous_identity()._all_channels);
    // @pubsub names the pub/sub commands.
    const auto quiet = only_user("read_write * allchannels -@pubsub");
    BOOST_CHECK(!redis_acl::command_allowed(quiet, "PUBLISH"));
    BOOST_CHECK(!redis_acl::command_allowed(quiet, "SUBSCRIBE"));
    BOOST_CHECK(redis_acl::command_allowed(quiet, "GET"));
    BOOST_CHECK(redis_acl::command_allowed(only_user("read_only *"), "PUBLISH"));
}

// Requirement 25.3: an ElastiCache access string after the `none` role.
// recs/acl/access-strings.json and the replay test compare whole strings with
// Redis and Valkey; these pin the parsing itself.
BOOST_AUTO_TEST_CASE(access_strings_after_the_none_role, *boost::unit_test::timeout(30)) {
    const auto u = only_user("none on ~app:* &* +@string -@dangerous");
    BOOST_CHECK(redis_acl::authorize(u, "GET", {"app:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(u, "GET", {"other"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(u, "HGET", {"app:1"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(u, "PING", {}) == acl_decision::deny_command);
    // Channel scopes in an access string grant channels, as for any role.
    BOOST_CHECK(redis_acl::channel_permitted(u, "any"));
    BOOST_CHECK(!redis_acl::channel_permitted(only_user("none on ~* +@all"), "any"));

    // `off` and `reset` disable; `resetkeys` drops the scopes before it.
    auto users = redis_acl::parse("user a disabled none off ~* +@all\n");
    BOOST_CHECK(!users.at(0)._enabled);
    const auto record = redis_acl::hash_secret("pw", 1000);
    users = redis_acl::parse("user a " + record + " none on ~* +@all reset on ~b:* +get\n");
    BOOST_CHECK(users.at(0)._enabled);
    const auto r = redis_identity_of(users.at(0));
    BOOST_CHECK(redis_acl::authorize(r, "GET", {"b:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(r, "GET", {"a:1"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(r, "SET", {"b:1"}) == acl_decision::deny_command);
    users = redis_acl::parse("user a " + record + " none on ~* +@all reset\n");
    BOOST_CHECK(!users.at(0)._enabled);
    // `on` never enables a user whose secret is `disabled`.
    BOOST_CHECK(!redis_acl::parse("user a disabled none on ~*\n").at(0)._enabled);
    const auto k = only_user("none on ~d:* resetkeys ~f:* +@all");
    BOOST_CHECK(redis_acl::authorize(k, "GET", {"d:1"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(k, "GET", {"f:1"}) == acl_decision::allow);

    // Commands this build does not ship are valid and match nothing.
    const auto g = only_user("none on ~* -@all +@read +@geo -setbit -geoadd +zadd");
    BOOST_CHECK(redis_acl::authorize(g, "GET", {"k"}) == acl_decision::allow);

    // Neither a bare word nor a password word means anything here.
    for (const auto* bad :
         {"none on app:", "none on >secret ~*", "none on nopass ~*", "none on ~* +nosuch"}) {
        BOOST_TEST_CONTEXT(bad) {
            BOOST_CHECK_THROW((void)redis_acl::parse(std::string("user u disabled ") + bad + "\n"),
                              redis_acl_parse_error);
        }
    }
    // A `none` user is read-only to the cache's HTTP front end, which knows
    // roles and not rules.
    BOOST_CHECK(u._role == redis_role::read_only);
}

// Redis matches a subcommand by its own categories, and a key needs one
// scope that grants all it needs; positions differ for COPY and the moves.
BOOST_AUTO_TEST_CASE(subcommand_categories_and_key_positions, *boost::unit_test::timeout(30)) {
    const auto reader = only_user("none on ~* +@read");
    BOOST_CHECK(redis_acl::command_allowed(reader, "OBJECT|ENCODING"));
    BOOST_CHECK(redis_acl::command_allowed(reader, "MEMORY|USAGE"));
    BOOST_CHECK(!redis_acl::command_allowed(reader, "OBJECT|HELP"));
    const auto conn = only_user("none on ~* +@connection -@dangerous");
    BOOST_CHECK(redis_acl::command_allowed(conn, "CLIENT|ID"));
    BOOST_CHECK(!redis_acl::command_allowed(conn, "CLIENT|LIST"));
    BOOST_CHECK(!redis_acl::command_allowed(only_user("read_write *"), "CLIENT|KILL"));
    BOOST_CHECK(redis_acl::command_allowed(only_user("none on ~* +client"), "CLIENT|LIST"));

    const auto split = only_user("none on %R~* %W~a: +@all");
    BOOST_CHECK(redis_acl::authorize(split, "INCR", {"a:1"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(split, "COPY", {"d:1", "a:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(split, "COPY", {"a:1", "d:1"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(split, "SINTERSTORE", {"a:1", "d:1", "e:1"}) ==
                acl_decision::allow);
    const auto both = only_user("none on ~a: %W~b: +@all");
    BOOST_CHECK(redis_acl::authorize(both, "LMOVE", {"a:1", "b:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(both, "LMOVE", {"b:1", "a:1"}) == acl_decision::deny_key);

    // Sorted sets, by Redis 7.4's key specs: a store writes its
    // destination and reads its sources; a pop and ZINCRBY read what they
    // change; ZADD only writes; ZCARD looks at metadata, as SCARD does.
    BOOST_CHECK(redis_acl::authorize(split, "ZUNIONSTORE", {"a:1", "d:1", "e:1"}) ==
                acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(split, "ZUNIONSTORE", {"d:1", "a:1"}) ==
                acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(split, "ZRANGESTORE", {"a:1", "d:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(split, "ZRANGESTORE", {"d:1", "a:1"}) ==
                acl_decision::deny_key);
    const auto writer = only_user("none on %W~a: +@all");
    BOOST_CHECK(redis_acl::authorize(writer, "ZADD", {"a:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(writer, "ZREM", {"a:1"}) == acl_decision::allow);
    for (const char* reads :
         {"ZINCRBY", "ZPOPMIN", "ZPOPMAX", "ZMPOP", "BZPOPMIN", "BZPOPMAX", "BZMPOP", "ZSCORE"}) {
        BOOST_TEST_CONTEXT(reads) {
            BOOST_CHECK(redis_acl::authorize(writer, reads, {"a:1"}) == acl_decision::deny_key);
        }
    }
    BOOST_CHECK(redis_acl::authorize(writer, "ZCARD", {"a:1"}) ==
                redis_acl::authorize(writer, "SCARD", {"a:1"}));
    // SISMEMBER only says whether a member is there: Redis's key spec is
    // `RO` without `ACCESS`, so a write-only scope is enough (the
    // differential suite's access-string probes found this), while
    // SMISMEMBER does need a read scope.
    BOOST_CHECK(redis_acl::authorize(writer, "SISMEMBER", {"a:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(writer, "SMISMEMBER", {"a:1"}) == acl_decision::deny_key);
    // Geo (task 38): GEOADD writes only; a store writes its destination and
    // reads its source; @geo is a category of its own.
    BOOST_CHECK(redis_acl::authorize(writer, "GEOADD", {"a:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(writer, "GEOPOS", {"a:1"}) == acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(split, "GEOSEARCHSTORE", {"a:1", "d:1"}) ==
                acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(split, "GEOSEARCHSTORE", {"d:1", "a:1"}) ==
                acl_decision::deny_key);
    BOOST_CHECK(redis_acl::authorize(split, "GEORADIUS", {"d:1", "a:1"}) == acl_decision::allow);
    BOOST_CHECK(redis_acl::authorize(split, "GEORADIUS", {"a:1", "d:1"}) == acl_decision::deny_key);
    const auto no_geo = only_user("none on ~* +@all -@geo");
    BOOST_CHECK(redis_acl::authorize(no_geo, "GEOADD", {"a:1"}) == acl_decision::deny_command);
    BOOST_CHECK(redis_acl::authorize(no_geo, "ZADD", {"a:1"}) == acl_decision::allow);
}
