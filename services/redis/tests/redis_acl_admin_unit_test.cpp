// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// ACL SETUSER rules, user lines and the ACL LOG ring
/// (.kiro/specs/redis-general-data-types/ task 31, redis_acl_admin.hpp).

#define BOOST_TEST_MODULE redis_acl_admin_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_acl_admin.hpp>

#include <string>
#include <vector>

using namespace kythira;
namespace admin = kythira::redis_acl_admin;

namespace {

constexpr std::uint32_t k_iters = 1000;

auto opts(bool sha = false) -> admin::setuser_options {
    return admin::setuser_options{._allow_sha256 = sha, ._iterations = k_iters};
}

/// Parses `u`'s line back.
auto reparse(const redis_acl_user& u) -> redis_acl_user {
    auto users = redis_acl::parse(admin::user_line(u));
    BOOST_REQUIRE_EQUAL(users.size(), 1U);
    return users[0];
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_new_user_reaches_nothing, *boost::unit_test::timeout(30)) {
    auto u = admin::new_user("bob");
    BOOST_CHECK(!u._enabled);
    const auto id = redis_identity_of(u);
    BOOST_CHECK(!redis_acl::command_allowed(id, "GET"));
    BOOST_CHECK(!redis_acl::key_permits(id, "k", redis_key_access::read));
    BOOST_CHECK_EQUAL(admin::commands_text(u), "-@all");
    // A disabled user with no secret round-trips.
    const auto back = reparse(u);
    BOOST_CHECK(!back._enabled);
    BOOST_CHECK_EQUAL(admin::user_line(back), admin::user_line(u));
}

BOOST_AUTO_TEST_CASE(redis_rules_build_a_working_user, *boost::unit_test::timeout(30)) {
    auto u = admin::new_user("app");
    BOOST_CHECK_EQUAL(admin::setuser(u,
                                     {"on", ">s3cret", "~app:*", "%R~shared:*", "&chat:*", "+@all",
                                      "-@dangerous", "-flushall"},
                                     opts()),
                      "");
    BOOST_CHECK(u._enabled);
    BOOST_CHECK(redis_acl::verify_secret(u._secret, "s3cret"));
    const auto id = redis_identity_of(u);
    BOOST_CHECK(redis_acl::command_allowed(id, "SET"));
    BOOST_CHECK(!redis_acl::command_allowed(id, "FLUSHALL"));
    BOOST_CHECK(redis_acl::key_permits(id, "app:1", redis_key_access::write));
    BOOST_CHECK(redis_acl::key_permits(id, "shared:x", redis_key_access::read));
    BOOST_CHECK(!redis_acl::key_permits(id, "shared:x", redis_key_access::write));
    BOOST_CHECK(redis_acl::channel_permitted(id, "chat:room"));
    BOOST_CHECK_EQUAL(admin::keys_text(u), "~app:* %R~shared:*");
    BOOST_CHECK_EQUAL(admin::channels_text(u), "&chat:*");
    BOOST_CHECK_EQUAL(admin::commands_text(u), "+@all -@dangerous -flushall");
    // The line parses back to the same user, secret included.
    const auto back = reparse(u);
    BOOST_CHECK_EQUAL(admin::user_line(back), admin::user_line(u));
    BOOST_CHECK(redis_acl::verify_secret(back._secret, "s3cret"));
    // off keeps the secret; on restores the login.
    BOOST_CHECK_EQUAL(admin::setuser(u, {"off"}, opts()), "");
    auto off = reparse(u);
    BOOST_CHECK(!off._enabled);
    BOOST_CHECK_EQUAL(off._secret, u._secret);
    redis_acl acl(std::vector<redis_acl_user>{off});
    BOOST_CHECK(!acl.authenticate("app", "s3cret").has_value());
    BOOST_CHECK_EQUAL(admin::setuser(u, {"on"}, opts()), "");
    redis_acl acl2(std::vector<redis_acl_user>{reparse(u)});
    BOOST_CHECK(acl2.authenticate("app", "s3cret").has_value());
}

BOOST_AUTO_TEST_CASE(secrets_and_refusals, *boost::unit_test::timeout(30)) {
    auto u = admin::new_user("x");
    // On with no secret could not log in.
    BOOST_CHECK(admin::setuser(u, {"on"}, opts()).rfind("ERR user 'x'", 0) == 0);
    u = admin::new_user("x");
    BOOST_CHECK_EQUAL(admin::setuser(u, {">a", "<a"}, opts()), "");
    BOOST_CHECK(u._secret.empty());
    BOOST_CHECK(admin::setuser(u, {"<nope"}, opts()).find("no such password") != std::string::npos);
    // sha256("pw") as Redis's #<hash>: refused unless allowed.
    const std::string hash = "30c952fab122c3f9759f02a6d95c3758b246b4fee239957b2d4fee46e26170c4";
    BOOST_CHECK(admin::setuser(u, {"#" + hash}, opts()).find("weaker") != std::string::npos);
    BOOST_CHECK_EQUAL(admin::setuser(u, {"#" + hash, "on", "~*", "+@all"}, opts(true)), "");
    redis_acl acl(std::vector<redis_acl_user>{reparse(u)});
    BOOST_CHECK(acl.authenticate("x", "pw").has_value());
    BOOST_CHECK(!acl.authenticate("x", "pW").has_value());
    BOOST_CHECK(admin::setuser(u, {"#abc"}, opts(true)).find("64 characters") != std::string::npos);
    BOOST_CHECK_EQUAL(admin::setuser(u, {"!" + hash, "off"}, opts(true)), "");
    BOOST_CHECK(u._secret.empty());
    // Selectors, subcommands, bare words and Redis globs.
    BOOST_CHECK(admin::setuser(u, {"(~x +get)"}, opts()).find("selectors") != std::string::npos);
    BOOST_CHECK(admin::setuser(u, {"+config|get"}, opts()).find("subcommand") != std::string::npos);
    BOOST_CHECK(admin::setuser(u, {"prefix"}, opts()).find("Syntax error") != std::string::npos);
    BOOST_CHECK(admin::setuser(u, {"~a?b"}, opts()).find("not a prefix") != std::string::npos);
    BOOST_CHECK(admin::setuser(u, {"+nosuchcmd"}, opts()).find("unknown command") !=
                std::string::npos);
}

BOOST_AUTO_TEST_CASE(kythira_rules, *boost::unit_test::timeout(30)) {
    auto u = admin::new_user("ci");
    BOOST_CHECK_EQUAL(admin::setuser(u,
                                     {"kythira:role=read_write", "kythira:cert=CN=ci",
                                      "kythira:mutable~tmp:", "kythira:auth=both", "nopass", "on",
                                      "resetkeys", "allkeys", "allcommands"},
                                     opts()),
                      "");
    BOOST_CHECK(u._role == redis_role::read_write);
    BOOST_CHECK(u._auth == redis_auth_mode::both);
    BOOST_CHECK(u._cert_subjects == std::vector<std::string>{"CN=ci"});
    BOOST_CHECK(u._mutable_prefixes == std::vector<std::string>{"tmp:"});
    const auto back = reparse(u);
    BOOST_CHECK_EQUAL(admin::user_line(back), admin::user_line(u));
    BOOST_CHECK(admin::setuser(u, {"kythira:role=root"}, opts()).find("unknown role") !=
                std::string::npos);
    BOOST_CHECK(admin::setuser(u, {"kythira:nope"}, opts()).find("unknown Kythira rule") !=
                std::string::npos);
    BOOST_CHECK_EQUAL(
        admin::setuser(u, {"kythira:resetcerts", "kythira:resetmutable", "reset"}, opts()), "");
    BOOST_CHECK(u._cert_subjects.empty());
    BOOST_CHECK(u._mutable_prefixes.empty());
    BOOST_CHECK(!u._enabled);
}

BOOST_AUTO_TEST_CASE(genpass_cat_and_the_log, *boost::unit_test::timeout(30)) {
    BOOST_CHECK_EQUAL(admin::genpass().size(), 64U);
    BOOST_CHECK_EQUAL(admin::genpass(5).size(), 2U);
    BOOST_CHECK_NE(admin::genpass(), admin::genpass());
    BOOST_CHECK_EQUAL(admin::category_name(0xFFFFFFFFU), "all");
    BOOST_CHECK_EQUAL(admin::category_name(*parse_redis_acl_category("pubsub")), "pubsub");
    BOOST_CHECK_EQUAL(admin::category_names().size(), 21U);

    admin::log_ring log(2);
    log.record("command", "flushall", "bob", "addr=a", 1000);
    log.record("command", "flushall", "bob", "addr=b", 2000);  // merged
    auto e = log.entries(10);
    BOOST_REQUIRE_EQUAL(e.size(), 1U);
    BOOST_CHECK_EQUAL(e[0]._count, 2U);
    BOOST_CHECK_EQUAL(e[0]._client_info, "addr=b");
    log.record("key", "get", "bob", "", 3000);
    log.record("auth", "AUTH", "eve", "", 4000);
    e = log.entries(10);
    BOOST_REQUIRE_EQUAL(e.size(), 2U);  // bounded, oldest dropped
    BOOST_CHECK_EQUAL(e[0]._reason, "auth");
    BOOST_CHECK_EQUAL(e[1]._reason, "key");
    BOOST_CHECK_EQUAL(log.entries(1).size(), 1U);
    // An old entry is not merged.
    log.record("auth", "AUTH", "eve", "", 4000 + 61000);
    BOOST_CHECK_EQUAL(log.entries(10)[0]._count, 1U);
    log.reset();
    BOOST_CHECK(log.entries(10).empty());
}
