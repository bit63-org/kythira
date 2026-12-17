// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_endpoint_credentials_unit_test.cpp
/// @brief Endpoint options shared by REPLICAOF and KYTHIRA.MIGRATE
///        (.kiro/specs/redis-migration-tooling/ task 8; Requirements
///        10.2-10.3): passwords by reference, `redis://` and `rediss://`
///        endpoints, INSECURE, the job's credentials reference and reading
///        the password it names.

#define BOOST_TEST_MODULE redis_endpoint_credentials_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_endpoint_credentials.hpp>

#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <unistd.h>

using namespace kythira;

namespace {

auto take_all(std::vector<std::string> argv) -> std::pair<redis_replicaof_options, std::string> {
    redis_replicaof_options o;
    for (std::size_t i = 0; i < argv.size(); ++i) {
        std::string opt = argv[i];
        for (auto& c : opt) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        if (!redis_take_endpoint_option(opt, argv, i, o)) {
            return {o, "not an option: " + argv[i]};
        }
    }
    auto err = redis_check_endpoint_options(o);
    return {o, err.value_or("")};
}

}  // namespace

BOOST_AUTO_TEST_CASE(options_take_passwords_by_reference) {
    auto [o, err] = take_all({"USER", "app", "PASSWORD-FILE", "secrets/app.pw", "TLS", "INSECURE"});
    BOOST_TEST(err == "");
    BOOST_TEST(*o._user == "app");
    BOOST_TEST(o._password_file == "secrets/app.pw");
    BOOST_TEST(!o._password);
    BOOST_TEST(o._tls);
    BOOST_TEST(o._insecure);
    BOOST_TEST(redis_endpoint_portable(o));

    auto [e, err2] = take_all({"USER", "app", "PASSWORD-ENV", "KYTHIRA_MIGRATE_APP"});
    BOOST_TEST(err2 == "");
    BOOST_TEST(e._password_env == "KYTHIRA_MIGRATE_APP");

    auto [inline_pw, err3] = take_all({"PASSWORD", "x"});
    BOOST_TEST(err3 == "");
    BOOST_TEST(!redis_endpoint_portable(inline_pw));
}

BOOST_AUTO_TEST_CASE(options_refuse_what_does_not_hang_together) {
    BOOST_TEST(take_all({"PASSWORD", "x", "PASSWORD-ENV", "KYTHIRA_MIGRATE_A"}).second ==
               "ERR PASSWORD, PASSWORD-FILE, PASSWORD-ENV, SECRET and IAM are alternatives");
    BOOST_TEST(take_all({"USER", "u"}).second == "ERR USER needs PASSWORD");
    BOOST_TEST(take_all({"INSECURE"}).second == "ERR CACERT, CERT, KEY and INSECURE need TLS");
    // Only variables meant for this: no other secret of the process.
    for (const auto* name : {"AWS_SECRET_ACCESS_KEY", "KYTHIRA_MIGRATE_", "KYTHIRA_MIGRATE_a",
                             "KYTHIRA_MIGRATE_A-B"}) {
        BOOST_TEST(take_all({"PASSWORD-ENV", name}).second.starts_with("ERR PASSWORD-ENV must"),
                   name);
    }
    BOOST_TEST(take_all({"PASSWORD-FILE", "a\nb"}).second ==
               "ERR endpoint options may not hold line breaks");
    BOOST_TEST(take_all({"BOGUS"}).second == "not an option: BOGUS");
}

// Task 11e: a password sealed in the catalog, named by reference.
BOOST_AUTO_TEST_CASE(secrets_are_named_by_reference) {
    auto [o, err] = take_all({"USER", "app", "SECRET", "app-prod.1"});
    BOOST_TEST(err == "");
    BOOST_TEST(o._password_secret == "app-prod.1");
    BOOST_TEST(redis_endpoint_portable(o));
    o._host = "h";
    o._port = 6379;
    const auto back = redis_endpoint_ref_decode(redis_endpoint_ref_encode(o));
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->_password_secret == "app-prod.1");
    BOOST_TEST(take_all({"SECRET", "a", "PASSWORD-ENV", "KYTHIRA_MIGRATE_A"}).second ==
               "ERR PASSWORD, PASSWORD-FILE, PASSWORD-ENV, SECRET and IAM are alternatives");
    for (const auto* bad : {"a b", "a/b", "x\ny"}) {
        BOOST_TEST(take_all({"SECRET", bad}).second.starts_with("ERR SECRET names a secret"), bad);
    }
    // Outside a gateway (the stand-alone tool) nothing can open it.
    redis_replicaof_options t;
    t._password_secret = "app";
    const auto none = [](const std::string&) -> std::optional<std::string> { return std::nullopt; };
    BOOST_TEST(redis_resolve_password(t, none)->starts_with("SECRET app is kept in a Kythira"));
    // Opened already (by the gateway): taken as it is.
    t._password = "opened";
    BOOST_TEST(!redis_resolve_password(t, none));
}

BOOST_AUTO_TEST_CASE(urls_name_the_endpoint) {
    redis_replicaof_options o;
    std::string err;
    BOOST_TEST(redis_parse_endpoint_url("rediss://app@cache.example:6380", o, err));
    BOOST_TEST(err == "");
    BOOST_TEST(o._host == "cache.example");
    BOOST_TEST(o._port == 6380);
    BOOST_TEST(o._tls);
    BOOST_TEST(*o._user == "app");

    redis_replicaof_options v6;
    BOOST_TEST(redis_parse_endpoint_url("redis://[::1]:7000/", v6, err));
    BOOST_TEST(err == "");
    BOOST_TEST(v6._host == "::1");
    BOOST_TEST(!v6._tls);

    redis_replicaof_options x;
    BOOST_TEST(!redis_parse_endpoint_url("cache.example:6379", x, err));
    BOOST_TEST(redis_parse_endpoint_url("redis://u:secret@h:1", x, err));
    BOOST_TEST(err == "ERR put the password in PASSWORD-FILE or PASSWORD-ENV, not the URL");
    err.clear();
    BOOST_TEST(redis_parse_endpoint_url("redis://h:0", x, err));
    BOOST_TEST(err == "ERR the endpoint must be host:port");
}

BOOST_AUTO_TEST_CASE(reference_round_trips_without_the_secret) {
    redis_replicaof_options o;
    o._host = "cache.example";
    o._port = 6380;
    o._user = "app";
    o._password_file = "/var/kythira/migration/app.pw";
    o._tls = true;
    o._insecure = true;
    o._ca_file = "/var/kythira/migration/ca.pem";
    o._cert_file = "/c.pem";
    o._key_file = "/k.pem";
    const auto ref = redis_endpoint_ref_encode(o);
    auto back = redis_endpoint_ref_decode(ref);
    BOOST_REQUIRE(back);
    BOOST_TEST(back->_host == o._host);
    BOOST_TEST(back->_port == o._port);
    BOOST_TEST(*back->_user == "app");
    BOOST_TEST(back->_password_file == o._password_file);
    BOOST_TEST(back->_tls);
    BOOST_TEST(back->_insecure);
    BOOST_TEST(back->_ca_file == o._ca_file);
    BOOST_TEST(back->_cert_file == o._cert_file);
    BOOST_TEST(back->_key_file == o._key_file);
    BOOST_TEST(!back->_password);

    BOOST_TEST(!redis_endpoint_ref_decode("host=h\n"));               // no port
    BOOST_TEST(!redis_endpoint_ref_decode("host=h\nport=1"));         // unterminated
    BOOST_TEST(!redis_endpoint_ref_decode("host=h\nport=1\nx=1\n"));  // unknown field
    BOOST_TEST(!redis_endpoint_ref_decode("host=h\nport=99999\n"));
}

BOOST_AUTO_TEST_CASE(passwords_are_read_from_their_reference) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("kythira-endpoint-creds-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto file = dir / "pw";
    {
        std::ofstream(file) << "s3cret\n";
    }
    std::map<std::string, std::string> env{{"KYTHIRA_MIGRATE_X", "from-env"}};
    const auto getenv = [&](const std::string& n) -> std::optional<std::string> {
        auto it = env.find(n);
        return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
    };

    redis_replicaof_options o;
    o._password_file = file.string();
    BOOST_TEST(!redis_resolve_password(o, getenv));
    BOOST_TEST(*o._password == "s3cret");

    redis_replicaof_options e;
    e._password_env = "KYTHIRA_MIGRATE_X";
    BOOST_TEST(!redis_resolve_password(e, getenv));
    BOOST_TEST(*e._password == "from-env");

    redis_replicaof_options missing;
    missing._password_env = "KYTHIRA_MIGRATE_NONE";
    BOOST_TEST(*redis_resolve_password(missing, getenv) ==
               "the environment variable KYTHIRA_MIGRATE_NONE is not set");
    redis_replicaof_options gone;
    gone._password_file = (dir / "nope").string();
    BOOST_TEST(redis_resolve_password(gone, getenv)->starts_with("cannot read the password file"));
    {
        std::ofstream(dir / "empty") << "\n";
    }
    redis_replicaof_options empty;
    empty._password_file = (dir / "empty").string();
    BOOST_TEST(redis_resolve_password(empty, getenv)->ends_with(" is empty"));

    redis_replicaof_options none;
    BOOST_TEST(!redis_resolve_password(none, getenv));
    BOOST_TEST(!none._password);
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(iam_options_hang_together) {
    auto [o, err] =
        take_all({"USER", "app-user", "IAM", "elasticache", "us-east-1", "my-group", "TLS"});
    BOOST_TEST(err == "");
    BOOST_TEST(o._iam_service == "elasticache");
    BOOST_TEST(o._iam_region == "us-east-1");
    BOOST_TEST(o._iam_name == "my-group");
    BOOST_TEST(redis_endpoint_portable(o));
    o._host = "master.my-group.abc.use1.cache.amazonaws.com";
    o._port = 6379;
    auto back = redis_endpoint_ref_decode(redis_endpoint_ref_encode(o));
    BOOST_REQUIRE(back);
    BOOST_TEST(back->_iam_service == "elasticache");
    BOOST_TEST(back->_iam_name == "my-group");

    BOOST_TEST(take_all({"USER", "u", "IAM", "elasticache", "us-east-1", "g"}).second ==
               "ERR IAM needs TLS");
    BOOST_TEST(take_all({"IAM", "memorydb", "us-east-1", "c", "TLS"}).second ==
               "ERR IAM needs USER (the IAM-enabled user's id)");
    BOOST_TEST(take_all({"USER", "u", "IAM", "dynamodb", "us-east-1", "g", "TLS"}).second ==
               "ERR IAM takes elasticache, elasticache-serverless or memorydb");
    BOOST_TEST(take_all({"USER", "u", "IAM", "memorydb", "us-east-1", "a/b", "TLS"}).second ==
               "ERR IAM needs a region and a cache or cluster name");
    BOOST_TEST(
        take_all({"USER", "u", "PASSWORD", "p", "IAM", "memorydb", "r", "c", "TLS"}).second ==
        "ERR PASSWORD, PASSWORD-FILE, PASSWORD-ENV, SECRET and IAM are alternatives");
}

// The token is a SigV4 presigned GET that Kythira's own SigV4 verifier (the
// one the S3, IAM and STS front ends check AWS SDK requests with) accepts.
BOOST_AUTO_TEST_CASE(iam_tokens_are_presigned_connect_requests) {
    const redis_aws_credentials creds{"AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                                      "session/token+x"};
    const auto now = std::chrono::sys_seconds{std::chrono::seconds{1'765'000'000}};
    for (const auto* service : {"elasticache", "elasticache-serverless", "memorydb"}) {
        const auto token =
            redis_iam_token(service, "us-east-1", "My-Group", "app-user", creds, now);
        BOOST_TEST_INFO(token);
        BOOST_REQUIRE(token.starts_with("my-group/?"));
        BOOST_TEST(token.find("Action=connect") != std::string::npos);
        BOOST_TEST(token.find("User=app-user") != std::string::npos);
        BOOST_TEST(token.find("X-Amz-Expires=900") != std::string::npos);
        BOOST_TEST((token.find("ResourceType=ServerlessCache") != std::string::npos) ==
                   (std::string_view(service) == "elasticache-serverless"));
        const auto query = token.substr(token.find('?') + 1);
        sigv4::request req;
        req.method = "GET";
        req.raw_path = "/";
        req.raw_query = query;
        req.headers = {{"Host", "my-group"}};
        sigv4::service_rules rules;
        rules.service = std::string_view(service) == "memorydb" ? "memorydb" : "elasticache";
        auto claim = sigv4::parse(req, rules, now);
        BOOST_REQUIRE_MESSAGE(claim.has_value(), claim.error().message);
        BOOST_TEST(claim->presigned);
        BOOST_TEST(claim->access_key_id == "AKIDEXAMPLE");
        BOOST_TEST(*claim->security_token == "session/token+x");
        const auto key = sigv4::derive_signing_key(creds._secret_access_key, claim->scope);
        BOOST_TEST(sigv4::verify(*claim, key));
        const auto wrong = sigv4::derive_signing_key("not-the-secret", claim->scope);
        BOOST_TEST(!sigv4::verify(*claim, wrong));
    }
}

BOOST_AUTO_TEST_CASE(iam_tokens_come_from_the_aws_variables) {
    std::map<std::string, std::string> env;
    const auto getenv = [&](const std::string& n) -> std::optional<std::string> {
        auto it = env.find(n);
        return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
    };
    redis_replicaof_options o;
    o._user = "app-user";
    o._tls = true;
    o._iam_service = "memorydb";
    o._iam_region = "us-west-2";
    o._iam_name = "cluster-1";
    BOOST_TEST(*redis_resolve_password(o, getenv) ==
               "IAM needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the gateway's "
               "environment");
    env["AWS_ACCESS_KEY_ID"] = "AKID";
    env["AWS_SECRET_ACCESS_KEY"] = "secret";
    BOOST_TEST(!redis_resolve_password(o, getenv));
    BOOST_REQUIRE(o._password);
    BOOST_TEST(o._password->starts_with("cluster-1/?Action=connect&User=app-user&"));
    BOOST_TEST(o._password->find("X-Amz-Security-Token") == std::string::npos);
    BOOST_TEST(o._password->find("%2Fus-west-2%2Fmemorydb%2Faws4_request") != std::string::npos);
}
