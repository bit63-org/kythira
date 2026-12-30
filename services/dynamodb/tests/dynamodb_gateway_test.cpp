// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// What dynamodb_gateway_node runs (`.kiro/specs/dynamodb-compatible-api/`
// task 7): configuration from the environment, and the gateway serving
// signed requests over a real socket. The server listens in plaintext on a
// free port; the TLS path is the core HTTPS server's, which
// beast_https_server_test covers.

#define BOOST_TEST_MODULE dynamodb_gateway_test

#include <boost/test/unit_test.hpp>

#include <kythira/dynamodb/backend.hpp>
#include <kythira/dynamodb/gateway.hpp>
#include <kythira/dynamodb/forward_op.hpp>
#include <kythira/dynamodb/gateway_relay.hpp>
#include <kythira/dynamodb/remote_backend.hpp>

#include <raft/memory_kv_engine.hpp>
#include <raft/private_file.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <variant>

namespace ddb = kythira::dynamodb;
namespace sv4 = kythira::sigv4;
namespace json = boost::json;
namespace http = boost::beast::http;

namespace {

constexpr std::string_view k_secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

auto env_of(std::map<std::string, std::string> vars) -> ddb::env_lookup {
    return [vars = std::move(vars)](std::string_view name) -> std::optional<std::string> {
        const auto it = vars.find(std::string(name));
        return it == vars.end() ? std::nullopt : std::optional<std::string>(it->second);
    };
}

auto minimal_env() -> std::map<std::string, std::string> {
    return {{"KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT", "1"},
            {"KYTHIRA_DYNAMODB_STATIC_KEYS",
             "AKIDADMIN:" + std::string(k_secret) + ":111122223333:admin:admin"}};
}

auto config_error(std::map<std::string, std::string> vars) -> std::string {
    auto r = ddb::gateway_config_from_env(env_of(std::move(vars)));
    const auto* e = std::get_if<std::string>(&r);
    return e == nullptr ? std::string("ok") : *e;
}

}  // namespace

BOOST_AUTO_TEST_CASE(defaults_from_a_minimal_environment) {
    auto r = ddb::gateway_config_from_env(env_of(minimal_env()));
    BOOST_REQUIRE(std::holds_alternative<ddb::gateway_config>(r));
    const auto& c = std::get<ddb::gateway_config>(r);
    BOOST_TEST(c.http.bind_address == "0.0.0.0");
    BOOST_TEST(c.http.port == 8000U);
    BOOST_TEST(c.http.insecure_plaintext);
    BOOST_TEST(c.front.region == "us-east-1");
    BOOST_TEST(c.front.partition == "aws");
    BOOST_TEST(c.data_dir.empty());
    BOOST_TEST(c.engine == "memory");
    BOOST_REQUIRE(c.keys.size() == 1U);
    BOOST_TEST(c.keys[0].access_key_id == "AKIDADMIN");
    BOOST_TEST(c.keys[0].account == "111122223333");
    BOOST_TEST((c.keys[0].role == kythira::aws_auth::static_role::admin));
}

BOOST_AUTO_TEST_CASE(the_tables_belong_to_one_account) {
    // One account among the keys owns the tables.
    auto one = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(minimal_env())));
    BOOST_TEST(one.front.account == "111122223333");

    // Keys of two accounts need the owner named.
    auto two = minimal_env();
    two["KYTHIRA_DYNAMODB_STATIC_KEYS"] +=
        ",AKIDOTHER:" + std::string(k_secret) + ":444455556666:other:admin";
    BOOST_TEST(config_error(two).find("more than one account") != std::string::npos);
    two["KYTHIRA_DYNAMODB_ACCOUNT_ID"] = "444455556666";
    BOOST_TEST(
        std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(two))).front.account ==
        "444455556666");
    two["KYTHIRA_DYNAMODB_ACCOUNT_ID"] = "4444-5555";
    BOOST_TEST(config_error(two).starts_with("KYTHIRA_DYNAMODB_ACCOUNT_ID: not a 12-digit"));
}

BOOST_AUTO_TEST_CASE(every_setting_is_read) {
    const auto dir = std::filesystem::temp_directory_path() / "dynamodb_gateway_test_keys";
    std::filesystem::create_directories(dir);
    const auto file = dir / "keys";
    {
        std::ofstream out(file);
        out << "# operators\n\nAKIDRO:s3cret:111122223333:reader:read-only\n"
               "AKIDRW:s3cret2:111122223333:writer:read-write\r\n";
    }
    auto vars = minimal_env();
    vars.erase("KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT");
    vars["KYTHIRA_DYNAMODB_TLS_CERT"] = "/etc/kythira/tls.crt";
    vars["KYTHIRA_DYNAMODB_TLS_KEY"] = "/etc/kythira/tls.key";
    vars["KYTHIRA_DYNAMODB_BIND"] = "*";
    vars["KYTHIRA_DYNAMODB_PORT"] = "0";
    vars["KYTHIRA_DYNAMODB_REGION"] = "eu-west-1";
    vars["KYTHIRA_DYNAMODB_PARTITION"] = "aws-cn";
    vars["KYTHIRA_DYNAMODB_ADVERTISED_ENDPOINT"] = "ddb.example:8443";
    vars["KYTHIRA_DYNAMODB_STATIC_KEYS_FILE"] = file.string();
    vars["KYTHIRA_DYNAMODB_DATA_DIR"] = "/var/lib/kythira";
    vars["KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES"] = "4096";
    auto r = ddb::gateway_config_from_env(env_of(vars));
    std::filesystem::remove_all(dir);
    BOOST_REQUIRE(std::holds_alternative<ddb::gateway_config>(r));
    const auto& c = std::get<ddb::gateway_config>(r);
    BOOST_TEST(!c.http.insecure_plaintext);
    BOOST_TEST(c.http.tls_cert_path == "/etc/kythira/tls.crt");
    BOOST_TEST(c.http.bind_address == "*");
    BOOST_TEST(c.http.port == 0U);
    BOOST_TEST(c.front.region == "eu-west-1");
    BOOST_TEST(c.front.partition == "aws-cn");
    BOOST_TEST(c.front.advertised_endpoint == "ddb.example:8443");
    BOOST_TEST(c.data_dir == "/var/lib/kythira");
    BOOST_TEST(c.disk_floor_bytes == 4096U);
    // The file's keys first, then the variable's.
    BOOST_REQUIRE(c.keys.size() == 3U);
    BOOST_TEST(c.keys[0].name == "reader");
    BOOST_TEST((c.keys[0].role == kythira::aws_auth::static_role::read_only));
    BOOST_TEST(c.keys[1].secret == "s3cret2");
    BOOST_TEST((c.keys[1].role == kythira::aws_auth::static_role::read_write));
    BOOST_TEST(c.keys[2].access_key_id == "AKIDADMIN");
}

BOOST_AUTO_TEST_CASE(bad_settings_are_refused_with_the_variable_named) {
    auto vars = minimal_env();
    vars.erase("KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT");
    BOOST_TEST(config_error(vars).find("KYTHIRA_DYNAMODB_TLS_CERT and KYTHIRA_DYNAMODB_TLS_KEY "
                                       "are required") == 0U);

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT"] = "yes";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT: expected 0 or 1, got 'yes'");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_PORT"] = "70000";
    BOOST_TEST(config_error(vars) == "KYTHIRA_DYNAMODB_PORT: not a port: '70000'");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES"] = "1G";
    BOOST_TEST(config_error(vars) == "KYTHIRA_DYNAMODB_DISK_FLOOR_BYTES: not a byte count: '1G'");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_ENGINE"] = "leveldb";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_ENGINE: unknown engine 'leveldb' (memory or rocksdb)");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_COMPAT"] = "throttling";
    BOOST_TEST(config_error(vars) == "KYTHIRA_DYNAMODB_COMPAT: 'throttling' is not switch=value");
    vars["KYTHIRA_DYNAMODB_COMPAT"] = "throttling=maybe";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_COMPAT: One or more parameter values were invalid: Unknown "
               "Kythira compatibility setting throttling=maybe");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_LOG_LEVEL"] = "verbose";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_LOG_LEVEL: unknown level 'verbose' "
               "(trace, debug, info, warning, error or critical)");

    vars = minimal_env();
    vars.erase("KYTHIRA_DYNAMODB_STATIC_KEYS");
    BOOST_TEST(config_error(vars) ==
               "no access keys: set KYTHIRA_DYNAMODB_STATIC_KEYS_FILE or "
               "KYTHIRA_DYNAMODB_STATIC_KEYS");

    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_STATIC_KEYS_FILE"] = "/nonexistent/kythira/keys";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_STATIC_KEYS_FILE: cannot read '/nonexistent/kythira/keys'");
}

BOOST_AUTO_TEST_CASE(bad_keys_are_named_by_position_without_the_secret) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_STATIC_KEYS"] = "AKID1:topsecret:111122223333:a:admin,AKID2:topsecret";
    const auto e = config_error(vars);
    BOOST_TEST(e ==
               "KYTHIRA_DYNAMODB_STATIC_KEYS: static key 2: a key needs five ':'-separated "
               "fields (access-key-id:secret:account:name:role)");
    BOOST_TEST(e.find("topsecret") == std::string::npos);

    vars["KYTHIRA_DYNAMODB_STATIC_KEYS"] = "AKID1:topsecret:111122223333:a:root";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_STATIC_KEYS: static key 1: unknown role 'root' (read-only, "
               "read-write or admin)");

    vars["KYTHIRA_DYNAMODB_STATIC_KEYS"] = "AKID1::111122223333:a:admin";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_STATIC_KEYS: static key 1: a key's id, secret, account and "
               "name must not be empty");
}

namespace {

/// The gateway on local_backend, listening in plaintext on a free port.
struct served {
    kythira::memory_kv_engine engine;
    ddb::local_backend<> backend{engine};
    std::optional<ddb::gateway<ddb::local_backend<>>> gw;
    /// Roles the next `restart` gives the gateway in place of the
    /// configured ones, for sets the settings refuse.
    std::optional<kythira::layers::role_set> roles;

    explicit served(const std::map<std::string, std::string>& extra = {},
                    std::optional<ddb::iam_hooks> iam = std::nullopt) {
        restart(extra, std::move(iam));
    }

    /// A new gateway on the same database, with `extra` over the settings.
    void restart(const std::map<std::string, std::string>& extra,
                 std::optional<ddb::iam_hooks> iam = std::nullopt) {
        gw.reset();
        auto vars = minimal_env();
        vars["KYTHIRA_DYNAMODB_BIND"] = "127.0.0.1";
        vars["KYTHIRA_DYNAMODB_PORT"] = "0";
        vars["KYTHIRA_DYNAMODB_STATIC_KEYS"] +=
            ",AKIDREAD:" + std::string(k_secret) + ":111122223333:reader:read-only";
        // Extra static keys are added to the two; an empty value drops them.
        for (const auto& [k, v] : extra) {
            if (k == "KYTHIRA_DYNAMODB_STATIC_KEYS" && v.empty()) {
                vars.erase(k);
            } else {
                vars[k] = k == "KYTHIRA_DYNAMODB_STATIC_KEYS" ? vars[k] + "," + v : v;
            }
        }
        auto c = ddb::gateway_config_from_env(env_of(vars));
        const auto* error = std::get_if<std::string>(&c);
        BOOST_REQUIRE_MESSAGE(error == nullptr, (error != nullptr ? *error : std::string{}));
        auto& config = std::get<ddb::gateway_config>(c);
        config.iam = std::move(iam);
        if (roles) {
            config.roles = *roles;
        }
        gw.emplace(config, backend);
        gw->start();
    }

    auto send(http::request<http::string_body> req) -> http::response<http::string_body> {
        boost::asio::io_context ioc;
        boost::beast::tcp_stream s(ioc);
        s.expires_after(std::chrono::seconds(10));
        s.connect({boost::asio::ip::make_address("127.0.0.1"), gw->port()});
        req.set(http::field::host, "127.0.0.1:" + std::to_string(gw->port()));
        req.prepare_payload();
        http::write(s, req);
        boost::beast::flat_buffer buf;
        http::response<http::string_body> res;
        http::read(s, buf, res);
        return res;
    }

    /// A DynamoDB call signed now with `key`'s secret.
    auto call(std::string_view op, const std::string& body, std::string_view key = "AKIDADMIN")
        -> http::response<http::string_body> {
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        const auto amz_date = sv4::detail::format_amz_date(now);
        const std::string date = amz_date.substr(0, 8);
        const std::string host = "127.0.0.1:" + std::to_string(gw->port());
        std::vector<std::pair<std::string, std::string>> headers{
            {"Content-Type", "application/x-amz-json-1.0"},
            {"Host", host},
            {"X-Amz-Date", amz_date},
            {"X-Amz-Target", "DynamoDB_20120810." + std::string(op)}};
        const sv4::credential_scope scope{date, "us-east-1", "dynamodb"};
        headers.emplace_back("Authorization",
                             "AWS4-HMAC-SHA256 Credential=" + std::string(key) + "/" +
                                 scope.text() +
                                 ", SignedHeaders=content-type;host;x-amz-date;x-amz-target"
                                 ", Signature=" +
                                 std::string(64, '0'));
        sv4::service_rules rules;
        rules.service = "dynamodb";
        rules.protocol = sv4::error_protocol::json;
        const auto parsed = sv4::parse(sv4::request{"POST", "/", "", headers, body}, rules, now);
        BOOST_REQUIRE(parsed.has_value());
        auto& auth = headers.back().second;
        auth.replace(auth.size() - 64, 64,
                     sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope)));

        http::request<http::string_body> req{http::verb::post, "/", 11};
        for (const auto& [n, v] : headers) {
            req.set(n, v);
        }
        req.body() = body;
        return send(std::move(req));
    }
};

auto body_of(const http::response<http::string_body>& r) -> json::object {
    return json::parse(r.body()).as_object();
}

auto type_of(const http::response<http::string_body>& r) -> std::string {
    const std::string t(body_of(r).at("__type").as_string());
    return t.substr(t.find('#') + 1);
}

}  // namespace

BOOST_AUTO_TEST_CASE(get_slash_is_the_health_check) {
    served s;
    http::request<http::string_body> req{http::verb::get, "/", 11};
    const auto res = s.send(std::move(req));
    BOOST_TEST(res.result_int() == 200U);
    BOOST_TEST(res.body() == "healthy: dynamodb.us-east-1.amazonaws.com ");
}

BOOST_AUTO_TEST_CASE(signed_requests_round_trip_over_the_socket) {
    served s;
    auto r = s.call("CreateTable",
                    R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
                    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
                    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(r[http::field::content_type] == "application/x-amz-json-1.0");
    BOOST_TEST(!r["x-amzn-RequestId"].empty());
    BOOST_TEST(body_of(r).at("TableDescription").at("TableStatus").as_string() == "CREATING");

    r = s.call("DescribeTable", R"({"TableName":"orders"})");
    BOOST_TEST(body_of(r).at("Table").at("TableStatus").as_string() == "ACTIVE");

    r = s.call("PutItem", R"({"TableName":"orders","Item":{"pk":{"S":"a"},"n":{"N":"7"}}})");
    BOOST_TEST(r.result_int() == 200U);
    r = s.call("GetItem", R"({"TableName":"orders","Key":{"pk":{"S":"a"}}})", "AKIDREAD");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(json::serialize(body_of(r).at("Item")) == R"({"n":{"N":"7"},"pk":{"S":"a"}})");

    // DescribeEndpoints answers the port the server picked.
    r = s.call("DescribeEndpoints", "{}");
    BOOST_TEST(body_of(r).at("Endpoints").at(0).at("Address").as_string() ==
               "localhost:" + std::to_string(s.gw->port()));
}

namespace {

constexpr std::string_view k_orders =
    R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})";

auto table_names(const http::response<http::string_body>& r) -> std::string {
    return json::serialize(body_of(r).at("TableNames"));
}

const std::map<std::string, std::string> k_two_accounts{
    {"KYTHIRA_DYNAMODB_STATIC_KEYS",
     "AKIDOTHER:" + std::string(k_secret) + ":444455556666:other:admin"},
    {"KYTHIRA_DYNAMODB_ACCOUNT_ID", "111122223333"},
    {"KYTHIRA_DYNAMODB_NAMESPACES", "on"}};

}  // namespace

BOOST_AUTO_TEST_CASE(each_account_has_its_own_tables_once_namespaces_are_on) {
    // Before: one account's table.
    served s;
    BOOST_REQUIRE(s.call("CreateTable", std::string(k_orders)).result_int() == 200U);
    BOOST_REQUIRE(
        s.call("PutItem", R"({"TableName":"orders","Item":{"pk":{"S":"old"}}})").result_int() ==
        200U);

    // Turned on: the table stays the owner's, under the same name and ARN.
    s.restart(k_two_accounts);
    auto r = s.call("DescribeTable", R"({"TableName":"orders"})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(body_of(r).at("Table").at("TableName").as_string() == "orders");
    BOOST_TEST(body_of(r).at("Table").at("TableArn").as_string() ==
               "arn:aws:dynamodb:us-east-1:111122223333:table/orders");
    r = s.call("GetItem", R"({"TableName":"orders","Key":{"pk":{"S":"old"}}})");
    BOOST_TEST(body_of(r).contains("Item"));

    // The other account sees none of it, and makes its own "orders".
    r = s.call("ListTables", "{}", "AKIDOTHER");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(table_names(r) == "[]");
    r = s.call("DescribeTable", R"({"TableName":"orders"})", "AKIDOTHER");
    BOOST_TEST(type_of(r) == "ResourceNotFoundException");
    BOOST_TEST(std::string(body_of(r).at("message").as_string()).find("444455556666") ==
               std::string::npos);
    r = s.call("CreateTable", std::string(k_orders), "AKIDOTHER");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(body_of(r).at("TableDescription").at("TableArn").as_string() ==
               "arn:aws:dynamodb:us-east-1:444455556666:table/orders");
    BOOST_REQUIRE(
        s.call("PutItem", R"({"TableName":"orders","Item":{"pk":{"S":"new"}}})", "AKIDOTHER")
            .result_int() == 200U);

    // Each reads only its own items and lists only its own table.
    r = s.call("Scan", R"({"TableName":"orders"})");
    BOOST_TEST(json::serialize(body_of(r).at("Items")) == R"([{"pk":{"S":"old"}}])");
    r = s.call("Scan", R"({"TableName":"orders"})", "AKIDOTHER");
    BOOST_TEST(json::serialize(body_of(r).at("Items")) == R"([{"pk":{"S":"new"}}])");
    BOOST_TEST(table_names(s.call("ListTables", "{}")) == R"(["orders"])");
    BOOST_TEST(table_names(s.call("ListTables", "{}", "AKIDOTHER")) == R"(["orders"])");

    // By ARN, the other account's table is cross-account: static keys are
    // refused it.
    r = s.call("GetItem", R"({"TableName":"arn:aws:dynamodb:us-east-1:444455556666:table/orders",)"
                          R"("Key":{"pk":{"S":"new"}}})");
    BOOST_TEST(type_of(r) == "AccessDeniedException");

    // And it cannot be turned off again: nothing is served.
    s.restart({});
    r = s.call("ListTables", "{}");
    BOOST_TEST(r.result_int() == 503U);
}

BOOST_AUTO_TEST_CASE(every_table_operation_finds_the_callers_table_under_namespaces) {
    // Each operation that takes a table name or ARN resolves it under the
    // caller's account, not as a catalog name of its own: a name such as
    // "444455556666/orders" is no valid table name, and a restored table
    // must land in the caller's account.
    const auto backups =
        raft::make_private_temp_directory(std::filesystem::temp_directory_path(), "ddb-ns-");
    auto settings = k_two_accounts;
    settings["KYTHIRA_DYNAMODB_BACKUP_DIR"] = backups.string();
    served s(settings);
    const std::string other = "AKIDOTHER";
    const std::string arn = "arn:aws:dynamodb:us-east-1:444455556666:table/orders";
    const auto ok = [&](std::string_view op, const std::string& body) {
        auto r = s.call(op, body, other);
        BOOST_TEST_INFO(op << ": " << r.body());
        BOOST_TEST_REQUIRE(r.result_int() == 200U);
        return body_of(r);
    };
    (void)ok("CreateTable", std::string(k_orders));

    (void)ok("UpdateTimeToLive", R"({"TableName":"orders","TimeToLiveSpecification":)"
                                 R"({"Enabled":true,"AttributeName":"expires"}})");
    BOOST_TEST(ok("DescribeTimeToLive", R"({"TableName":"orders"})")
                   .at("TimeToLiveDescription")
                   .at("TimeToLiveStatus")
                   .as_string() == "ENABLED");
    (void)ok("DescribeKinesisStreamingDestination", R"({"TableName":"orders"})");

    (void)ok("TagResource",
             R"({"ResourceArn":")" + arn + R"(","Tags":[{"Key":"team","Value":"blue"}]})");
    BOOST_TEST(json::serialize(
                   ok("ListTagsOfResource", R"({"ResourceArn":")" + arn + R"("})").at("Tags")) ==
               R"([{"Key":"team","Value":"blue"}])");

    json::object put;
    put["ResourceArn"] = arn;
    put["Policy"] = R"({"Version":"2012-10-17","Statement":[{"Effect":"Allow",)"
                    R"("Principal":{"AWS":"arn:aws:iam::111122223333:root"},)"
                    R"("Action":"dynamodb:GetItem","Resource":")" +
                    arn + R"("}]})";
    (void)ok("PutResourcePolicy", json::serialize(put));
    BOOST_TEST(ok("GetResourcePolicy", R"({"ResourceArn":")" + arn + R"("})").contains("Policy"));

    // A backup restores into the caller's account, under the name given.
    const auto backup = ok("CreateBackup", R"({"TableName":"orders","BackupName":"first"})");
    const std::string backup_arn(backup.at("BackupDetails").at("BackupArn").as_string());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (ok("DescribeBackup", R"({"BackupArn":")" + backup_arn + R"("})")
                   .at("BackupDescription")
                   .at("BackupDetails")
                   .at("BackupStatus")
                   .as_string() != "AVAILABLE" &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    const auto restored = ok("RestoreTableFromBackup", R"({"TargetTableName":"restored",)"
                                                       R"("BackupArn":")" +
                                                           backup_arn + R"("})");
    BOOST_TEST(restored.at("TableDescription").at("TableArn").as_string() ==
               "arn:aws:dynamodb:us-east-1:444455556666:table/restored");

    // So does a point-in-time restore of a table given by name.
    (void)ok("UpdateContinuousBackups",
             R"({"TableName":"orders","PointInTimeRecoverySpecification":)"
             R"({"PointInTimeRecoveryEnabled":true}})");
    auto r = s.call("RestoreTableToPointInTime",
                    R"({"SourceTableName":"orders","TargetTableName":"copy",)"
                    R"("UseLatestRestorableTime":true})",
                    other);
    BOOST_TEST_INFO("RestoreTableToPointInTime: " << r.body());
    BOOST_TEST((r.result_int() == 200U || type_of(r) == "InvalidRestoreTimeException"));

    BOOST_TEST(table_names(s.call("ListTables", "{}", other)).find("restored") !=
               std::string::npos);
    BOOST_TEST(table_names(s.call("ListTables", "{}")) == "[]");
    std::error_code ec;
    std::filesystem::remove_all(backups, ec);
}

namespace {

auto provisioned(std::string_view name, int read, int write) -> std::string {
    return R"({"TableName":")" + std::string(name) +
           R"(","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
           R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],)"
           R"("ProvisionedThroughput":{"ReadCapacityUnits":)" +
           std::to_string(read) + R"(,"WriteCapacityUnits":)" + std::to_string(write) + "}}";
}

}  // namespace

BOOST_AUTO_TEST_CASE(each_account_has_a_capacity_limit_the_operator_can_raise) {
    auto settings = k_two_accounts;
    settings["KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT"] = "100:100";
    settings["KYTHIRA_DYNAMODB_ACCOUNT_LIMITS"] = "444455556666=500:400";
    served s(settings);

    auto r = s.call("DescribeLimits", "{}");
    BOOST_TEST(body_of(r).at("AccountMaxReadCapacityUnits").as_int64() == 100);
    r = s.call("DescribeLimits", "{}", "AKIDOTHER");
    BOOST_TEST(body_of(r).at("AccountMaxReadCapacityUnits").as_int64() == 500);
    BOOST_TEST(body_of(r).at("AccountMaxWriteCapacityUnits").as_int64() == 400);

    // The owner's tables add up to at most 100 each way; on-demand tables
    // count for nothing.
    BOOST_REQUIRE(s.call("CreateTable", provisioned("first", 60, 10)).result_int() == 200U);
    r = s.call("CreateTable", provisioned("second", 50, 10));
    BOOST_TEST(type_of(r) == "LimitExceededException");
    BOOST_TEST(std::string(body_of(r).at("message").as_string()).find("110 read") !=
               std::string::npos);
    BOOST_TEST(s.call("CreateTable", provisioned("second", 40, 10)).result_int() == 200U);
    BOOST_TEST(s.call("CreateTable", std::string(k_orders)).result_int() == 200U);
    r = s.call("UpdateTable", R"({"TableName":"first","ProvisionedThroughput":)"
                              R"({"ReadCapacityUnits":61,"WriteCapacityUnits":10}})");
    BOOST_TEST(type_of(r) == "LimitExceededException");
    r = s.call("UpdateTable", R"({"TableName":"first","ProvisionedThroughput":)"
                              R"({"ReadCapacityUnits":50,"WriteCapacityUnits":10}})");
    BOOST_TEST(r.result_int() == 200U);

    // The other account's tables count against its own, raised limit.
    BOOST_TEST(s.call("CreateTable", provisioned("big", 450, 400), "AKIDOTHER").result_int() ==
               200U);
    r = s.call("CreateTable", provisioned("more", 1, 1), "AKIDOTHER");
    BOOST_TEST(type_of(r) == "LimitExceededException");
    BOOST_TEST(std::string(body_of(r).at("message").as_string()).find("401 write") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(each_account_has_a_table_count_limit_the_operator_can_raise) {
    auto settings = k_two_accounts;
    settings["KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT"] = "2:500";
    settings["KYTHIRA_DYNAMODB_TABLE_LIMITS"] = "444455556666=3:500";
    const auto backups =
        raft::make_private_temp_directory(std::filesystem::temp_directory_path(), "ddb-lim-");
    settings["KYTHIRA_DYNAMODB_BACKUP_DIR"] = backups.string();
    served s(settings);

    BOOST_REQUIRE(s.call("CreateTable", provisioned("one", 1, 1)).result_int() == 200U);
    BOOST_REQUIRE(s.call("CreateTable", provisioned("two", 1, 1)).result_int() == 200U);
    auto r = s.call("CreateTable", provisioned("three", 1, 1));
    BOOST_TEST(type_of(r) == "LimitExceededException");
    BOOST_TEST(std::string(body_of(r).at("message").as_string()) ==
               "Subscriber limit exceeded: the account has 2 tables, its limit of 2");

    // The other account counts only its own tables, against its own limit.
    for (const auto* name : {"one", "two", "three"}) {
        BOOST_TEST(s.call("CreateTable", provisioned(name, 1, 1), "AKIDOTHER").result_int() ==
                   200U);
    }
    BOOST_TEST(type_of(s.call("CreateTable", provisioned("four", 1, 1), "AKIDOTHER")) ==
               "LimitExceededException");

    // A restore makes a table, so it is refused at the limit too.
    r = s.call("CreateBackup", R"({"TableName":"one","BackupName":"first"})", "AKIDOTHER");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    const std::string backup_arn(body_of(r).at("BackupDetails").at("BackupArn").as_string());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (
        std::chrono::steady_clock::now() < deadline &&
        body_of(s.call("DescribeBackup", R"({"BackupArn":")" + backup_arn + R"("})", "AKIDOTHER"))
                .at("BackupDescription")
                .at("BackupDetails")
                .at("BackupStatus")
                .as_string() != "AVAILABLE") {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    r = s.call("RestoreTableFromBackup",
               R"({"TargetTableName":"four","BackupArn":")" + backup_arn + R"("})", "AKIDOTHER");
    BOOST_TEST(type_of(r) == "LimitExceededException");

    // A deleted table frees its place.
    BOOST_REQUIRE(s.call("DeleteTable", R"({"TableName":"one"})").result_int() == 200U);
    BOOST_TEST(s.call("CreateTable", provisioned("three", 1, 1)).result_int() == 200U);
    std::error_code ec;
    std::filesystem::remove_all(backups, ec);
}

BOOST_AUTO_TEST_CASE(table_limit_settings_are_checked) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT"] = "2500";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_DEFAULT_TABLE_LIMIT: expected tables:operations, got '2500'");
    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_TABLE_LIMITS"] = "111122223333=0:1";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_TABLE_LIMITS: expected account=tables:operations, got "
               "'111122223333=0:1'");
    vars["KYTHIRA_DYNAMODB_TABLE_LIMITS"] = "111122223333=10000:50";
    auto c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars)));
    BOOST_TEST(c.front.table_limits.at("111122223333").first == 10000U);
    BOOST_TEST(c.front.table_limits.at("111122223333").second == 50U);
    // AWS's defaults.
    c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(minimal_env())));
    BOOST_TEST(c.front.default_table_limit.first == 2500U);
    BOOST_TEST(c.front.default_table_limit.second == 500U);
}

BOOST_AUTO_TEST_CASE(account_limit_settings_are_checked) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT"] = "100";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_DEFAULT_ACCOUNT_LIMIT: expected read:write units, got '100'");
    vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_ACCOUNT_LIMITS"] = "111122223333=10:10, 4444=1:1";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_ACCOUNT_LIMITS: expected account=read:write, got '4444=1:1'");
    vars["KYTHIRA_DYNAMODB_ACCOUNT_LIMITS"] = "111122223333=10:10";
    const auto c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars)));
    BOOST_TEST(c.front.account_limits.at("111122223333").second == 10U);
}

namespace {

/// IAM as the daemon would hand it in: here it knows `AKIDIAM` (signed with
/// the test secret, so `call` works with it), lets it list and describe
/// tables only, and reports `extra` as keys it also has.
/// A fake IAM that knows AKIDIAM, the ids in `extra`, and any id added to
/// `later` once the gateway runs.
auto fake_iam(std::set<std::string> extra = {},
              std::shared_ptr<std::set<std::string>> later = nullptr) -> ddb::iam_hooks {
    ddb::iam_hooks h;
    h.authenticate = [](const sv4::request& req,
                        const sv4::service_rules& rules) -> kythira::aws_auth::authn_result {
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        const auto parsed = sv4::parse(req, rules, now);
        if (!parsed) {
            return parsed.error();
        }
        if (parsed->access_key_id != "AKIDIAM" ||
            !sv4::verify(*parsed, sv4::derive_signing_key(k_secret, parsed->scope))) {
            return sv4::invalid_client_token_id(rules.protocol);
        }
        kythira::aws_auth::principal_context p;
        p.account = "111122223333";
        p.access_key_id = "AKIDIAM";
        p.username = "iam-reader";
        p.arn = "arn:aws:iam::111122223333:user/iam-reader";
        return p;
    };
    h.authorize = [](const kythira::aws_auth::principal_context& who,
                     const kythira::aws_auth::authz_request& r) {
        kythira::aws_auth::authz_decision d;
        d.allowed = who.access_key_id == "AKIDIAM" &&
                    (r.action == "dynamodb:ListTables" || r.action == "dynamodb:DescribeTable");
        return d;
    };
    h.has_key = [extra = std::move(extra), later = std::move(later)](std::string_view id) {
        return id == "AKIDIAM" || extra.contains(std::string(id)) ||
               (later && later->contains(std::string(id)));
    };
    return h;
}

}  // namespace

BOOST_AUTO_TEST_CASE(static_keys_iam_or_both_authenticate) {
    // Both: static keys are the static authorizer's, the rest IAM's.
    served s({{"KYTHIRA_DYNAMODB_AUTH", "both"}}, fake_iam());
    BOOST_REQUIRE(s.call("CreateTable", std::string(k_orders)).result_int() == 200U);
    auto r = s.call("ListTables", "{}", "AKIDIAM");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(table_names(r) == R"(["orders"])");
    r = s.call("DeleteTable", R"({"TableName":"orders"})", "AKIDIAM");
    BOOST_TEST(type_of(r) == "AccessDeniedException");
    r = s.call("ListTables", "{}", "AKIDNOBODY");
    BOOST_TEST(r.result_int() == 400U);

    // A key IAM makes later with a static key's id is refused per request.
    auto later = std::make_shared<std::set<std::string>>();
    served c({{"KYTHIRA_DYNAMODB_AUTH", "both"}}, fake_iam({}, later));
    BOOST_TEST(c.call("ListTables", "{}").result_int() == 200U);
    later->insert("AKIDADMIN");
    r = c.call("ListTables", "{}");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(type_of(r) == "UnrecognizedClientException");

    // IAM alone: no static keys, and the owner named.
    served i({{"KYTHIRA_DYNAMODB_AUTH", "iam"},
              {"KYTHIRA_DYNAMODB_STATIC_KEYS", ""},
              {"KYTHIRA_DYNAMODB_ACCOUNT_ID", "111122223333"}},
             fake_iam());
    BOOST_TEST(i.call("ListTables", "{}", "AKIDIAM").result_int() == 200U);
    BOOST_TEST(i.call("ListTables", "{}").result_int() == 400U);  // AKIDADMIN is not IAM's

    // A key id both know does not start, and a build without IAM cannot
    // run IAM.
    BOOST_CHECK_THROW(s.restart({{"KYTHIRA_DYNAMODB_AUTH", "both"}}, fake_iam({"AKIDREAD"})),
                      std::invalid_argument);
    BOOST_CHECK_THROW(s.restart({{"KYTHIRA_DYNAMODB_AUTH", "both"}}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(auth_setting_is_checked) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_AUTH"] = "password";
    BOOST_TEST(config_error(vars) == "KYTHIRA_DYNAMODB_AUTH: static, iam or both, not 'password'");
    vars["KYTHIRA_DYNAMODB_AUTH"] = "iam";
    BOOST_TEST(config_error(vars).starts_with("KYTHIRA_DYNAMODB_AUTH=iam takes no static keys"));
    vars.erase("KYTHIRA_DYNAMODB_STATIC_KEYS");
    BOOST_TEST(config_error(vars).starts_with("KYTHIRA_DYNAMODB_ACCOUNT_ID is required"));
    vars["KYTHIRA_DYNAMODB_ACCOUNT_ID"] = "111122223333";
    BOOST_TEST(config_error(vars) == "ok");
    vars["KYTHIRA_DYNAMODB_AUTH"] = "both";
    BOOST_TEST(config_error(vars).starts_with("no access keys"));
}

BOOST_AUTO_TEST_CASE(replication_principals_per_account_are_read) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_REPLICA_PEERS"] = "us-west-2=https://west.example:8000";
    vars["KYTHIRA_DYNAMODB_REPLICA_ACCESS_KEY_ID"] = "AKIDREPL";
    vars["KYTHIRA_DYNAMODB_REPLICA_SECRET_ACCESS_KEY"] = "repl-secret";
    vars["KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS"] =
        "444455556666:AKIDOTHER:other-secret, 777788889999:AKIDTHIRD:third:secret";
    const auto c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars)));
    BOOST_TEST_REQUIRE(c.replica_peers.size() == 1U);
    const auto& keys = c.replica_peers[0].account_keys;
    BOOST_TEST(keys.size() == 2U);
    BOOST_TEST(keys.at("444455556666").first == "AKIDOTHER");
    BOOST_TEST(keys.at("444455556666").second == "other-secret");
    // Everything after the second colon is the secret.
    BOOST_TEST(keys.at("777788889999").second == "third:secret");
    vars["KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS"] = "444455556666:AKIDOTHER";
    BOOST_TEST(config_error(vars) ==
               "KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS: expected account:access_key_id:secret, "
               "got '444455556666:...'");
    vars.erase("KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS");
    vars["KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE"] = "/nonexistent/replica-keys";
    BOOST_TEST(
        config_error(vars) ==
        "KYTHIRA_DYNAMODB_REPLICA_ACCOUNT_KEYS_FILE: cannot read '/nonexistent/replica-keys'");
}

BOOST_AUTO_TEST_CASE(namespaces_setting_is_on_or_off) {
    auto vars = minimal_env();
    BOOST_TEST(
        !std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).namespaces);
    vars["KYTHIRA_DYNAMODB_NAMESPACES"] = "on";
    BOOST_TEST(
        std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).namespaces);
    vars["KYTHIRA_DYNAMODB_NAMESPACES"] = "yes";
    BOOST_TEST(config_error(vars) == "KYTHIRA_DYNAMODB_NAMESPACES: on or off, not 'yes'");
}

BOOST_AUTO_TEST_CASE(roles_and_signatures_are_enforced) {
    served s;
    // The read-only key may not write.
    auto r = s.call("CreateTable",
                    R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
                    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
                    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})",
                    "AKIDREAD");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(type_of(r) == "AccessDeniedException");

    // An unsigned request learns nothing. (The core verifier's error type
    // for this case is shared with IAM and Kinesis; the message is AWS's.)
    http::request<http::string_body> req{http::verb::post, "/", 11};
    req.set(http::field::content_type, "application/x-amz-json-1.0");
    req.set("X-Amz-Target", "DynamoDB_20120810.ListTables");
    req.body() = "{}";
    const auto res = s.send(std::move(req));
    BOOST_TEST(res.result_int() == 400U);
    BOOST_TEST(std::string(body_of(res).at("message").as_string()) ==
               "Request is missing Authentication Token");
}

BOOST_AUTO_TEST_CASE(partiql_statements_are_authorized_by_their_partiql_action) {
    served s;
    auto r = s.call("CreateTable",
                    R"({"TableName":"orders","BillingMode":"PAY_PER_REQUEST",)"
                    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
                    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    r = s.call("ExecuteStatement", R"j({"Statement":"INSERT INTO orders VALUE {'pk':'a'}"})j");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());

    // The read-only key may select (PartiQLSelect) but not insert
    // (PartiQLInsert), whether alone or inside a transaction.
    r = s.call("ExecuteStatement", R"j({"Statement":"SELECT * FROM orders WHERE pk = 'a'"})j",
               "AKIDREAD");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(body_of(r).at("Items").as_array().size() == 1U);
    r = s.call("ExecuteStatement", R"j({"Statement":"INSERT INTO orders VALUE {'pk':'b'}"})j",
               "AKIDREAD");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(type_of(r) == "AccessDeniedException");
    BOOST_TEST(std::string(body_of(r).at("message").as_string()).find("dynamodb:PartiQLInsert") !=
               std::string::npos);
    r = s.call("ExecuteTransaction",
               R"j({"TransactStatements":[{"Statement":"DELETE FROM orders WHERE pk = 'a'"}]})j",
               "AKIDREAD");
    BOOST_TEST(type_of(r) == "AccessDeniedException");
    r = s.call("ExecuteStatement", R"j({"Statement":"SELECT * FROM orders WHERE pk = 'a'"})j");
    BOOST_TEST(body_of(r).at("Items").as_array().size() == 1U);
}

// ---------------------------------------------------------------------------
// A cluster node: its settings, and the forward endpoint peers send ops to.
// ---------------------------------------------------------------------------

namespace {

constexpr std::string_view k_forward_secret = "0123456789abcdef-forward";

auto cluster_env() -> std::map<std::string, std::string> {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_NODE_ID"] = "1";
    vars["KYTHIRA_DYNAMODB_PEERS"] =
        "1=http://10.0.0.1:7000, 2=http://10.0.0.2:7000,"
        "3=http://10.0.0.3:7000";
    vars["KYTHIRA_DYNAMODB_PEER_GATEWAYS"] = "2=10.0.0.2:8000,3=[fd00::3]:8443";
    vars["KYTHIRA_DYNAMODB_FORWARD_SECRET"] = std::string(k_forward_secret);
    return vars;
}

}  // namespace

BOOST_AUTO_TEST_CASE(cluster_settings_are_read) {
    auto vars = cluster_env();
    vars["KYTHIRA_DYNAMODB_RAFT_BIND"] = "10.0.0.1";
    vars["KYTHIRA_DYNAMODB_RAFT_PORT"] = "7100";
    vars["KYTHIRA_DYNAMODB_FORWARD_CA"] = "/etc/kythira/ca.pem";
    vars["KYTHIRA_DYNAMODB_ENGINE"] = "rocksdb";
    vars["KYTHIRA_DYNAMODB_DATA_DIR"] = "/var/lib/kythira";
    BOOST_REQUIRE_EQUAL(config_error(vars), "ok");
    BOOST_TEST(std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars)))
                   .compat.throttling);
    vars["KYTHIRA_DYNAMODB_COMPAT"] = " throttling = off , gsi-consistency=sync,";
    {
        const auto compat =
            std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).compat;
        BOOST_TEST(!compat.throttling);
        BOOST_TEST(!compat.async_gsi);
    }
    vars.erase("KYTHIRA_DYNAMODB_COMPAT");
    vars["KYTHIRA_DYNAMODB_LOG_LEVEL"] = " warning ";
    BOOST_TEST(
        (std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).log_level ==
         kythira::log_level::warning));
    vars.erase("KYTHIRA_DYNAMODB_LOG_LEVEL");
    auto r = ddb::gateway_config_from_env(env_of(vars));
    const auto& c = std::get<ddb::gateway_config>(r);
    BOOST_TEST(c.engine == "rocksdb");
    BOOST_TEST((c.log_level == kythira::log_level::info));
    BOOST_TEST(c.cluster.enabled());
    BOOST_TEST(c.cluster.node_id == "1");
    BOOST_TEST(c.cluster.peers.size() == 3U);
    BOOST_TEST(c.cluster.peers.at("2") == "http://10.0.0.2:7000");
    BOOST_TEST(c.cluster.raft_bind == "10.0.0.1");
    BOOST_TEST(c.cluster.raft_port == 7100U);
    BOOST_TEST(c.cluster.forward_secret == k_forward_secret);
    BOOST_TEST(c.cluster.forward_ca_path == "/etc/kythira/ca.pem");
    BOOST_REQUIRE(c.cluster.peer_gateways.size() == 2U);
    BOOST_TEST(c.cluster.peer_gateways.at("2").host == "10.0.0.2");
    BOOST_TEST(c.cluster.peer_gateways.at("3").host == "fd00::3");
    BOOST_TEST(c.cluster.peer_gateways.at("3").port == 8443U);
    // Automatic splits are on at the host's thresholds by default.
    BOOST_TEST(c.cluster.splits_enabled());
    BOOST_TEST(c.cluster.split_bytes == ddb::cluster_config::k_default_split_bytes);
    BOOST_TEST(c.cluster.split_keys == ddb::cluster_config::k_default_split_keys);
    BOOST_TEST((c.cluster.split_interval == std::chrono::hours{1}));
    {
        auto v = vars;
        v["KYTHIRA_DYNAMODB_SPLIT_BYTES"] = "65536";
        v["KYTHIRA_DYNAMODB_SPLIT_KEYS"] = "0";
        v["KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS"] = "2000";
        const auto k =
            std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(v))).cluster;
        BOOST_TEST(k.split_bytes == 65536U);
        BOOST_TEST(k.split_keys == 0U);
        BOOST_TEST((k.split_interval == std::chrono::milliseconds{2000}));
        BOOST_TEST(k.splits_enabled());
        v["KYTHIRA_DYNAMODB_SPLIT_BYTES"] = "0";
        BOOST_TEST(!std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(v)))
                        .cluster.splits_enabled());
    }

    // Without PEERS there is no cluster; one PEERS entry is a cluster of
    // one, which needs no secret or gateways.
    BOOST_TEST(!std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(minimal_env())))
                    .cluster.enabled());
    auto one = minimal_env();
    one["KYTHIRA_DYNAMODB_NODE_ID"] = "a";
    one["KYTHIRA_DYNAMODB_PEERS"] = "a=http://127.0.0.1:7000";
    BOOST_TEST(config_error(one) == "ok");
}

BOOST_AUTO_TEST_CASE(bad_cluster_settings_are_refused_with_the_variable_named) {
    const auto with = [](const std::string& name, const std::optional<std::string>& value) {
        auto vars = cluster_env();
        if (value) {
            vars[name] = *value;
        } else {
            vars.erase(name);
        }
        return config_error(vars);
    };
    BOOST_TEST(with("KYTHIRA_DYNAMODB_NODE_ID", std::nullopt) ==
               "KYTHIRA_DYNAMODB_NODE_ID is required with KYTHIRA_DYNAMODB_PEERS");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_NODE_ID", "9") ==
               "KYTHIRA_DYNAMODB_PEERS must include this node's own id '9'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_PEERS", "1=http://a:1,1=http://b:1") ==
               "KYTHIRA_DYNAMODB_PEERS: id '1' appears twice");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_PEERS", "1") ==
               "KYTHIRA_DYNAMODB_PEERS: expected id=value, got '1'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_RAFT_PORT", "70000") ==
               "KYTHIRA_DYNAMODB_RAFT_PORT: not a port: '70000'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_SPLIT_BYTES", "lots") ==
               "KYTHIRA_DYNAMODB_SPLIT_BYTES: not a count: 'lots'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS", "0") ==
               "KYTHIRA_DYNAMODB_SPLIT_INTERVAL_MS: not a positive count: '0'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_FORWARD_SECRET", "short")
                   .find("KYTHIRA_DYNAMODB_FORWARD_SECRET is required") == 0U);
    BOOST_TEST(with("KYTHIRA_DYNAMODB_FORWARD_SECRET", std::nullopt)
                   .find("KYTHIRA_DYNAMODB_FORWARD_SECRET is required") == 0U);
    BOOST_TEST(with("KYTHIRA_DYNAMODB_PEER_GATEWAYS", "2=10.0.0.2:8000") ==
               "KYTHIRA_DYNAMODB_PEER_GATEWAYS has no gateway for peer '3'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_PEER_GATEWAYS", "2=10.0.0.2,3=h:1") ==
               "KYTHIRA_DYNAMODB_PEER_GATEWAYS: '10.0.0.2' is not host:port");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_ENGINE", "rocksdb") ==
               "KYTHIRA_DYNAMODB_ENGINE=rocksdb needs KYTHIRA_DYNAMODB_DATA_DIR");
    auto single = minimal_env();
    single["KYTHIRA_DYNAMODB_ENGINE"] = "rocksdb";
    BOOST_TEST(config_error(single) ==
               "KYTHIRA_DYNAMODB_ENGINE=rocksdb needs a cluster: set "
               "KYTHIRA_DYNAMODB_PEERS (it may list only this node)");
}

// Independent layers task 7: KYTHIRA_DYNAMODB_VOTERS names the voters the
// cluster formed with (a data node outside them joins as an evacuation's
// target), and KYTHIRA_DYNAMODB_DISCARD_REPLICAS lets a node give up its
// replicas.
BOOST_AUTO_TEST_CASE(founding_voters_and_discarding_replicas_are_configured) {
    const auto parsed = [](const std::map<std::string, std::string>& v) {
        return std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(v))).cluster;
    };
    // Unset, every peer founded the cluster, as before.
    const auto all = parsed(cluster_env());
    BOOST_TEST(all.voters.empty());
    BOOST_TEST(all.founding_voters() == (std::vector<std::string>{"1", "2", "3"}));
    BOOST_TEST(!all.outside_voters());
    BOOST_TEST(!all.discard_replicas);
    BOOST_TEST(all.capacity_share() == 1.0 / 3.0);

    // Listed in any order, kept sorted (a voter's position is its split id
    // range); a node left out is outside them.
    auto v = cluster_env();
    v["KYTHIRA_DYNAMODB_VOTERS"] = "3, 2";
    const auto two = parsed(v);
    BOOST_TEST(two.founding_voters() == (std::vector<std::string>{"2", "3"}));
    BOOST_TEST(two.outside_voters());
    // Each front end's share counts the founding voters, not the peers.
    BOOST_TEST(two.capacity_share() == 0.5);
    v["KYTHIRA_DYNAMODB_VOTERS"] = "1,2,3,1";
    BOOST_TEST(parsed(v).voters == (std::vector<std::string>{"1", "2", "3"}));
    BOOST_TEST(!parsed(v).outside_voters());

    v["KYTHIRA_DYNAMODB_VOTERS"] = "1,7";
    BOOST_TEST(config_error(v) == "KYTHIRA_DYNAMODB_VOTERS: '7' is not in KYTHIRA_DYNAMODB_PEERS");
    v.erase("KYTHIRA_DYNAMODB_VOTERS");

    v["KYTHIRA_DYNAMODB_DISCARD_REPLICAS"] = "1";
    BOOST_TEST(parsed(v).discard_replicas);
    v["KYTHIRA_DYNAMODB_DISCARD_REPLICAS"] = "yes";
    BOOST_TEST(config_error(v) == "KYTHIRA_DYNAMODB_DISCARD_REPLICAS: expected 0 or 1, got 'yes'");
}

namespace {

constexpr std::string_view k_strong_secret = "0123456789abcdef-strong";

/// Region us-east-1's node 1, in a strong host with one voter in each of
/// three regions.
auto strong_env() -> std::map<std::string, std::string> {
    auto vars = cluster_env();
    vars["KYTHIRA_DYNAMODB_REGION"] = "us-east-1";
    vars["KYTHIRA_DYNAMODB_STRONG_NODE_ID"] = "11";
    vars["KYTHIRA_DYNAMODB_STRONG_PEERS"] =
        "11=us-east-1@http://10.0.0.1:7001,21=us-east-2@http://10.1.0.1:7001,"
        "31=us-west-2@http://10.2.0.1:7001";
    vars["KYTHIRA_DYNAMODB_STRONG_GATEWAYS"] = "21=10.1.0.1:8000,31=10.2.0.1:8000";
    vars["KYTHIRA_DYNAMODB_STRONG_SECRET"] = std::string(k_strong_secret);
    return vars;
}

}  // namespace

BOOST_AUTO_TEST_CASE(strong_host_settings_are_read) {
    BOOST_TEST(!std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(cluster_env())))
                    .strong.enabled());
    auto vars = strong_env();
    vars["KYTHIRA_DYNAMODB_STRONG_RAFT_PORT"] = "7201";
    vars["KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS"] = "100";
    BOOST_REQUIRE_EQUAL(config_error(vars), "ok");
    const auto k = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).strong;
    BOOST_TEST(k.enabled());
    BOOST_TEST(k.node_id == "11");
    BOOST_TEST(k.peers.size() == 3U);
    BOOST_TEST(k.peers.at("21").region == "us-east-2");
    BOOST_TEST(k.peers.at("21").url == "http://10.1.0.1:7001");
    BOOST_TEST((k.regions() == std::vector<std::string>{"us-east-1", "us-east-2", "us-west-2"}));
    BOOST_TEST((k.voters_in("us-west-2") == std::vector<std::string>{"31"}));
    BOOST_TEST(k.raft_port == 7201U);
    BOOST_TEST(k.gateways.at("31").host == "10.2.0.1");
    BOOST_TEST(k.forward_secret == k_strong_secret);
    BOOST_TEST((k.heartbeat == std::chrono::milliseconds{100}));
    BOOST_TEST((k.election_min == std::chrono::milliseconds{2500}));
    BOOST_TEST((k.election_max == std::chrono::milliseconds{5000}));
}

BOOST_AUTO_TEST_CASE(bad_strong_host_settings_are_refused_with_the_variable_named) {
    const auto with = [](const std::string& name, const std::optional<std::string>& value) {
        auto vars = strong_env();
        if (value) {
            vars[name] = *value;
        } else {
            vars.erase(name);
        }
        return config_error(vars);
    };
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_NODE_ID", std::nullopt) ==
               "KYTHIRA_DYNAMODB_STRONG_NODE_ID is required with KYTHIRA_DYNAMODB_STRONG_PEERS");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_NODE_ID", "21") ==
               "KYTHIRA_DYNAMODB_STRONG_PEERS puts this node in region 'us-east-2', but "
               "KYTHIRA_DYNAMODB_REGION is 'us-east-1'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_NODE_ID", "99") ==
               "KYTHIRA_DYNAMODB_STRONG_PEERS must include this node's own id '99'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_PEERS", "11=http://10.0.0.1:7001") ==
               "KYTHIRA_DYNAMODB_STRONG_PEERS: expected id=region@url, got "
               "'11=http://10.0.0.1:7001'");
    BOOST_TEST(
        with("KYTHIRA_DYNAMODB_STRONG_PEERS", "11=us-east-1@http://a:1,21=us-east-2@http://b:1") ==
        "KYTHIRA_DYNAMODB_STRONG_PEERS must name exactly three regions, not 2");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_PEERS",
                    "11=us-east-1@http://a:1,12=us-east-1@http://a:2,21=us-east-2@http://b:1,"
                    "31=us-west-2@http://c:1")
                   .find("must give every region the same number of voters") != std::string::npos);
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_SECRET", "short")
                   .find("KYTHIRA_DYNAMODB_STRONG_SECRET is required") == 0U);
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_GATEWAYS", "21=10.1.0.1:8000") ==
               "KYTHIRA_DYNAMODB_STRONG_GATEWAYS has no gateway for strong peer '31'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_RAFT_PORT", "x") ==
               "KYTHIRA_DYNAMODB_STRONG_RAFT_PORT: not a port: 'x'");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_ELECTION_MIN_MS", "100") ==
               "KYTHIRA_DYNAMODB_STRONG_*_MS: need heartbeat < election min < election max");
    BOOST_TEST(with("KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS", "0") ==
               "KYTHIRA_DYNAMODB_STRONG_HEARTBEAT_MS: not a positive count: '0'");
    auto single = minimal_env();
    single["KYTHIRA_DYNAMODB_STRONG_PEERS"] = strong_env()["KYTHIRA_DYNAMODB_STRONG_PEERS"];
    BOOST_TEST(config_error(single) ==
               "KYTHIRA_DYNAMODB_STRONG_PEERS needs a cluster: set KYTHIRA_DYNAMODB_PEERS");
}

BOOST_AUTO_TEST_CASE(a_forwarded_op_needs_a_fresh_mac_over_its_body) {
    const std::uint64_t t = 1794300000123ULL;
    const auto mac = ddb::forward_mac(k_forward_secret, t, "op");
    BOOST_TEST(mac.size() == 64U);
    BOOST_TEST(ddb::forward_authentic(k_forward_secret, std::to_string(t), mac, "op", t));
    // Within the allowed skew either way, and not beyond it.
    BOOST_TEST(ddb::forward_authentic(k_forward_secret, std::to_string(t), mac, "op", t + 60000));
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, std::to_string(t), mac, "op", t + 60001));
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, std::to_string(t), mac, "op", t - 60001));
    // Another body, time, secret or MAC fails.
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, std::to_string(t), mac, "op2", t));
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, std::to_string(t + 1), mac, "op", t));
    BOOST_TEST(!ddb::forward_authentic("another-secret-16", std::to_string(t), mac, "op", t));
    BOOST_TEST(
        !ddb::forward_authentic(k_forward_secret, std::to_string(t), mac.substr(1), "op", t));
    // A malformed time, or no secret at all, fails.
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, "", mac, "op", t));
    BOOST_TEST(!ddb::forward_authentic(k_forward_secret, "12x", mac, "op", t));
    BOOST_TEST(
        !ddb::forward_authentic("", std::to_string(t), ddb::forward_mac("", t, "op"), "op", t));
}

namespace {

/// local_backend that also runs forwarded ops, as raft_backend does: here
/// it echoes them.
struct op_backend : ddb::local_backend<> {
    using ddb::local_backend<>::local_backend;
    auto serve(std::string_view op) -> std::string { return "served:" + std::string(op); }
};

/// A gateway over op_backend with a forward secret, on a free port.
struct forwarding {
    kythira::memory_kv_engine engine;
    op_backend backend{engine};
    std::optional<ddb::gateway<op_backend>> gw;

    explicit forwarding(std::string_view secret,
                        kythira::layers::role_set roles = kythira::layers::role_set::all()) {
        auto vars = minimal_env();
        vars["KYTHIRA_DYNAMODB_BIND"] = "127.0.0.1";
        vars["KYTHIRA_DYNAMODB_PORT"] = "0";
        auto c = ddb::gateway_config_from_env(env_of(vars));
        BOOST_REQUIRE(std::holds_alternative<ddb::gateway_config>(c));
        auto cfg = std::get<ddb::gateway_config>(c);
        cfg.cluster.forward_secret = std::string(secret);
        cfg.roles = roles;
        gw.emplace(cfg, backend);
        gw->start();
    }

    auto post(const std::string& body, std::optional<std::uint64_t> time, const std::string& mac,
              std::string_view target = ddb::k_forward_path) -> http::response<http::string_body> {
        boost::asio::io_context ioc;
        boost::beast::tcp_stream s(ioc);
        s.expires_after(std::chrono::seconds(10));
        s.connect({boost::asio::ip::make_address("127.0.0.1"), gw->port()});
        http::request<http::string_body> req{
            target == "/" && body.empty() ? http::verb::get : http::verb::post, target, 11};
        req.set(http::field::host, "127.0.0.1");
        if (time) {
            req.set(ddb::k_forward_time_header, std::to_string(*time));
        }
        req.set(ddb::k_forward_mac_header, mac);
        req.body() = body;
        req.prepare_payload();
        http::write(s, req);
        boost::beast::flat_buffer buf;
        http::response<http::string_body> res;
        http::read(s, buf, res);
        return res;
    }
};

auto now_ms() -> std::uint64_t {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_forward_endpoint_serves_authentic_ops_only) {
    forwarding f(k_forward_secret);
    const auto t = now_ms();
    auto r = f.post("abc", t, ddb::forward_mac(k_forward_secret, t, "abc"));
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body() == "served:abc");

    // A wrong MAC, a stale time, or no time: refused, and the op not run.
    BOOST_TEST(f.post("abc", t, ddb::forward_mac(k_forward_secret, t, "abd")).result_int() == 403U);
    const auto old = t - 120000;
    BOOST_TEST(f.post("abc", old, ddb::forward_mac(k_forward_secret, old, "abc")).result_int() ==
               403U);
    BOOST_TEST(
        f.post("abc", std::nullopt, ddb::forward_mac(k_forward_secret, t, "abc")).result_int() ==
        403U);

    // The forward client reaches it and gets the answer back.
    const ddb::forward_client client(
        ddb::forward_client_config{.secret = std::string(k_forward_secret), .tls = false},
        {{"7", ddb::forward_peer{"127.0.0.1", f.gw->port()}}});
    BOOST_TEST(client.send("7", "xyz").value_or("none") == "served:xyz");
    BOOST_TEST(!client.send("8", "xyz").has_value());  // no such peer
    const ddb::forward_client wrong(
        ddb::forward_client_config{.secret = "a-different-secret", .tls = false},
        {{"7", ddb::forward_peer{"127.0.0.1", f.gw->port()}}});
    BOOST_TEST(!wrong.send("7", "xyz").has_value());  // refused: 403
}

BOOST_AUTO_TEST_CASE(without_a_secret_the_forward_path_is_not_served) {
    // A single node has no secret: the path is just an unsigned request to
    // the front end, which refuses it.
    forwarding f("");
    const auto t = now_ms();
    const auto r = f.post("abc", t, ddb::forward_mac("", t, "abc"));
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(r.body().find("served:") == std::string::npos);
}

// KYTHIRA_DYNAMODB_ROLES (.kiro/specs/dynamodb-independent-layers/ task 1).

BOOST_AUTO_TEST_CASE(a_node_runs_all_four_roles_unless_told_otherwise) {
    const auto all = kythira::layers::role_set::all();
    BOOST_TEST(
        (std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(minimal_env()))).roles ==
         all));
    BOOST_TEST(
        (std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(cluster_env()))).roles ==
         all));
    // Naming all four is the same as naming none, with or without a
    // cluster.
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_ROLES"] = "segments, data,front_end ,gateway";
    BOOST_REQUIRE_EQUAL(config_error(vars), "ok");
    BOOST_TEST(
        (std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars))).roles == all));
}

BOOST_AUTO_TEST_CASE(a_cluster_voter_can_run_the_data_role_alone) {
    auto vars = cluster_env();
    vars["KYTHIRA_DYNAMODB_ROLES"] = "data,segments";
    BOOST_REQUIRE_EQUAL(config_error(vars), "ok");
    const auto c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(vars)));
    using kythira::layers::role;
    BOOST_TEST(c.roles.has(role::data));
    BOOST_TEST(c.roles.has(role::segments));
    BOOST_TEST(!c.roles.has(role::gateway));
    BOOST_TEST(!c.roles.has(role::front_end));
    BOOST_TEST(c.roles.to_string() == "data,segments");
    // A data node is a voter: it must still be among the peers.
    vars["KYTHIRA_DYNAMODB_NODE_ID"] = "9";
    BOOST_TEST(config_error(vars).find("must include this node's own id") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(a_role_set_the_node_cannot_serve_stops_it_naming_what_is_missing) {
    const auto error_for = [](std::map<std::string, std::string> vars, const std::string& roles) {
        vars["KYTHIRA_DYNAMODB_ROLES"] = roles;
        return config_error(std::move(vars));
    };
    const auto has = [](const std::string& text, std::string_view part) {
        BOOST_TEST_INFO("error: " << text);
        return text.find(part) != std::string::npos;
    };
    // Bad names are refused with the variable named.
    BOOST_TEST(has(error_for(cluster_env(), "data,segment"), "KYTHIRA_DYNAMODB_ROLES:"));
    BOOST_TEST(has(error_for(cluster_env(), "data,data,segments"), "KYTHIRA_DYNAMODB_ROLES:"));
    BOOST_TEST(has(error_for(cluster_env(), ""), "KYTHIRA_DYNAMODB_ROLES"));
    // No data role: no voter (tasks 4 to 6). Segments without data runs
    // alone (a segment node, task 6).
    for (const auto* roles : {"gateway,front_end", "front_end", "gateway", "segments"}) {
        BOOST_TEST(has(error_for(cluster_env(), roles), "unset KYTHIRA_DYNAMODB_PEERS"));
    }
    BOOST_TEST(has(error_for(cluster_env(), "gateway,front_end,segments"),
                   "KYTHIRA_DYNAMODB_ROLES=segments, or add data"));
    // A gateway alone hands calls to front ends, so it must name them.
    BOOST_TEST(has(error_for(minimal_env(), "gateway"), "set KYTHIRA_DYNAMODB_FRONT_END_NODES"));
    // Data without segments keeps its change log on a segment node, so it
    // must name them (task 6).
    BOOST_TEST(has(error_for(cluster_env(), "gateway,front_end,data"),
                   "set KYTHIRA_DYNAMODB_SEGMENT_NODES"));
    BOOST_TEST(has(error_for(cluster_env(), "data"), "set KYTHIRA_DYNAMODB_SEGMENT_NODES"));
    // A voter whose gateway is apart from its front end (task 5) names the
    // front ends; one whose front end serves only gateways needs nothing.
    BOOST_TEST(has(error_for(cluster_env(), "gateway,data,segments"),
                   "set KYTHIRA_DYNAMODB_FRONT_END_NODES"));
    BOOST_TEST(error_for(cluster_env(), "front_end,data,segments") == "ok");
    // A data node with no cluster has nobody to serve.
    BOOST_TEST(has(error_for(minimal_env(), "data,segments"), "set KYTHIRA_DYNAMODB_PEERS"));
    // Every message starts with the set as the node read it.
    BOOST_TEST(error_for(cluster_env(), "segments,data,gateway")
                   .starts_with("KYTHIRA_DYNAMODB_ROLES=gateway,data,segments: "));
}

BOOST_AUTO_TEST_CASE(segment_nodes_and_data_nodes_on_volumes_are_configured) {
    // .kiro/specs/dynamodb-independent-layers/ task 6.
    using kythira::layers::role;
    const auto has = [](const std::string& text, std::string_view part) {
        BOOST_TEST_INFO("error: " << text);
        return text.find(part) != std::string::npos;
    };
    const std::string segments = "11=seg-a:8443@a, 12=seg-b:8443@b,13=seg-c:8443@c";

    // A data node without segments, on three segment nodes.
    auto data = cluster_env();
    data["KYTHIRA_DYNAMODB_ROLES"] = "gateway,front_end,data";
    data["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = segments;
    BOOST_REQUIRE_EQUAL(config_error(data), "ok");
    auto c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(data)));
    BOOST_TEST(!c.roles.has(role::segments));
    BOOST_REQUIRE_EQUAL(c.cluster.segment_nodes.size(), 3U);
    BOOST_TEST(c.cluster.segment_nodes[1]._id == "12");
    BOOST_TEST(c.cluster.segment_nodes[1]._endpoint == "seg-b:8443");
    BOOST_TEST(c.cluster.segment_nodes[1]._placement_group == "b");
    BOOST_TEST(c.cluster.volume_replace_after.count() == 60000);
    data["KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS"] = "2500";
    c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(data)));
    BOOST_TEST(c.cluster.volume_replace_after.count() == 2500);
    // Below a second, or not a count: refused.
    data["KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS"] = "999";
    BOOST_TEST(has(config_error(data), "KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS"));
    data.erase("KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS");
    // Three voters need three segment nodes, so no two volumes share one.
    data["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = "11=seg-a:8443,12=seg-b:8443";
    BOOST_TEST(has(config_error(data), "need 3 segment nodes"));
    // A malformed list, and one without the forward secret.
    data["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = "11=seg-a";
    BOOST_TEST(has(config_error(data), "KYTHIRA_DYNAMODB_SEGMENT_NODES:"));
    data["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = segments;
    data.erase("KYTHIRA_DYNAMODB_FORWARD_SECRET");
    BOOST_TEST(has(config_error(data),
                   "KYTHIRA_DYNAMODB_FORWARD_SECRET is required with "
                   "KYTHIRA_DYNAMODB_SEGMENT_NODES"));

    // A segment node: alone, no peers, found in the list, with a directory.
    auto seg = minimal_env();
    seg["KYTHIRA_DYNAMODB_ROLES"] = "segments";
    seg["KYTHIRA_DYNAMODB_SEGMENT_NODES"] = segments;
    seg["KYTHIRA_DYNAMODB_FORWARD_SECRET"] = std::string(k_forward_secret);
    seg["KYTHIRA_DYNAMODB_NODE_ID"] = "12";
    seg["KYTHIRA_DYNAMODB_DATA_DIR"] = "/var/lib/kythira/seg-b";
    BOOST_REQUIRE_EQUAL(config_error(seg), "ok");
    c = std::get<ddb::gateway_config>(ddb::gateway_config_from_env(env_of(seg)));
    BOOST_TEST(c.roles.to_string() == "segments");
    BOOST_TEST(c.cluster.node_id == "12");
    BOOST_TEST(!c.cluster.enabled());
    seg["KYTHIRA_DYNAMODB_NODE_ID"] = "14";
    BOOST_TEST(has(config_error(seg), "set KYTHIRA_DYNAMODB_NODE_ID to its id there"));
    seg["KYTHIRA_DYNAMODB_NODE_ID"] = "12";
    seg.erase("KYTHIRA_DYNAMODB_DATA_DIR");
    BOOST_TEST(has(config_error(seg), "keeps its volumes in KYTHIRA_DYNAMODB_DATA_DIR"));
}

BOOST_AUTO_TEST_CASE(an_unhealthy_data_node_answers_health_checks_with_why) {
    forwarding f(k_forward_secret);
    std::optional<std::string> why;
    f.gw->set_health_check([&why] { return why; });
    BOOST_TEST(f.post("", std::nullopt, "", "/").result_int() == 200U);
    why = "change log volume dynamodb-1 is unreachable on segment node 11";
    const auto res = f.post("", std::nullopt, "", "/");
    BOOST_TEST(res.result_int() == 503U);
    BOOST_TEST(res.body() == "unhealthy: " + *why + "\n");
}

BOOST_AUTO_TEST_CASE(health_reports_the_role_set) {
    forwarding f(k_forward_secret);
    const auto res = f.post("", std::nullopt, "", "/");
    BOOST_TEST(res.result_int() == 200U);
    BOOST_TEST(res.body() == "healthy: dynamodb.us-east-1.amazonaws.com ");
    BOOST_TEST(std::string(res[ddb::k_roles_header]) == "gateway,front_end,data,segments");
}

BOOST_AUTO_TEST_CASE(a_data_node_serves_forwarded_ops_and_refuses_clients) {
    using kythira::layers::role;
    forwarding f(k_forward_secret, kythira::layers::role_set::parse("data,segments"));
    // Health still answers, with the set.
    const auto health = f.post("", std::nullopt, "", "/");
    BOOST_TEST(health.result_int() == 200U);
    BOOST_TEST(std::string(health[ddb::k_roles_header]) == "data,segments");
    // Other voters' gateways still reach its ops.
    const auto t = now_ms();
    const auto op = f.post("abc", t, ddb::forward_mac(k_forward_secret, t, "abc"));
    BOOST_TEST(op.result_int() == 200U);
    BOOST_TEST(op.body() == "served:abc");
    const ddb::forward_client client(
        ddb::forward_client_config{.secret = std::string(k_forward_secret), .tls = false},
        {{"7", ddb::forward_peer{"127.0.0.1", f.gw->port()}}});
    BOOST_TEST(client.send("7", "xyz").value_or("none") == "served:xyz");
    // A client call, or a forwarded op without a valid MAC, gets a plain
    // 404 naming the node's roles, never the front end.
    const auto client_call = f.post("{}", std::nullopt, "", "/");
    BOOST_TEST(client_call.result_int() == 404U);
    BOOST_TEST(client_call.body().find("no DynamoDB gateway") != std::string::npos);
    BOOST_TEST(std::string(client_call[ddb::k_roles_header]) == "data,segments");
    BOOST_TEST(f.post("abc", t, ddb::forward_mac(k_forward_secret, t, "abd")).result_int() == 403U);
}

// .kiro/specs/dynamodb-independent-layers/ task 4: a front end without the
// data role names the data nodes it asks for routes and how many front ends
// share each capacity limit, and is no voter.
BOOST_AUTO_TEST_CASE(a_front_end_without_the_data_role_is_configured_by_its_data_nodes) {
    const auto front_env = [] {
        auto vars = minimal_env();
        vars["KYTHIRA_DYNAMODB_ROLES"] = "gateway, front_end";
        vars["KYTHIRA_DYNAMODB_DATA_NODES"] = "10.0.0.1:8000, [fd00::2]:8443";
        vars["KYTHIRA_DYNAMODB_FORWARD_SECRET"] = std::string(k_forward_secret);
        vars["KYTHIRA_DYNAMODB_FRONT_ENDS"] = "4";
        return vars;
    };
    auto r = ddb::gateway_config_from_env(env_of(front_env()));
    BOOST_REQUIRE_MESSAGE(std::holds_alternative<ddb::gateway_config>(r),
                          config_error(front_env()));
    const auto& c = std::get<ddb::gateway_config>(r);
    BOOST_TEST(c.roles.to_string() == "gateway,front_end");
    BOOST_TEST(!c.cluster.enabled());
    BOOST_REQUIRE_EQUAL(c.cluster.data_nodes.size(), 2U);
    BOOST_TEST(c.cluster.data_nodes[0].host == "10.0.0.1");
    BOOST_TEST(c.cluster.data_nodes[1].host == "fd00::2");
    BOOST_TEST(c.cluster.data_nodes[1].port == 8443U);
    BOOST_TEST(c.cluster.capacity_share() == 0.25);

    const auto without = [&](const std::string& name) {
        auto vars = front_env();
        vars.erase(name);
        return config_error(std::move(vars));
    };
    BOOST_TEST(without("KYTHIRA_DYNAMODB_DATA_NODES").find("set KYTHIRA_DYNAMODB_DATA_NODES") !=
               std::string::npos);
    BOOST_TEST(without("KYTHIRA_DYNAMODB_FORWARD_SECRET").find("KYTHIRA_DYNAMODB_FORWARD_SECRET") !=
               std::string::npos);
    BOOST_TEST(without("KYTHIRA_DYNAMODB_FRONT_ENDS").find("KYTHIRA_DYNAMODB_FRONT_ENDS") !=
               std::string::npos);
    auto bad = front_env();
    bad["KYTHIRA_DYNAMODB_DATA_NODES"] = "10.0.0.1";
    BOOST_TEST(config_error(bad).find("is not host:port") != std::string::npos);
    bad = front_env();
    bad["KYTHIRA_DYNAMODB_FRONT_ENDS"] = "0";
    BOOST_TEST(config_error(bad).find("not a positive count") != std::string::npos);
    // A node with the data role finds the others through PEERS.
    auto data = cluster_env();
    data["KYTHIRA_DYNAMODB_DATA_NODES"] = "10.0.0.2:8000";
    BOOST_TEST(config_error(data).find("KYTHIRA_DYNAMODB_DATA_NODES is for a front end") !=
               std::string::npos);
    // FRONT_ENDS on a voter replaces one over the voters.
    auto voter = cluster_env();
    auto plain = ddb::gateway_config_from_env(env_of(voter));
    BOOST_REQUIRE(std::holds_alternative<ddb::gateway_config>(plain));
    BOOST_TEST(std::get<ddb::gateway_config>(plain).cluster.capacity_share() == 1.0 / 3.0);
    voter["KYTHIRA_DYNAMODB_FRONT_ENDS"] = "5";
    auto shared = ddb::gateway_config_from_env(env_of(voter));
    BOOST_REQUIRE(std::holds_alternative<ddb::gateway_config>(shared));
    BOOST_TEST(std::get<ddb::gateway_config>(shared).cluster.capacity_share() == 0.2);
}

// .kiro/specs/dynamodb-independent-layers/ task 2: the leader-side workers
// run only with the data role. A front end without it (as task 4 will run
// one) sweeps nothing; the same database under a node with the data role
// is swept.
BOOST_AUTO_TEST_CASE(only_a_node_with_the_data_role_runs_the_workers) {
    served s;
    BOOST_TEST(s.gw->runs_workers());
    s.roles = kythira::layers::role_set::parse("gateway,front_end");
    s.restart({});
    BOOST_TEST(!s.gw->runs_workers());

    auto r = s.call("CreateTable",
                    R"({"TableName":"sessions","BillingMode":"PAY_PER_REQUEST",)"
                    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
                    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],)"
                    R"("Tags":[{"Key":"kythira:compat:ttl-delay","Value":"prompt"}]})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    r = s.call("UpdateTimeToLive",
               R"({"TableName":"sessions","TimeToLiveSpecification":{"Enabled":true,)"
               R"("AttributeName":"exp"}})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    r = s.call("PutItem", R"({"TableName":"sessions","Item":{"pk":{"S":"old"},"exp":{"N":")" +
                              std::to_string(now_s - 60) + R"("}}})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    const auto count = [&] {
        const auto c = s.call("Scan", R"({"TableName":"sessions","Select":"COUNT"})");
        BOOST_REQUIRE_MESSAGE(c.result_int() == 200U, c.body());
        return body_of(c).at("Count").to_number<int>();
    };
    // Three of the workers' one-second passes would have swept it.
    std::this_thread::sleep_for(std::chrono::seconds(3));
    BOOST_TEST(count() == 1);

    s.roles.reset();
    s.restart({});
    BOOST_TEST(s.gw->runs_workers());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (count() != 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    BOOST_TEST(count() == 0);
}

// .kiro/specs/dynamodb-independent-layers/ task 5: a gateway apart from its
// front end, the handoff between them, drain, and the role checks on the
// internal routes.

namespace {

using https_ctx = kythira::https::request_context;

/// Two static keys, the admin and a read-only reader, as every node of a
/// split cluster must share (the front end authorizes by them).
auto split_env() -> std::map<std::string, std::string> {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_BIND"] = "127.0.0.1";
    vars["KYTHIRA_DYNAMODB_PORT"] = "0";
    vars["KYTHIRA_DYNAMODB_STATIC_KEYS"] +=
        ",AKIDREAD:" + std::string(k_secret) + ":111122223333:reader:read-only";
    return vars;
}

auto config_of(const std::map<std::string, std::string>& vars) -> ddb::gateway_config {
    auto c = ddb::gateway_config_from_env(env_of(vars));
    const auto* error = std::get_if<std::string>(&c);
    BOOST_REQUIRE_MESSAGE(error == nullptr, (error != nullptr ? *error : std::string{}));
    return std::get<ddb::gateway_config>(c);
}

auto exchange(std::uint16_t port, http::request<http::string_body> req)
    -> http::response<http::string_body> {
    boost::asio::io_context ioc;
    boost::beast::tcp_stream s(ioc);
    s.expires_after(std::chrono::seconds(30));
    s.connect({boost::asio::ip::make_address("127.0.0.1"), port});
    req.set(http::field::host, "127.0.0.1:" + std::to_string(port));
    req.prepare_payload();
    http::write(s, req);
    boost::beast::flat_buffer buf;
    http::response<http::string_body> res;
    http::read(s, buf, res);
    return res;
}

/// A DynamoDB call to `port`, signed now with `key`'s secret.
auto signed_call(std::uint16_t port, std::string_view op, const std::string& body,
                 std::string_view key = "AKIDADMIN") -> http::response<http::string_body> {
    const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    const auto amz_date = sv4::detail::format_amz_date(now);
    const std::string date = amz_date.substr(0, 8);
    const std::string host = "127.0.0.1:" + std::to_string(port);
    std::vector<std::pair<std::string, std::string>> headers{
        {"Content-Type", "application/x-amz-json-1.0"},
        {"Host", host},
        {"X-Amz-Date", amz_date},
        {"X-Amz-Target", "DynamoDB_20120810." + std::string(op)}};
    const sv4::credential_scope scope{date, "us-east-1", "dynamodb"};
    headers.emplace_back("Authorization",
                         "AWS4-HMAC-SHA256 Credential=" + std::string(key) + "/" + scope.text() +
                             ", SignedHeaders=content-type;host;x-amz-date;x-amz-target"
                             ", Signature=" +
                             std::string(64, '0'));
    sv4::service_rules rules;
    rules.service = "dynamodb";
    rules.protocol = sv4::error_protocol::json;
    const auto parsed = sv4::parse(sv4::request{"POST", "/", "", headers, body}, rules, now);
    BOOST_REQUIRE(parsed.has_value());
    auto& auth = headers.back().second;
    auth.replace(auth.size() - 64, 64,
                 sv4::compute_signature(*parsed, sv4::derive_signing_key(k_secret, scope)));
    http::request<http::string_body> req{http::verb::post, "/", 11};
    for (const auto& [n, v] : headers) {
        req.set(n, v);
    }
    req.body() = body;
    return exchange(port, std::move(req));
}

/// A POST to `path` signed with `secret` over `path_signed_text(signed_path,
/// body)` (`signed_path` defaults to `path`).
auto signed_post(std::uint16_t port, std::string_view path, const std::string& body,
                 std::string_view secret, std::optional<std::string_view> signed_path = {})
    -> http::response<http::string_body> {
    const auto t =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    http::request<http::string_body> req{http::verb::post, path, 11};
    req.set(ddb::k_forward_time_header, std::to_string(t));
    req.set(ddb::k_forward_mac_header,
            ddb::forward_mac(secret, t, ddb::path_signed_text(signed_path.value_or(path), body)));
    req.body() = body;
    return exchange(port, std::move(req));
}

auto type_name(const http::response<http::string_body>& r) -> std::string {
    const auto v = json::parse(r.body());
    const std::string t(v.as_object().at("__type").as_string());
    return t.substr(t.find('#') + 1);
}

constexpr std::string_view k_create_table =
    R"({"TableName":"tbl","BillingMode":"PAY_PER_REQUEST",)"
    R"("AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],)"
    R"("KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]})";

/// A front end (a gateway with every role, on op_backend) and a gateway
/// alone in front of it.
struct split_pair {
    kythira::memory_kv_engine engine;
    op_backend backend{engine};
    std::optional<ddb::gateway<op_backend>> front;
    std::optional<ddb::gateway_relay> gate;
    /// Every handoff the gateway sent, by front-end port.
    std::shared_ptr<std::vector<std::uint16_t>> sent =
        std::make_shared<std::vector<std::uint16_t>>();

    explicit split_pair(kythira::layers::role_set front_roles = kythira::layers::role_set::all(),
                        std::vector<std::uint16_t> extra_front_ends = {},
                        std::optional<ddb::relay_transport> transport = {}) {
        auto fc = config_of(split_env());
        fc.cluster.forward_secret = std::string(k_forward_secret);
        fc.roles = front_roles;
        front.emplace(fc, backend);
        front->start();

        auto vars = split_env();
        vars["KYTHIRA_DYNAMODB_ROLES"] = "gateway";
        std::string nodes;
        for (const auto p : extra_front_ends) {
            nodes += "127.0.0.1:" + std::to_string(p) + ",";
        }
        nodes += "127.0.0.1:" + std::to_string(front->port());
        vars["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = nodes;
        vars["KYTHIRA_DYNAMODB_FORWARD_SECRET"] = std::string(k_forward_secret);
        auto gc = config_of(vars);
        BOOST_REQUIRE(gc.roles.to_string() == "gateway");
        gate.emplace(gc);
        if (transport) {
            gate->set_relay_transport(*transport);
        } else {
            auto client = std::make_shared<ddb::forward_client>(
                ddb::forward_client_config{.secret = std::string(k_forward_secret), .tls = false},
                std::map<std::string, ddb::forward_peer>{});
            gate->set_relay_transport([client, sent = sent](const ddb::forward_peer& peer,
                                                            std::string_view path,
                                                            const std::string& body) {
                sent->push_back(peer.port);
                return client->post(peer, path, body);
            });
        }
        gate->start();
    }
};

auto sample_principal() -> kythira::aws_auth::principal_context {
    kythira::aws_auth::principal_context p;
    p.type = kythira::aws_auth::principal_type::assumed_role;
    p.account = "111122223333";
    p.arn = "arn:aws:sts::111122223333:assumed-role/app/s1";
    p.userid = "AROAEXAMPLE:s1";
    p.access_key_id = "ASIAEXAMPLE";
    p.role_arn = "arn:aws:iam::111122223333:role/app";
    p.role_name = "app";
    p.session_name = "s1";
    p.tags = {{"team", "blue"}, {"cost", ""}};
    p.token_issue_time = std::chrono::system_clock::time_point(std::chrono::seconds(1700000000));
    // Before 1970: the zig-zag varint keeps the sign.
    p.expires = std::chrono::system_clock::time_point(std::chrono::seconds(-5));
    p.source_identity = "alice";
    p.session_policies = {R"({"Version":"2012-10-17"})", "arn:aws:iam::aws:policy/ReadOnly"};
    p.transitive_tag_keys = {"team"};
    p.session_token = true;
    return p;
}

}  // namespace

BOOST_AUTO_TEST_CASE(an_authenticated_call_survives_the_wire) {
    ddb::authenticated_call c;
    c.request_id = "REQ123";
    c.principal = sample_principal();
    c.request.method = "POST";
    c.request.path = "/";
    c.request.query = "a=b";
    c.request.headers = {{"X-Amz-Target", "DynamoDB_20120810.GetItem"},
                         {"Content-Type", "application/x-amz-json-1.0"}};
    c.request.body = std::string("{\"TableName\":\"t\"}\0tail", 22);
    c.request.source_ip = "10.1.2.3";
    c.request.secure = false;
    const auto bytes = ddb::handoff::encode_call(c);
    const auto back = ddb::handoff::decode_call(bytes);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->request_id == "REQ123");
    const auto& p = back->principal;
    const auto want = sample_principal();
    BOOST_TEST((p.type == want.type));
    BOOST_TEST(p.arn == want.arn);
    BOOST_TEST(p.role_name == want.role_name);
    BOOST_TEST((p.tags == want.tags));
    BOOST_TEST((p.token_issue_time == want.token_issue_time));
    BOOST_TEST((p.expires == want.expires));
    BOOST_TEST((p.session_policies == want.session_policies));
    BOOST_TEST((p.transitive_tag_keys == want.transitive_tag_keys));
    BOOST_TEST(p.session_token);
    BOOST_TEST(back->request.query == "a=b");
    BOOST_TEST((back->request.headers == c.request.headers));
    BOOST_TEST(back->request.body == c.request.body);
    BOOST_TEST(back->request.source_ip == "10.1.2.3");
    BOOST_TEST(!back->request.secure);

    // Every truncation, a wrong version and trailing bytes are refused.
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        BOOST_TEST_INFO("prefix " << n);
        BOOST_TEST(!ddb::handoff::decode_call(bytes.substr(0, n)).has_value());
    }
    auto wrong = bytes;
    wrong[0] = 2;
    BOOST_TEST(!ddb::handoff::decode_call(wrong).has_value());
    BOOST_TEST(!ddb::handoff::decode_call(bytes + "x").has_value());

    kythira::aws_json::http_response a;
    a.status = 400;
    a.headers = {{"x-amzn-RequestId", "REQ123"}};
    a.body = R"({"__type":"x#ValidationException"})";
    const auto ab = ddb::handoff::encode_answer(a);
    const auto aback = ddb::handoff::decode_answer(ab);
    BOOST_REQUIRE(aback.has_value());
    BOOST_TEST(aback->status == 400U);
    BOOST_TEST(aback->body == a.body);
    for (std::size_t n = 0; n < ab.size(); ++n) {
        BOOST_TEST(!ddb::handoff::decode_answer(ab.substr(0, n)).has_value());
    }
}

BOOST_AUTO_TEST_CASE(a_gateway_alone_hands_calls_to_a_front_end) {
    split_pair s;
    const auto gport = s.gate->port();
    auto r = signed_call(gport, "CreateTable", std::string(k_create_table));
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    r = signed_call(gport, "PutItem",
                    R"({"TableName":"tbl","Item":{"pk":{"S":"a"},"v":{"N":"1"}}})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    // The front end holds it: a client of the front end reads it.
    r = signed_call(s.front->port(), "GetItem", R"({"TableName":"tbl","Key":{"pk":{"S":"a"}}})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(r.body().find(R"("v":{"N":"1"})") != std::string::npos);
    // And the answer through the gateway is the front end's, request id
    // and all: the id the gateway gave the call.
    r = signed_call(gport, "GetItem",
                    R"({"TableName":"tbl","Key":{"pk":{"S":"a"}},"ConsistentRead":true})");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(r.body().find(R"("v":{"N":"1"})") != std::string::npos);
    BOOST_TEST(!std::string(r["x-amzn-RequestId"]).empty());
    // Three calls went through the gateway; one read the front end directly.
    const auto handed = s.sent->size();
    BOOST_TEST(handed == 3U);

    // Authorization is the front end's (Requirement 4.2): the reader's
    // PutItem is handed over and refused there.
    r = signed_call(gport, "PutItem", R"({"TableName":"tbl","Item":{"pk":{"S":"b"}}})", "AKIDREAD");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(type_name(r) == "AccessDeniedException");
    BOOST_TEST(s.sent->size() == handed + 1);

    // Framing, limits and SigV4 are the gateway's: nothing is handed over.
    http::request<http::string_body> unsigned_req{http::verb::post, "/", 11};
    unsigned_req.set("X-Amz-Target", "DynamoDB_20120810.GetItem");
    unsigned_req.set("Content-Type", "application/x-amz-json-1.0");
    unsigned_req.body() = "{}";
    r = exchange(gport, std::move(unsigned_req));
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(type_name(r) == "IncompleteSignatureException");
    r = signed_call(gport, "NoSuchOperation", "{}");
    BOOST_TEST(type_name(r) == "UnknownOperationException");
    r = signed_call(gport, "GetItem", "not json");
    BOOST_TEST(r.result_int() == 400U);
    BOOST_TEST(s.sent->size() == handed + 1);

    // DescribeEndpoints names the gateway, never the front end (4.3).
    r = signed_call(gport, "DescribeEndpoints", "{}");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(r.body().find("localhost:" + std::to_string(gport)) != std::string::npos);
    BOOST_TEST(s.sent->size() == handed + 1);

    // A gateway alone holds no data and runs no front end.
    r = exchange(gport,
                 http::request<http::string_body>{http::verb::post, ddb::k_forward_path, 11});
    BOOST_TEST(r.result_int() == 404U);
    r = signed_post(gport, ddb::handoff::k_call_path, "x", k_forward_secret);
    BOOST_TEST(r.result_int() == 503U);
    BOOST_TEST(r.count(ddb::handoff::k_not_executed_header) == 1U);
}

BOOST_AUTO_TEST_CASE(only_a_gateway_may_hand_a_front_end_a_call) {
    split_pair s;
    const auto fport = s.front->port();
    ddb::authenticated_call c;
    c.request_id = "R1";
    c.principal.type = kythira::aws_auth::principal_type::root;
    c.principal.account = "111122223333";
    c.principal.arn = "arn:aws:iam::111122223333:root";
    c.principal.access_key_id = "AKIDADMIN";
    c.request.method = "POST";
    c.request.path = "/";
    c.request.headers = {{"X-Amz-Target", "DynamoDB_20120810.ListTables"},
                         {"Content-Type", "application/x-amz-json-1.0"}};
    c.request.body = "{}";
    const auto body = ddb::handoff::encode_call(c);

    // Unsigned, the wrong secret, or the forward channel's body-only MAC: 403.
    http::request<http::string_body> plain{http::verb::post, ddb::handoff::k_call_path, 11};
    plain.body() = body;
    BOOST_TEST(exchange(fport, std::move(plain)).result_int() == 403U);
    BOOST_TEST(signed_post(fport, ddb::handoff::k_call_path, body, "the-wrong-secret-entirely")
                   .result_int() == 403U);
    BOOST_TEST(signed_post(fport, ddb::handoff::k_call_path, body, k_forward_secret,
                           ddb::handoff::k_drain_path)
                   .result_int() == 403U);
    // Signed over the path and body: run, answered with the client's
    // response.
    auto r = signed_post(fport, ddb::handoff::k_call_path, body, k_forward_secret);
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    const auto answer = ddb::handoff::decode_answer(r.body());
    BOOST_REQUIRE(answer.has_value());
    BOOST_TEST(answer->status == 200U);
    BOOST_TEST(answer->body.find("TableNames") != std::string::npos);
    BOOST_TEST(answer->header("x-amzn-RequestId").value_or("") == "R1");
    // A malformed call is refused as such.
    BOOST_TEST(
        signed_post(fport, ddb::handoff::k_call_path, "junk", k_forward_secret).result_int() ==
        400U);
}

BOOST_AUTO_TEST_CASE(a_node_without_the_front_end_role_does_not_run_a_handoff) {
    split_pair s(kythira::layers::role_set::parse("data,segments"));
    const auto r = signed_post(s.front->port(), ddb::handoff::k_call_path, "x", k_forward_secret);
    BOOST_TEST(r.result_int() == 503U);
    BOOST_TEST(r.count(ddb::handoff::k_not_executed_header) == 1U);
}

BOOST_AUTO_TEST_CASE(a_gateway_tries_the_next_front_end_only_when_a_call_did_not_run) {
    // The first front end in the list is a port nothing listens on: the
    // call was never written, so it goes to the next.
    std::uint16_t dead = 0;
    {
        boost::asio::io_context ioc;
        boost::asio::ip::tcp::acceptor a(ioc, {boost::asio::ip::make_address("127.0.0.1"), 0});
        dead = a.local_endpoint().port();
    }
    split_pair s(kythira::layers::role_set::all(), {dead});
    auto r = signed_call(s.gate->port(), "ListTables", "{}");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_TEST(s.gate->relay()->stats().retried.load() == 1U);
    // The dead one sits at the back for a while: the next call goes
    // straight to the live one.
    s.sent->clear();
    r = signed_call(s.gate->port(), "ListTables", "{}");
    BOOST_REQUIRE_MESSAGE(r.result_int() == 200U, r.body());
    BOOST_REQUIRE_EQUAL(s.sent->size(), 1U);
    BOOST_TEST(s.sent->front() == s.front->port());

    // A front end that is draining answers "not executed": also retried.
    split_pair d;
    d.front->begin_drain();
    // (Drained, its listener takes no new connection, so this one is
    // handed over the transport directly.)
    const auto calls = std::make_shared<int>(0);
    ddb::front_end_relay relay(
        ddb::front_end_relay_options{.front_ends = {{"a", 1}, {"b", 2}}},
        [calls](const ddb::forward_peer& peer, std::string_view, const std::string&) {
            ++*calls;
            ddb::forward_reply r;
            r.written = true;
            r.answered = true;
            if (peer.host == "a") {
                r.status = 503;
                r.headers = {{"X-Kythira-Not-Executed", "1"}};
                return r;
            }
            r.status = 200;
            kythira::aws_json::http_response ok;
            ok.body = "{}";
            r.body = ddb::handoff::encode_answer(ok);
            return r;
        });
    ddb::authenticated_call c;
    BOOST_TEST(relay.relay(c).has_value());
    BOOST_TEST(*calls == 2);
}

BOOST_AUTO_TEST_CASE(a_call_written_without_an_answer_is_not_tried_again) {
    const auto calls = std::make_shared<int>(0);
    split_pair s(kythira::layers::role_set::all(), {},
                 [calls](const ddb::forward_peer&, std::string_view, const std::string&) {
                     ++*calls;
                     ddb::forward_reply r;
                     r.written = true;  // and then the connection dropped
                     return r;
                 });
    const auto r = signed_call(s.gate->port(), "PutItem", R"({"TableName":"tbl","Item":{}})");
    BOOST_TEST(r.result_int() == 500U);
    BOOST_TEST(type_name(r) == "InternalServerError");
    BOOST_TEST(*calls == 1);
    BOOST_TEST(s.gate->relay()->stats().failed.load() == 1U);
}

// Independent layers task 7: the live migration calls are POSTs under
// k_migration_admin_prefix, signed with the forward secret over the path and
// body, handed to the node's migration admin (a data node's); a node with
// none answers 404, and an unsigned or wrongly signed call never reaches it.
BOOST_AUTO_TEST_CASE(migration_calls_are_signed_and_reach_the_admin_handler) {
    split_pair s;
    const auto fport = s.front->port();
    const auto path = std::string(ddb::k_migration_admin_prefix) + "evacuate/status";
    BOOST_TEST(signed_post(fport, path, "{}", k_forward_secret).result_int() == 404U);
    std::vector<std::string> seen;
    s.front->set_admin_handler([&seen](const kythira::https::request& req, std::string_view op) {
        seen.emplace_back(op);
        kythira::https::response res{boost::beast::http::status::ok, req.version()};
        res.body() = req.body();
        res.prepare_payload();
        return res;
    });
    BOOST_TEST(exchange(fport, http::request<http::string_body>{http::verb::post, path, 11})
                   .result_int() == 403U);
    BOOST_TEST(signed_post(fport, path, "{}", "the-wrong-secret-entirely").result_int() == 403U);
    // Signed for another path: a signature cannot be replayed onto this one.
    BOOST_TEST(
        signed_post(fport, path, "{}", k_forward_secret, ddb::handoff::k_drain_path).result_int() ==
        403U);
    BOOST_TEST(seen.empty());
    const auto r = signed_post(fport, path, R"({"scope":"node"})", k_forward_secret);
    BOOST_TEST(r.result_int() == 200U);
    BOOST_TEST(r.body() == R"({"scope":"node"})");
    BOOST_TEST(seen == (std::vector<std::string>{"evacuate/status"}));
}

BOOST_AUTO_TEST_CASE(a_signed_drain_request_drains_a_node) {
    split_pair s;
    const auto fport = s.front->port();
    // Unsigned, or signed for another path: refused.
    BOOST_TEST(exchange(fport, http::request<http::string_body>{http::verb::post,
                                                                ddb::handoff::k_drain_path, 11})
                   .result_int() == 403U);
    BOOST_TEST(signed_post(fport, ddb::handoff::k_drain_path, "", k_forward_secret,
                           ddb::handoff::k_call_path)
                   .result_int() == 403U);
    BOOST_TEST(!s.front->draining());

    // Answered on one connection kept open, since a drained listener takes
    // no new one.
    boost::asio::io_context ioc;
    boost::beast::tcp_stream stream(ioc);
    stream.expires_after(std::chrono::seconds(30));
    stream.connect({boost::asio::ip::make_address("127.0.0.1"), fport});
    const auto send = [&](http::request<http::string_body> req) {
        req.set(http::field::host, "127.0.0.1");
        req.keep_alive(true);
        req.prepare_payload();
        http::write(stream, req);
        boost::beast::flat_buffer buf;
        http::response<http::string_body> res;
        http::read(stream, buf, res);
        return res;
    };
    const auto t =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    http::request<http::string_body> drain{http::verb::post, ddb::handoff::k_drain_path, 11};
    drain.set(ddb::k_forward_time_header, std::to_string(t));
    drain.set(ddb::k_forward_mac_header,
              ddb::forward_mac(k_forward_secret, t,
                               ddb::path_signed_text(ddb::handoff::k_drain_path, "")));
    const auto drained = send(std::move(drain));
    BOOST_TEST(drained.result_int() == 202U);
    BOOST_TEST(s.front->draining());
    // Its answer closes the connection, so a load balancer's next request
    // finds the listener gone.
    BOOST_TEST(!drained.keep_alive());

    // The in-process view: health 503 and handoffs not executed.
    const https_ctx ctx{};
    http::request<http::string_body> health{http::verb::get, "/", 11};
    BOOST_TEST(s.front->handle(health, ctx).result_int() == 503U);
    http::request<http::string_body> call{http::verb::post, ddb::handoff::k_call_path, 11};
    call.set(ddb::k_forward_time_header, std::to_string(t));
    call.set(ddb::k_forward_mac_header,
             ddb::forward_mac(k_forward_secret, t,
                              ddb::path_signed_text(ddb::handoff::k_call_path, "x")));
    call.body() = "x";
    const auto refused = s.front->handle(call, ctx);
    BOOST_TEST(refused.result_int() == 503U);
    BOOST_TEST(refused.count(ddb::handoff::k_not_executed_header) == 1U);
    // Nothing in flight: the drain finishes at once.
    BOOST_TEST(s.front->drain());

    // A gateway alone drains the same way.
    s.gate->begin_drain();
    BOOST_TEST(s.gate->handle(health, ctx).result_int() == 503U);
    BOOST_TEST(s.gate->drain());
}

BOOST_AUTO_TEST_CASE(layer_identities_decide_who_calls_the_internal_routes) {
    // A front end and data node over op_backend, its internal routes behind
    // the guard (Requirement 8).
    forwarding f(k_forward_secret);
    f.gw.reset();
    {
        auto vars = minimal_env();
        vars["KYTHIRA_DYNAMODB_BIND"] = "127.0.0.1";
        vars["KYTHIRA_DYNAMODB_PORT"] = "0";
        auto cfg = config_of(vars);
        cfg.cluster.forward_secret = std::string(k_forward_secret);
        f.gw.emplace(cfg, f.backend);
        f.gw->set_layer_guard(std::make_shared<const kythira::layers::route_guard>(
            ddb::route_guard_options_for("east", std::string(k_forward_secret))));
        f.gw->start();
    }
    const auto as = [](std::string_view roles, std::string_view cluster = "east") {
        https_ctx ctx;
        ctx.tls = true;
        ctx.client_verified = true;
        ctx.client_uri_sans = {"kythira://dynamodb/" + std::string(cluster) +
                               "/7?roles=" + std::string(roles)};
        return ctx;
    };
    const auto t = now_ms();
    const auto forward = [&](bool with_mac) {
        http::request<http::string_body> req{http::verb::post, ddb::k_forward_path, 11};
        if (with_mac) {
            req.set(ddb::k_forward_time_header, std::to_string(t));
            req.set(ddb::k_forward_mac_header, ddb::forward_mac(k_forward_secret, t, "op"));
        }
        req.body() = "op";
        return req;
    };
    // The forward channel: data nodes and front ends by identity, or the
    // forward secret on plaintext between co-located data nodes.
    BOOST_TEST(f.gw->handle(forward(false), as("data,segments")).body() == "served:op");
    BOOST_TEST(f.gw->handle(forward(false), as("front_end")).body() == "served:op");
    BOOST_TEST(f.gw->handle(forward(true), https_ctx{}).body() == "served:op");
    BOOST_TEST(f.gw->handle(forward(false), as("gateway")).result_int() == 403U);
    BOOST_TEST(f.gw->handle(forward(false), as("data", "west")).result_int() == 403U);
    BOOST_TEST(f.gw->handle(forward(false), https_ctx{}).result_int() == 403U);

    // The handoff: gateways only. The forward secret counts as the data role
    // alone, so it never reaches the handoff (8.2).
    ddb::authenticated_call c;
    c.request.method = "POST";
    c.request.path = "/";
    c.request.headers = {{"X-Amz-Target", "DynamoDB_20120810.ListTables"},
                         {"Content-Type", "application/x-amz-json-1.0"}};
    c.request.body = "{}";
    c.principal.type = kythira::aws_auth::principal_type::root;
    c.principal.account = "111122223333";
    c.principal.arn = "arn:aws:iam::111122223333:root";
    c.principal.access_key_id = "AKIDADMIN";
    const auto handoff = [&](bool with_mac) {
        http::request<http::string_body> req{http::verb::post, ddb::handoff::k_call_path, 11};
        req.body() = ddb::handoff::encode_call(c);
        if (with_mac) {
            req.set(ddb::k_forward_time_header, std::to_string(t));
            req.set(ddb::k_forward_mac_header,
                    ddb::forward_mac(k_forward_secret, t,
                                     ddb::path_signed_text(ddb::handoff::k_call_path, req.body())));
        }
        return req;
    };
    const auto ok = f.gw->handle(handoff(false), as("gateway"));
    BOOST_REQUIRE_MESSAGE(ok.result_int() == 200U, ok.body());
    BOOST_TEST(ddb::handoff::decode_answer(ok.body()).value().status == 200U);
    BOOST_TEST(f.gw->handle(handoff(false), as("front_end,data")).result_int() == 403U);
    BOOST_TEST(f.gw->handle(handoff(true), https_ctx{}).result_int() == 403U);
    BOOST_TEST(f.gw->handle(handoff(false), https_ctx{}).result_int() == 403U);
}

BOOST_AUTO_TEST_CASE(a_gateway_apart_is_configured_by_its_front_ends) {
    auto vars = minimal_env();
    vars["KYTHIRA_DYNAMODB_ROLES"] = "gateway";
    vars["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = "10.0.0.5:8000, [fd00::6]:8443";
    vars["KYTHIRA_DYNAMODB_FORWARD_SECRET"] = std::string(k_forward_secret);
    vars["KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS"] = "2500";
    BOOST_REQUIRE_EQUAL(config_error(vars), "ok");
    const auto c = config_of(vars);
    BOOST_REQUIRE_EQUAL(c.cluster.front_end_nodes.size(), 2U);
    BOOST_TEST(c.cluster.front_end_nodes[1].host == "fd00::6");
    BOOST_TEST(c.cluster.drain_timeout.count() == 2500);
    BOOST_TEST(!c.cluster.enabled());

    auto bad = vars;
    bad.erase("KYTHIRA_DYNAMODB_FORWARD_SECRET");
    BOOST_TEST(config_error(bad).find("KYTHIRA_DYNAMODB_FORWARD_SECRET is required") !=
               std::string::npos);
    bad = vars;
    bad["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = "10.0.0.5";
    BOOST_TEST(config_error(bad).find("is not host:port") != std::string::npos);
    bad = vars;
    bad["KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS"] = "soon";
    BOOST_TEST(config_error(bad).find("KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS") != std::string::npos);
    bad = vars;
    bad["KYTHIRA_DYNAMODB_DATA_NODES"] = "10.0.0.1:8000";
    BOOST_TEST(config_error(bad).find("unset KYTHIRA_DYNAMODB_DATA_NODES") != std::string::npos);
    // Front-end nodes mean nothing to a node that runs its own front end.
    auto own = cluster_env();
    own["KYTHIRA_DYNAMODB_FRONT_END_NODES"] = "10.0.0.5:8000";
    BOOST_TEST(config_error(own).find("only for a gateway without the front_end role") !=
               std::string::npos);
    // A voter whose gateway hands calls to front ends elsewhere.
    own["KYTHIRA_DYNAMODB_ROLES"] = "gateway,data,segments";
    BOOST_TEST(config_error(own) == "ok");
}

// A front end without the data role refuses a forwarded op at once, even
// when its own first catalog call is sent to itself. That happens in the
// layer migration (run_migration.sh): a voter evacuated, released and
// recreated as a front end stays among the voters of the route rows the
// data nodes hand out, under its old peer-gateway address, which is now
// this front end's. Answered after the namespace check, the forwarded op
// waited on the lock the catalog call that sent it was holding: every
// request on the front end stalled for the forward timeout, and so did
// every peer that sent it an op.
BOOST_AUTO_TEST_CASE(a_front_end_without_data_refuses_forwarded_ops_at_once) {
    using remote_type = ddb::remote_backend<std::uint64_t, std::uint64_t>;
    auto cfg = config_of(split_env());
    cfg.cluster.forward_secret = std::string(k_forward_secret);
    cfg.roles = kythira::layers::role_set::parse("gateway,front_end");
    const ddb::forward_client client(
        ddb::forward_client_config{.secret = std::string(k_forward_secret),
                                   .tls = false,
                                   .timeout = std::chrono::milliseconds{8000}},
        {});
    // Its only data node is itself, as the released node finds itself
    // among the voters.
    std::atomic<std::uint16_t> self{0};
    ddb::raft_backend_options options;
    options.deadline = std::chrono::milliseconds{1000};
    remote_type remote(
        {"self:8000"},
        [&](const std::string&, const std::string& op) {
            return ddb::forward_op(client, ddb::forward_peer{"127.0.0.1", self.load()}, op);
        },
        options);
    ddb::gateway<remote_type> gw(cfg, remote);
    gw.start();
    self = gw.port();

    // A peer's op: refused at once, naming the roles.
    auto started = std::chrono::steady_clock::now();
    const auto refused = signed_post(gw.port(), ddb::k_forward_path, "op", k_forward_secret);
    BOOST_TEST(refused.result_int() == 404U);
    BOOST_TEST(refused.body().find("holds no replica") != std::string::npos);
    BOOST_TEST((std::chrono::steady_clock::now() - started < std::chrono::seconds(2)));

    // A client's call: the catalog call it waits on reaches no data node
    // and gives up at the backend's deadline, not after the forward
    // timeout spent on the front end's own lock.
    started = std::chrono::steady_clock::now();
    const auto unsettled = signed_call(gw.port(), "ListTables", "{}");
    BOOST_TEST(unsettled.result_int() == 503U);
    BOOST_TEST((std::chrono::steady_clock::now() - started < std::chrono::seconds(5)));
    gw.stop();
}
