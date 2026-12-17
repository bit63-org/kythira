// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_endpoint_credentials.hpp
/// The other side of a migration and how to log in to it
/// (.kiro/specs/redis-migration-tooling/ task 8; Requirements 10.2-10.3).
///
/// Every command that reaches another server (`REPLICAOF`, `KYTHIRA.MIGRATE
/// FROM|TO|VERIFY`) takes the same endpoint options:
///
///     [USER name] [PASSWORD secret | PASSWORD-FILE file | PASSWORD-ENV name
///                  | SECRET name | IAM service region name]
///     [TLS] [INSECURE] [CACERT file] [CERT file KEY file]
///
/// (`SECRET`: a password `KYTHIRA.MIGRATE SECRET SET` sealed in the
/// cluster's catalog under its KMS provider, `redis_migration_secrets.hpp`;
/// only a gateway opens it. `IAM`: an ElastiCache or MemoryDB IAM token made from the gateway's AWS
/// credentials before every connection, `redis_iam_auth.hpp`.)
///
/// and the copy and verify commands also take the endpoint as
/// `redis://[user@]host:port` or `rediss://[user@]host:port` (TLS).
///
/// A password passed by reference (`PASSWORD-FILE`, a file in the
/// migration directory; `PASSWORD-ENV`, an environment variable of the
/// gateway whose name starts with `KYTHIRA_MIGRATE_`, so a command cannot
/// send another of the process's secrets to a server of its choosing) is
/// read each time a job starts or resumes, never stored, and the job keeps
/// only the reference (`redis_endpoint_ref_encode`), so any worker can
/// resume it. A password on the command line works too, but stays in the
/// memory of the front end that took it: that job cannot move.
///
/// `INSECURE` skips verifying the server's certificate; the worker logs a
/// warning at every connection that uses it.

#include <kythira/redis/redis_iam_auth.hpp>
#include <kythira/redis/redis_migration_secrets.hpp>

#include <cctype>
#include <chrono>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira {

struct redis_replicaof_options {
    std::string _host;
    std::uint16_t _port = 0;
    std::optional<std::string> _user;
    std::optional<std::string> _password;  ///< inline, or read from a reference
    std::string _password_file;            ///< `PASSWORD-FILE` (absolute once checked)
    std::string _password_env;             ///< `PASSWORD-ENV`
    std::string _password_secret;          ///< `SECRET`: a name in the catalog
    std::string _iam_service;              ///< `IAM`: elasticache[-serverless] or memorydb
    std::string _iam_region;
    std::string _iam_name;  ///< replication group, serverless cache or cluster
    bool _tls = false;
    bool _insecure = false;  ///< TLS without verifying the server's certificate
    std::string _ca_file;
    std::string _cert_file;
    std::string _key_file;
};

/// The prefix every `PASSWORD-ENV` name must carry.
inline constexpr std::string_view k_redis_password_env_prefix = "KYTHIRA_MIGRATE_";

/// Take the endpoint option at `argv[i]` (upper-cased in `opt`), moving
/// `i` past its value; false when `opt` is not an endpoint option.
[[nodiscard]] inline auto redis_take_endpoint_option(const std::string& opt,
                                                     const std::vector<std::string>& argv,
                                                     std::size_t& i, redis_replicaof_options& o)
    -> bool {
    const bool has_next = i + 1 < argv.size();
    if (opt == "USER" && has_next) {
        o._user = argv[++i];
    } else if (opt == "PASSWORD" && has_next) {
        o._password = argv[++i];
    } else if (opt == "PASSWORD-FILE" && has_next) {
        o._password_file = argv[++i];
    } else if (opt == "PASSWORD-ENV" && has_next) {
        o._password_env = argv[++i];
    } else if (opt == "SECRET" && has_next) {
        o._password_secret = argv[++i];
    } else if (opt == "IAM" && i + 3 < argv.size()) {
        o._iam_service = argv[i + 1];
        o._iam_region = argv[i + 2];
        o._iam_name = argv[i + 3];
        i += 3;
    } else if (opt == "TLS") {
        o._tls = true;
    } else if (opt == "INSECURE") {
        o._insecure = true;
    } else if (opt == "CACERT" && has_next) {
        o._ca_file = argv[++i];
    } else if (opt == "CERT" && has_next) {
        o._cert_file = argv[++i];
    } else if (opt == "KEY" && has_next) {
        o._key_file = argv[++i];
    } else {
        return false;
    }
    return true;
}

/// Whether the endpoint options hang together; the error text otherwise.
[[nodiscard]] inline auto redis_check_endpoint_options(const redis_replicaof_options& o)
    -> std::optional<std::string> {
    const int sources = (o._password ? 1 : 0) + (o._password_file.empty() ? 0 : 1) +
                        (o._password_env.empty() ? 0 : 1) + (o._password_secret.empty() ? 0 : 1) +
                        (o._iam_service.empty() ? 0 : 1);
    if (sources > 1) {
        return "ERR PASSWORD, PASSWORD-FILE, PASSWORD-ENV, SECRET and IAM are alternatives";
    }
    if (!o._password_secret.empty() && !redis_migration_secrets::valid_name(o._password_secret)) {
        return "ERR SECRET names a secret: 1-64 of A-Z a-z 0-9 _ - .";
    }
    if (!o._iam_service.empty()) {
        if (!redis_iam_service_known(o._iam_service)) {
            return "ERR IAM takes elasticache, elasticache-serverless or memorydb";
        }
        if (!o._user) {
            return "ERR IAM needs USER (the IAM-enabled user's id)";
        }
        if (!o._tls) {
            return "ERR IAM needs TLS";
        }
        for (const auto* v : {&o._iam_region, &o._iam_name}) {
            if (v->empty() || v->find_first_of(" \r\n/?&") != std::string::npos) {
                return "ERR IAM needs a region and a cache or cluster name";
            }
        }
    }
    if (o._user && sources == 0) {
        return "ERR USER needs PASSWORD";
    }
    if (!o._password_env.empty()) {
        const auto& n = o._password_env;
        bool ok = n.starts_with(k_redis_password_env_prefix) &&
                  n.size() > k_redis_password_env_prefix.size();
        for (const char c : n) {
            ok = ok && (std::isupper(static_cast<unsigned char>(c)) != 0 ||
                        std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '_');
        }
        if (!ok) {
            return "ERR PASSWORD-ENV must name a variable " +
                   std::string(k_redis_password_env_prefix) + "<NAME> (A-Z, 0-9, _)";
        }
    }
    if (o._cert_file.empty() != o._key_file.empty()) {
        return "ERR CERT and KEY go together";
    }
    if (!o._tls && (!o._ca_file.empty() || !o._cert_file.empty() || o._insecure)) {
        return "ERR CACERT, CERT, KEY and INSECURE need TLS";
    }
    for (const auto* v : {&o._host, &o._password_file, &o._ca_file, &o._cert_file, &o._key_file}) {
        if (v->find_first_of("\r\n") != std::string::npos) {
            return "ERR endpoint options may not hold line breaks";
        }
    }
    if (o._user && o._user->find_first_of("\r\n") != std::string::npos) {
        return "ERR endpoint options may not hold line breaks";
    }
    return std::nullopt;
}

/// `redis://[user@]host:port` or `rediss://[user@]host:port` into `o`
/// (host, port, user, TLS); false when `text` is not such a URL. A
/// password in the URL is refused: it would be a secret on the command
/// line under another name.
[[nodiscard]] inline auto redis_parse_endpoint_url(std::string_view text,
                                                   redis_replicaof_options& o, std::string& error)
    -> bool {
    std::string_view rest;
    if (text.starts_with("rediss://")) {
        o._tls = true;
        rest = text.substr(9);
    } else if (text.starts_with("redis://")) {
        rest = text.substr(8);
    } else {
        return false;
    }
    if (rest.ends_with('/')) {
        rest.remove_suffix(1);
    }
    if (auto at = rest.rfind('@'); at != std::string_view::npos) {
        const auto user = rest.substr(0, at);
        if (user.find(':') != std::string_view::npos) {
            error = "ERR put the password in PASSWORD-FILE or PASSWORD-ENV, not the URL";
            return true;
        }
        if (!user.empty()) {
            o._user = std::string(user);
        }
        rest = rest.substr(at + 1);
    }
    const auto colon = rest.rfind(':');
    if (colon == std::string_view::npos || colon == 0) {
        error = "ERR the endpoint must be host:port";
        return true;
    }
    auto host = rest.substr(0, colon);
    if (host.front() == '[' && host.back() == ']' && host.size() > 2) {
        host = host.substr(1, host.size() - 2);
    }
    unsigned port = 0;
    const auto p = rest.substr(colon + 1);
    const auto* end = p.data() + p.size();
    if (p.empty() || std::from_chars(p.data(), end, port).ptr != end || port == 0 || port > 65535) {
        error = "ERR the endpoint must be host:port";
        return true;
    }
    o._host = std::string(host);
    o._port = static_cast<std::uint16_t>(port);
    return true;
}

/// Whether the endpoint can be written into a job record: everything it
/// needs is a reference (no password on the command line).
[[nodiscard]] inline auto redis_endpoint_portable(const redis_replicaof_options& o) noexcept
    -> bool {
    return !o._password.has_value();
}

/// A portable endpoint as a job's credentials reference: one `name=value`
/// line per option set (values hold no line breaks, see
/// `redis_check_endpoint_options`).
[[nodiscard]] inline auto redis_endpoint_ref_encode(const redis_replicaof_options& o)
    -> std::string {
    std::string out;
    const auto line = [&](std::string_view k, std::string_view v) {
        out.append(k).push_back('=');
        out.append(v).push_back('\n');
    };
    line("host", o._host);
    line("port", std::to_string(o._port));
    if (o._user) {
        line("user", *o._user);
    }
    if (!o._password_file.empty()) {
        line("password-file", o._password_file);
    }
    if (!o._password_env.empty()) {
        line("password-env", o._password_env);
    }
    if (!o._password_secret.empty()) {
        line("password-secret", o._password_secret);
    }
    if (!o._iam_service.empty()) {
        line("iam-service", o._iam_service);
        line("iam-region", o._iam_region);
        line("iam-name", o._iam_name);
    }
    if (o._tls) {
        line("tls", "1");
    }
    if (o._insecure) {
        line("insecure", "1");
    }
    if (!o._ca_file.empty()) {
        line("ca", o._ca_file);
    }
    if (!o._cert_file.empty()) {
        line("cert", o._cert_file);
        line("key", o._key_file);
    }
    return out;
}

/// The endpoint a credentials reference names; nullopt when it is not one.
[[nodiscard]] inline auto redis_endpoint_ref_decode(std::string_view ref)
    -> std::optional<redis_replicaof_options> {
    redis_replicaof_options o;
    bool host = false;
    bool port = false;
    while (!ref.empty()) {
        const auto nl = ref.find('\n');
        if (nl == std::string_view::npos) {
            return std::nullopt;
        }
        const auto line = ref.substr(0, nl);
        ref.remove_prefix(nl + 1);
        const auto eq = line.find('=');
        if (eq == std::string_view::npos) {
            return std::nullopt;
        }
        const auto k = line.substr(0, eq);
        const auto v = std::string(line.substr(eq + 1));
        if (k == "host") {
            o._host = v;
            host = true;
        } else if (k == "port") {
            unsigned n = 0;
            if (std::from_chars(v.data(), v.data() + v.size(), n).ptr != v.data() + v.size() ||
                n == 0 || n > 65535) {
                return std::nullopt;
            }
            o._port = static_cast<std::uint16_t>(n);
            port = true;
        } else if (k == "user") {
            o._user = v;
        } else if (k == "password-file") {
            o._password_file = v;
        } else if (k == "password-env") {
            o._password_env = v;
        } else if (k == "password-secret") {
            o._password_secret = v;
        } else if (k == "iam-service") {
            o._iam_service = v;
        } else if (k == "iam-region") {
            o._iam_region = v;
        } else if (k == "iam-name") {
            o._iam_name = v;
        } else if (k == "tls") {
            o._tls = v == "1";
        } else if (k == "insecure") {
            o._insecure = v == "1";
        } else if (k == "ca") {
            o._ca_file = v;
        } else if (k == "cert") {
            o._cert_file = v;
        } else if (k == "key") {
            o._key_file = v;
        } else {
            return std::nullopt;  // a newer writer: do not guess
        }
    }
    if (!host || !port) {
        return std::nullopt;
    }
    return o;
}

/// Read the password a reference names into `o._password` (for `IAM`, a
/// new token for `now`); the error text when it cannot be read. `getenv` is the process
/// environment's lookup (a test passes its own). A file's trailing line break is not part of the
/// password.
[[nodiscard]] inline auto redis_resolve_password(
    redis_replicaof_options& o,
    const std::function<std::optional<std::string>(const std::string&)>& getenv,
    std::chrono::sys_seconds now = std::chrono::floor<std::chrono::seconds>(
        std::chrono::system_clock::now())) -> std::optional<std::string> {
    if (!o._iam_service.empty()) {
        // A fresh token each time: it is good for 15 minutes.
        auto creds = redis_aws_credentials_from(getenv);
        if (!creds) {
            return std::string(
                "IAM needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the "
                "gateway's environment");
        }
        o._password = redis_iam_token(o._iam_service, o._iam_region, o._iam_name,
                                      o._user.value_or(std::string()), *creds, now);
        return std::nullopt;
    }
    if (!o._password_file.empty()) {
        std::ifstream in(o._password_file, std::ios::binary);
        if (!in) {
            return "cannot read the password file " + o._password_file;
        }
        std::ostringstream buf;
        buf << in.rdbuf();
        auto secret = buf.str();
        while (!secret.empty() && (secret.back() == '\n' || secret.back() == '\r')) {
            secret.pop_back();
        }
        if (secret.empty()) {
            return "the password file " + o._password_file + " is empty";
        }
        o._password = std::move(secret);
    } else if (!o._password_env.empty()) {
        auto secret = getenv(o._password_env);
        if (!secret || secret->empty()) {
            return "the environment variable " + o._password_env + " is not set";
        }
        o._password = std::move(*secret);
    } else if (!o._password_secret.empty() && !o._password) {
        // A gateway opens it first (resolve_migration_password); anything
        // else has no catalog to open it from.
        return "SECRET " + o._password_secret +
               " is kept in a Kythira cluster's catalog; outside a gateway use PASSWORD-FILE "
               "or PASSWORD-ENV";
    }
    return std::nullopt;
}

}  // namespace kythira
