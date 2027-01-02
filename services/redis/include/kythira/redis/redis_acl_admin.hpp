// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_acl_admin.hpp
/// @brief The replicated ACL's pieces that need no gateway: `ACL SETUSER`
///        rules, a user's line in the ACL file format, `ACL GETUSER`'s
///        fields and the `ACL LOG` ring
///        (.kiro/specs/redis-general-data-types/ task 31, design
///        Component 15, Requirement 33).
///
/// The catalog group holds one entry per user in its `user` section: the
/// user's line in the ACL file format (redis_acl.hpp), so the file, the
/// catalog and `ACL LIST`/`ACL SAVE` all speak one format and every node
/// installs the table with the parser it already trusts. `ACL SETUSER`
/// edits a parsed user with Redis's rules and writes the line back.
///
/// Redis rules map onto the user as follows:
///
/// | rule                              | effect                                      |
/// |-----------------------------------|---------------------------------------------|
/// | `on` / `off`                      | logins allowed / refused, secret kept       |
/// | `>password`                       | the secret, PBKDF2-hashed here; replaces    |
/// | `<password`                       | clears the secret if it is this password    |
/// | `#<sha256>` / `!<sha256>`         | a digest secret (opt-in) / clears it        |
/// | `nopass` / `resetpass`            | no secret (needs a cert or IAM) / none      |
/// | `~p*`, `%R~p*`, `%W~p*`, `allkeys`| key scopes (prefixes), `resetkeys` clears   |
/// | `&p`, `allchannels`, `resetchannels` | channel patterns                         |
/// | `+cmd`, `-cmd`, `+@cat`, `-@cat`, `allcommands`, `nocommands` | rules  |
/// | `reset`                           | `resetpass resetkeys resetchannels off -@all` |
///
/// Kythira's own rules carry a `kythira:` prefix, so Redis's parser would
/// refuse them rather than misread them (Requirement 33.4):
/// `kythira:role=read_only|read_write|admin`, `kythira:auth=password|iam|both`,
/// `kythira:cert=<subject>`, `kythira:resetcerts`, `kythira:mutable~<prefix>`
/// and `kythira:resetmutable`.
///
/// Differences from Redis, each refused or noted rather than silently
/// approximated: one secret per user (`>` replaces it); key scopes are
/// prefixes (a trailing `*` only); selectors and `+cmd|sub` are refused;
/// `nopass` needs a certificate subject or IAM, since a password user with
/// no secret could not log in and Redis's "any password" would hand its
/// rights to anyone.

#include <kythira/redis/redis_acl.hpp>
#include <kythira/redis/redis_command_ids.hpp>

#include <openssl/rand.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::redis_acl_admin {

[[nodiscard]] inline auto lower(std::string s) -> std::string {
    for (auto& c : s) {
        c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    }
    return s;
}

/// A category's name for a single-category rule bit, `all` for every bit.
[[nodiscard]] inline auto category_name(std::uint32_t bits) -> std::string {
    if (bits == 0xFFFFFFFFU) {
        return "all";
    }
    for (const char* name :
         {"keyspace", "read",      "write", "set",      "list",      "hash",        "string",
          "admin",    "fast",      "slow",  "blocking", "dangerous", "connection",  "transaction",
          "pubsub",   "sortedset", "geo",   "stream",   "bitmap",    "hyperloglog", "json",
          "bloom",    "cuckoo",    "cms",   "topk",     "tdigest"}) {
        if (parse_redis_acl_category(name) == bits) {
            return name;
        }
    }
    return {};
}

/// The categories `ACL CAT` lists, in Redis's order.
[[nodiscard]] inline auto category_names() -> std::vector<std::string> {
    return {"keyspace",   "read",        "write",     "set",         "sortedset", "list",
            "hash",       "string",      "bitmap",    "hyperloglog", "geo",       "stream",
            "pubsub",     "admin",       "fast",      "slow",        "blocking",  "dangerous",
            "connection", "transaction", "scripting", "bloom",       "cuckoo",    "cms",
            "topk",       "tdigest",     "json"};
}

namespace detail {

[[nodiscard]] inline auto scope_word(std::string_view kind, const std::string& prefix)
    -> std::string {
    return std::string(kind) + prefix + "*";
}

[[nodiscard]] inline auto rule_word(const redis_command_rule& r) -> std::string {
    const char sign = r._allow ? '+' : '-';
    if (!r._command.empty()) {
        std::string lower = r._command;
        for (auto& c : lower) {
            c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
        }
        return std::string(1, sign) + lower;
    }
    return std::string(1, sign) + "@" + category_name(r._categories);
}

}  // namespace detail

/// The user's line in the ACL file format; `redis_acl::parse` reads it
/// back to the same user.
[[nodiscard]] inline auto user_line(const redis_acl_user& u) -> std::string {
    std::string out = "user " + u._name + " ";
    if (!u._secret.empty()) {
        out += u._secret;
    } else if (!u._enabled && u._auth == redis_auth_mode::password) {
        out += "disabled";
    } else {
        out += "nopass";
    }
    out += " ";
    out += redis_role_name(u._role);
    for (const auto& p : u._key_prefixes) {
        out += " " + (p.empty() ? std::string("allkeys") : detail::scope_word("~", p));
    }
    for (const auto& p : u._read_prefixes) {
        out += " " + detail::scope_word("%R~", p);
    }
    for (const auto& p : u._write_prefixes) {
        out += " " + detail::scope_word("%W~", p);
    }
    for (const auto& p : u._mutable_prefixes) {
        out += " " + detail::scope_word("mutable~", p);
    }
    if (u._all_channels) {
        out += " allchannels";
    }
    for (const auto& p : u._channel_patterns) {
        out += " &" + p;
    }
    for (const auto& r : u._command_rules) {
        out += " " + detail::rule_word(r);
    }
    for (const auto& c : u._cert_subjects) {
        out += " cert=" + c;
    }
    if (u._auth != redis_auth_mode::password) {
        out += std::string(" auth=") + (u._auth == redis_auth_mode::iam ? "iam" : "both");
    }
    // A disabled user that keeps its secret (or whose `disabled` the
    // parser would read as "no password" for an IAM user).
    if (!u._enabled && (!u._secret.empty() || u._auth != redis_auth_mode::password)) {
        out += " kythira:off";
    }
    return out;
}

/// A user `ACL SETUSER` creates: off, no secret, no keys, no channels,
/// no commands, as Redis creates one.
[[nodiscard]] inline auto new_user(std::string name) -> redis_acl_user {
    redis_acl_user u;
    u._name = std::move(name);
    u._enabled = false;
    u._role = redis_role::read_only;
    u._command_rules.push_back({false, 0xFFFFFFFFU, {}});
    return u;
}

struct setuser_options {
    /// `KYTHIRA_REDIS_ACL_ALLOW_SHA256`: accept `#<hash>`.
    bool _allow_sha256 = false;
    std::uint32_t _iterations = redis_acl_default_iterations;
};

/// Applies Redis's `ACL SETUSER` rules to `u` in order. Returns the error
/// (Redis's `ERR Error in ACL SETUSER modifier 'RULE': REASON` text) or
/// empty; on error `u` may be partly changed, so the caller keeps a copy.
[[nodiscard]] inline auto setuser(redis_acl_user& u, const std::vector<std::string>& rules,
                                  const setuser_options& opt = {}) -> std::string {
    const auto fail = [](const std::string& rule, const std::string& why) {
        return "ERR Error in ACL SETUSER modifier '" + rule + "': " + why;
    };
    for (const auto& r : rules) {
        if (r.empty()) {
            return fail(r, "Syntax error");
        }
        if (r == "on") {
            u._enabled = true;
        } else if (r == "off") {
            u._enabled = false;
        } else if (r[0] == '>') {
            u._secret = redis_acl::hash_secret(std::string_view(r).substr(1), opt._iterations);
        } else if (r[0] == '<') {
            if (!u._secret.empty() &&
                redis_acl::verify_secret(u._secret, std::string_view(r).substr(1))) {
                u._secret.clear();
            } else {
                return fail(r, "no such password");
            }
        } else if (r[0] == '#' || r[0] == '!') {
            std::string hex = r.substr(1);
            for (auto& c : hex) {
                c = static_cast<char>(c >= 'A' && c <= 'F' ? c - 'A' + 'a' : c);
            }
            const auto record = "sha256$" + hex;
            if (!redis_acl_detail::parse_sha256_record(record)) {
                return fail(r,
                            "The password hash must be exactly 64 characters and contain "
                            "only lowercase hexadecimal characters");
            }
            if (r[0] == '#') {
                if (!opt._allow_sha256) {
                    return fail(r,
                                "a bare SHA-256 digest is weaker than the stored format; "
                                "use >password, or set KYTHIRA_REDIS_ACL_ALLOW_SHA256=on");
                }
                u._secret = record;
            } else if (u._secret == record) {
                u._secret.clear();
            } else {
                return fail(r, "no such password");
            }
        } else if (r == "nopass" || r == "resetpass") {
            u._secret.clear();
        } else if (r == "resetkeys") {
            u._key_prefixes.clear();
            u._read_prefixes.clear();
            u._write_prefixes.clear();
        } else if (r == "reset") {
            u._secret.clear();
            u._key_prefixes.clear();
            u._read_prefixes.clear();
            u._write_prefixes.clear();
            u._all_channels = false;
            u._channel_patterns.clear();
            u._enabled = false;
            u._command_rules = {{false, 0xFFFFFFFFU, {}}};
        } else if (r == "clearselectors") {
            // Kythira has no selectors, so there is none to clear.
        } else if (r.starts_with('(')) {
            return fail(r, "selectors are not supported");
        } else if (r.starts_with("kythira:")) {
            const auto k = std::string_view(r).substr(8);
            if (k.starts_with("role=")) {
                const auto role = parse_redis_role(k.substr(5));
                if (!role) {
                    return fail(r, "unknown role (read_only|read_write|admin)");
                }
                u._role = *role;
            } else if (k.starts_with("auth=")) {
                const auto mode = parse_redis_auth_mode(k.substr(5));
                if (!mode) {
                    return fail(r, "unknown auth mode (password|iam|both)");
                }
                u._auth = *mode;
            } else if (k.starts_with("cert=")) {
                if (k.size() == 5) {
                    return fail(r, "empty certificate subject");
                }
                u._cert_subjects.emplace_back(k.substr(5));
            } else if (k == "resetcerts") {
                u._cert_subjects.clear();
            } else if (k == "resetmutable") {
                u._mutable_prefixes.clear();
            } else if (k.starts_with("mutable~")) {
                if (auto why = redis_acl::parse_rule_word(std::string(k), u); !why.empty()) {
                    return fail(r, why);
                }
            } else {
                return fail(r, "unknown Kythira rule");
            }
        } else if (r[0] == '~' || r[0] == '%' || r[0] == '&' || r[0] == '+' || r[0] == '-' ||
                   r == "allkeys" || r == "allchannels" || r == "resetchannels" ||
                   r == "allcommands" || r == "nocommands") {
            if (auto why = redis_acl::parse_rule_word(r, u); !why.empty()) {
                return fail(r, why);
            }
        } else {
            // The file format reads a bare word (`*` and `mutable~...`
            // among them) as a key prefix or its own rule; Redis refuses
            // it, and so does SETUSER, which takes only Redis's spelling.
            return fail(r, "Syntax error");
        }
    }
    if (u._enabled && u._secret.empty() && u._cert_subjects.empty() &&
        u._auth == redis_auth_mode::password) {
        return "ERR user '" + u._name +
               "' would be on with no password: give it >password, or a kythira:cert= "
               "subject or kythira:auth=iam";
    }
    return {};
}

/// The command set as Redis's ACL GETUSER `commands` field spells it: the
/// role's starting set, then the user's rules.
[[nodiscard]] inline auto commands_text(const redis_acl_user& u) -> std::string {
    std::string out;
    switch (u._role) {
        case redis_role::admin:
            out = "+@all";
            break;
        case redis_role::read_write:
            out = "+@all -@admin -@dangerous";
            break;
        case redis_role::read_only:
            out = "+@all -@write -@admin -@dangerous";
            break;
    }
    // A leading -@all (a new user's) replaces the starting set.
    std::size_t first = 0;
    for (std::size_t i = 0; i < u._command_rules.size(); ++i) {
        if (u._command_rules[i]._command.empty() &&
            u._command_rules[i]._categories == 0xFFFFFFFFU) {
            first = i;
            out.clear();
        }
    }
    for (std::size_t i = first; i < u._command_rules.size(); ++i) {
        out += (out.empty() ? "" : " ") + detail::rule_word(u._command_rules[i]);
    }
    return out;
}

[[nodiscard]] inline auto keys_text(const redis_acl_user& u) -> std::string {
    std::string out;
    auto add = [&out](const std::string& w) { out += (out.empty() ? "" : " ") + w; };
    for (const auto& p : u._key_prefixes) {
        add("~" + p + "*");
    }
    for (const auto& p : u._read_prefixes) {
        add("%R~" + p + "*");
    }
    for (const auto& p : u._write_prefixes) {
        add("%W~" + p + "*");
    }
    return out;
}

[[nodiscard]] inline auto channels_text(const redis_acl_user& u) -> std::string {
    if (u._all_channels) {
        return "&*";
    }
    std::string out;
    for (const auto& p : u._channel_patterns) {
        out += (out.empty() ? "&" : " &") + p;
    }
    return out;
}

/// `ACL GENPASS [bits]`: `bits` of randomness as lowercase hex.
[[nodiscard]] inline auto genpass(std::size_t bits = 256) -> std::string {
    const std::size_t chars = (bits + 3) / 4;
    std::vector<unsigned char> bytes((chars + 1) / 2);
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    for (const auto b : bytes) {
        out += hex[b >> 4U];
        out += hex[b & 0xFU];
    }
    out.resize(chars);
    return out;
}

/// One `ACL LOG` entry, merged with a repeat as Redis merges them.
struct log_entry {
    std::uint64_t _count = 1;
    std::string _reason;   // command, key, channel, auth
    std::string _context;  // toplevel
    std::string _object;
    std::string _username;
    std::string _client_info;
    std::uint64_t _entry_id = 0;
    std::uint64_t _created_ms = 0;
    std::uint64_t _updated_ms = 0;
};

/// The `ACL LOG` ring of one front end, newest first, bounded
/// (Requirement 33.5). Thread safe.
class log_ring {
public:
    explicit log_ring(std::size_t max = 128) : _max(max) {}

    void record(std::string reason, std::string object, std::string username,
                std::string client_info, std::uint64_t now_ms) {
        const std::lock_guard lock(_mu);
        for (auto it = _entries.begin(); it != _entries.end(); ++it) {
            // Redis merges an entry with the same reason, context, object
            // and user seen within 60 seconds.
            if (it->_reason == reason && it->_object == object && it->_username == username &&
                now_ms - it->_updated_ms < 60000) {
                auto e = std::move(*it);
                _entries.erase(it);
                ++e._count;
                e._updated_ms = now_ms;
                e._client_info = std::move(client_info);
                _entries.push_front(std::move(e));
                return;
            }
        }
        log_entry e;
        e._reason = std::move(reason);
        e._context = "toplevel";
        e._object = std::move(object);
        e._username = std::move(username);
        e._client_info = std::move(client_info);
        e._entry_id = _next_id++;
        e._created_ms = now_ms;
        e._updated_ms = now_ms;
        _entries.push_front(std::move(e));
        while (_entries.size() > _max) {
            _entries.pop_back();
        }
    }

    [[nodiscard]] auto entries(std::size_t count) const -> std::vector<log_entry> {
        const std::lock_guard lock(_mu);
        std::vector<log_entry> out;
        for (const auto& e : _entries) {
            if (out.size() == count) {
                break;
            }
            out.push_back(e);
        }
        return out;
    }

    void reset() {
        const std::lock_guard lock(_mu);
        _entries.clear();
    }

private:
    mutable std::mutex _mu;
    std::size_t _max;
    std::deque<log_entry> _entries;
    std::uint64_t _next_id = 0;
};

}  // namespace kythira::redis_acl_admin
