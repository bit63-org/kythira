// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira-metal: the metal admin API's command-line client
// (.kiro/specs/metal-host-lifecycle/ task 3, Requirement 2.4).
//
// One subcommand per API operation, named in kebab case
// (`register-host` for RegisterHost). The request body is JSON, given
// inline, from a file (`@path`) or from standard input (`-`); the answer's
// JSON goes to standard output. Requests are signed with SigV4
// (metal_signer.hpp) using the usual AWS environment credentials.
//
// A mutating call gets a fresh ClientToken unless the body or
// --client-token names one, and a call whose connection fails is retried
// once with that token, so it never applies twice (Requirement 2.3). A
// member that does not lead the registry redirects to the one that does,
// and the call follows, signed again for the leader.

#include <kythira/metal/metal_actions.hpp>
#include <kythira/metal/metal_signer.hpp>
#include <kythira/metal/simulated_tpm.hpp>

#include <raft/mtls_https_client.hpp>

#include <boost/json.hpp>

#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace m = kythira::metal;
namespace json = boost::json;

constexpr std::string_view usage_head =
    "usage: kythira-metal [options] <command> [BODY]\n"
    "\n"
    "Calls the Kythira metal admin API. BODY is a JSON object: inline,\n"
    "@FILE, or - for standard input; it defaults to {}.\n"
    "\n"
    "options:\n"
    "  --endpoint URL      https://host:port (KYTHIRA_METAL_ENDPOINT)\n"
    "  --region REGION     the signing region (AWS_REGION, AWS_DEFAULT_REGION,\n"
    "                      else us-east-1)\n"
    "  --ca PATH           the CA the endpoint's certificate chains to\n"
    "                      (KYTHIRA_METAL_CA)\n"
    "  --client-token T    the ClientToken of a mutating call (default: fresh)\n"
    "  --dry-run           print the signed request instead of sending it\n"
    "  --help              print this text\n"
    "\n"
    "Credentials: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and, for\n"
    "temporary credentials, AWS_SESSION_TOKEN.\n"
    "\n"
    "commands:\n";

/// "RegisterHost" -> "register-host".
auto kebab(std::string_view name) -> std::string {
    std::string out;
    for (const char c : name) {
        if (std::isupper(static_cast<unsigned char>(c)) != 0) {
            if (!out.empty()) {
                out.push_back('-');
            }
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

auto usage(std::FILE* to) -> void {
    std::fputs(usage_head.data(), to);
    for (const auto& o : m::api_operations) {
        std::fprintf(to, "  %-26s %s%s\n", kebab(o.name).c_str(), std::string(o.name).c_str(),
                     o.mutating ? "" : " (read only)");
    }
    std::fputs(
        "  simulated-ek-hash SERIAL    the EkHash to register for a simulated host\n"
        "                             (no call; the TPM its serial seeds)\n",
        to);
}

auto env(const char* name) -> std::string {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe): single-threaded start
    return v == nullptr ? std::string() : std::string(v);
}

auto fresh_token() -> std::string {
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    std::array<unsigned char, 16> b{};
    urandom.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size()));
    if (!urandom) {
        throw std::runtime_error("cannot read /dev/urandom for a client token");
    }
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto c : b) {
        out.push_back(digits[c >> 4U]);
        out.push_back(digits[c & 0xFU]);
    }
    return out;
}

auto read_body(const std::string& arg) -> std::string {
    if (arg == "-") {
        return {std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    }
    if (arg.starts_with("@")) {
        std::ifstream in(arg.substr(1), std::ios::binary);
        if (!in) {
            throw std::runtime_error("cannot read " + arg.substr(1));
        }
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }
    return arg;
}

/// "host:port" of "https://host:port[/]".
auto host_of(std::string_view url) -> std::string {
    for (const std::string_view scheme : {"https://", "http://"}) {
        if (url.starts_with(scheme)) {
            url.remove_prefix(scheme.size());
        }
    }
    while (url.ends_with('/')) {
        url.remove_suffix(1);
    }
    return std::string(url);
}

struct options {
    std::string endpoint = env("KYTHIRA_METAL_ENDPOINT");
    std::string region;
    std::string ca = env("KYTHIRA_METAL_CA");
    std::string client_token;
    bool dry_run = false;
    std::string command;
    std::string body = "{}";
};

auto run(const options& o) -> int {
    if (o.command == "simulated-ek-hash") {
        // Not an API call: the EK hash to register for a simulated host
        // whose TPM its serial seeds (task 8b-4). The seeded keys never
        // leave this process.
        if (o.body == "{}") {
            std::fprintf(stderr, "kythira-metal: simulated-ek-hash needs the host's serial\n");
            return 2;
        }
        const auto h = m::simulated_ek_hash(o.body);
        for (const auto b : h) {
            std::printf("%02x", static_cast<unsigned>(b));
        }
        std::printf("\n");
        return 0;
    }
    std::optional<m::api_operation_info> op;
    for (const auto& info : m::api_operations) {
        if (kebab(info.name) == o.command) {
            op = info;
        }
    }
    if (!op) {
        std::fprintf(stderr, "kythira-metal: no command %s (see --help)\n", o.command.c_str());
        return 2;
    }
    boost::system::error_code ec;
    auto parsed = json::parse(read_body(o.body), ec);
    if (ec || !parsed.is_object()) {
        std::fprintf(stderr, "kythira-metal: the body is not a JSON object\n");
        return 2;
    }
    auto& body = parsed.as_object();
    if (op->mutating && !body.contains("ClientToken")) {
        body["ClientToken"] = o.client_token.empty() ? fresh_token() : o.client_token;
    }
    const m::api_credentials creds{.access_key_id = env("AWS_ACCESS_KEY_ID"),
                                   .secret_access_key = env("AWS_SECRET_ACCESS_KEY"),
                                   .session_token = env("AWS_SESSION_TOKEN")};
    if (creds.access_key_id.empty() || creds.secret_access_key.empty()) {
        std::fprintf(stderr, "kythira-metal: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY\n");
        return 2;
    }
    if (o.endpoint.empty()) {
        std::fprintf(stderr, "kythira-metal: set --endpoint or KYTHIRA_METAL_ENDPOINT\n");
        return 2;
    }
    std::string endpoint = o.endpoint;
    auto sign = [&] {
        return m::sign_api_request(op->name, json::serialize(body), creds, o.region,
                                   host_of(endpoint), std::chrono::system_clock::now());
    };
    if (o.dry_run) {
        const auto s = sign();
        std::printf("POST %s/\n", o.endpoint.c_str());
        for (const auto& [k, v] : s.headers) {
            std::printf("%s: %s\n", k.c_str(), v.c_str());
        }
        std::printf("\n%s\n", s.body.c_str());
        return 0;
    }
    kythira::mtls::client_config tls;
    tls.ca_path = o.ca;
    tls.client_certificate = false;
    tls.plaintext = o.endpoint.starts_with("http://");
    tls.timeout = std::chrono::seconds(30);
    const kythira::mtls::client client(tls);
    // One retry after a failed connection, and up to three redirects to
    // the registry's leader (a member that does not lead answers 307 with
    // LeaderEndpoint); each is signed again for the host it goes to.
    int retries = 1;
    int redirects = 3;
    while (true) {
        auto s = sign();
        std::vector<std::pair<std::string, std::string>> extra;
        for (auto& [k, v] : s.headers) {
            if (k != "Host" && k != "Content-Type") {
                extra.emplace_back(k, v);
            }
        }
        const auto res = client.request("POST", endpoint, "/", std::move(s.body),
                                        m::api_content_type, "kythira-metal", extra);
        if (!res) {
            if (retries-- > 0) {
                continue;  // the same ClientToken: a retry cannot apply twice
            }
            break;
        }
        auto answer = json::parse(res->second, ec);
        const auto text = ec ? res->second : json::serialize(answer);
        if (res->first == 307 && !ec && answer.is_object() && redirects-- > 0) {
            const auto* leader = answer.as_object().if_contains("LeaderEndpoint");
            if (leader != nullptr && leader->is_string() &&
                (leader->as_string().starts_with("https://") ||
                 (tls.plaintext && leader->as_string().starts_with("http://")))) {
                endpoint = std::string(leader->as_string());
                continue;
            }
        }
        if (res->first != 200) {
            std::fprintf(stderr, "kythira-metal: HTTP %u: %s\n", res->first, text.c_str());
            return 1;
        }
        std::printf("%s\n", text.c_str());
        return 0;
    }
    std::fprintf(stderr, "kythira-metal: no answer from %s\n", endpoint.c_str());
    return 3;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    try {
        options o;
        o.region = env("AWS_REGION");
        if (o.region.empty()) {
            o.region = env("AWS_DEFAULT_REGION");
        }
        if (o.region.empty()) {
            o.region = "us-east-1";
        }
        const std::vector<std::string> args(argv + 1, argv + argc);
        std::vector<std::string> positional;
        for (std::size_t i = 0; i < args.size(); ++i) {
            const auto& a = args[i];
            auto value = [&]() -> std::string {
                if (i + 1 >= args.size()) {
                    throw std::invalid_argument(a + " needs a value");
                }
                return args[++i];
            };
            if (a == "--help" || a == "-h") {
                usage(stdout);
                return 0;
            }
            if (a == "--endpoint") {
                o.endpoint = value();
            } else if (a == "--region") {
                o.region = value();
            } else if (a == "--ca") {
                o.ca = value();
            } else if (a == "--client-token") {
                o.client_token = value();
            } else if (a == "--dry-run") {
                o.dry_run = true;
            } else if (a.starts_with("--")) {
                throw std::invalid_argument("unknown option " + a);
            } else {
                positional.push_back(a);
            }
        }
        if (positional.empty() || positional.size() > 2) {
            usage(stderr);
            return 2;
        }
        o.command = positional[0];
        if (positional.size() == 2) {
            o.body = positional[1];
        }
        return run(o);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "kythira-metal: %s\n", e.what());
        return 2;
    }
}
