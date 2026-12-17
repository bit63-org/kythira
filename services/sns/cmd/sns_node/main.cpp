// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// sns_node: the Amazon SNS-compatible daemon
// (.kiro/specs/sns-compatible-notifications/).
//
// With no argument it serves the SNS API on one node with every layer in
// the process (`sns_local_node.hpp`): the front end and handlers on core's
// Beast server, the topic state machine with its publish log in a scratch
// directory, and a delivery thread that delivers to Kythira or Amazon SQS,
// HTTP/HTTPS endpoints and an SMTP relay, signing each document. Topics and
// subscriptions are kept in memory and lost when it stops: it is for
// development and client suites. Settings come from the environment
// (`sns_node_options.hpp`).
//
// With KYTHIRA_NODE_DATA_DIR set (in builds with the durable module,
// KYTHIRA_SNS_NODE_DURABLE) it runs the SNS service module alone on a node
// instead (`sns_module.hpp`): the topics in a Raft group over the node's
// transport, kept in the data directory, with KYTHIRA_NODE_PEERS as the
// group's voters. kythira_node runs the same module with KYTHIRA_SERVICES=sns.
//
// --self-test checks the generated operation table and exits; it is all a
// build without the listener (no Boost.Beast or OpenSSL TLS) offers.

#include <kythira/sns/sns_operations.hpp>

#ifdef KYTHIRA_SNS_NODE_SERVE
#include <kythira/sns/sns_actions.hpp>
#include <kythira/sns/sns_compat_profile.hpp>
#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_front_end.hpp>
#include <kythira/sns/sns_kms.hpp>
#include <kythira/sns/sns_links.hpp>
#include <kythira/sns/sns_listener.hpp>
#include <kythira/sns/sns_local_node.hpp>
#include <kythira/sns/sns_node_options.hpp>
#include <kythira/sns/sns_service.hpp>
#include <kythira/sns/sns_signing.hpp>
#include <kythira/sns/sns_targets.hpp>
#include <kythira/sns/sns_transports.hpp>

#include <raft/beast_https_server.hpp>
#include <raft/process_init.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/static_key_authorizer.hpp>
#include <raft/static_keys_file.hpp>

#include <pthread.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <variant>
#endif

#ifdef KYTHIRA_SNS_NODE_DURABLE
#include "sns_module_factory.hpp"

#include <raft/kythira_node_host.hpp>
#include <raft/node_core.hpp>
#endif

#include <algorithm>
#include <cstdio>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view usage =
    "usage: sns_node [--help | --self-test]\n"
    "\n"
    "The Kythira Amazon SNS-compatible daemon. With no argument it serves the SNS\n"
    "API on SNS_LISTEN until SIGINT or SIGTERM, one node with every layer in the\n"
    "process and its topics kept in memory (lost when it stops). Settings come\n"
    "from the environment: SNS_LISTEN, SNS_TLS_CERT, SNS_TLS_KEY,\n"
    "SNS_ALLOW_PLAINTEXT, SNS_ENDPOINT, SNS_REGION, SNS_PARTITION,\n"
    "SNS_STATIC_KEYS_FILE (required), SNS_SIGNING_KEY_FILE, SNS_SIGNING_CERT_FILE,\n"
    "SNS_HTTP_CA, SNS_SQS_ENDPOINT, SNS_SQS_ACCESS_KEY_ID, SNS_SQS_SECRET_KEY_FILE,\n"
    "SNS_SQS_CA, SNS_AWS_SQS_ACCOUNTS, SNS_AWS_ACCESS_KEY_ID,\n"
    "SNS_AWS_SECRET_KEY_FILE, SNS_AWS_SESSION_TOKEN_FILE, SNS_SMTP_RELAY,\n"
    "SNS_SMTP_TLS, SNS_SMTP_USERNAME, SNS_SMTP_PASSWORD_FILE, SNS_SMTP_FROM,\n"
    "SNS_COMPAT, SNS_MAX_BODY_BYTES, SNS_DELIVERY_IDLE_MS (doc/configuration.md).\n"
    "\n"
    "With KYTHIRA_NODE_DATA_DIR set (in builds with the durable module) the\n"
    "node keeps its topics in a Raft group in that directory instead, with the\n"
    "node settings of kythira_node (KYTHIRA_NODE_ID, KYTHIRA_NODE_LISTEN,\n"
    "KYTHIRA_NODE_PEERS, KYTHIRA_NODE_TLS_*) plus SNS_FORWARD_SECRET,\n"
    "SNS_PEER_ENDPOINTS, SNS_PEER_CA and SNS_PROPOSE_TIMEOUT_MS; more than one\n"
    "node needs SNS_FORWARD_SECRET and SNS_SIGNING_KEY_FILE.\n"
    "\n"
    "  --help       print this text\n"
    "  --self-test  check the generated operation table, then exit\n";

auto fail(const char* what) -> int {
    std::fprintf(stderr, "self-test: %s\n", what);
    return 1;
}

auto self_test() -> int {
    namespace s = kythira::sns;
    const auto& ops = s::operations;
    const auto& errors = s::error_shapes;
    const auto by_name = [](const auto& a, const auto& b) { return a._name < b._name; };
    if (!std::is_sorted(ops.begin(), ops.end(), by_name)) {
        return fail("operation table is not sorted");
    }
    const auto by_shape = [](const auto& a, const auto& b) { return a._shape < b._shape; };
    if (!std::is_sorted(errors.begin(), errors.end(), by_shape)) {
        return fail("error shape table is not sorted");
    }
    // Every error is answered with a query code and a 4xx or 5xx status,
    // and a 5xx is never the sender's fault.
    for (const auto& e : errors) {
        if (e._code.empty() || e._http_status < 400 || e._http_status > 599 ||
            (e._http_status >= 500 && e._sender_fault)) {
            return fail("an error shape has no code or an impossible status");
        }
    }
    // Every batch operation has its single-entry form beside it.
    std::size_t batches = 0;
    for (const auto& op : ops) {
        if (!op._batch) {
            continue;
        }
        ++batches;
        const std::string single(
            op._name.substr(0, op._name.size() - std::string_view("Batch").size()));
        const bool found =
            std::any_of(ops.begin(), ops.end(), [&](const auto& o) { return o._name == single; });
        if (!found) {
            return fail("a batch operation has no single-entry form");
        }
    }
    if (batches == 0) {
        return fail("no batch operation in the table");
    }
    // Every operation names at least one error, and only known ones.
    for (const auto& op : ops) {
        if (op._errors == 0 || (errors.size() < 64 && (op._errors >> errors.size()) != 0)) {
            return fail("an operation's error mask is empty or out of range");
        }
    }
    if (s::signing_name != "sns") {
        return fail("the pinned model no longer signs as sns");
    }
    std::printf(
        "self-test ok: %zu operations (%zu batch), %zu error shapes, API version %.*s, "
        "botocore %.*s\n",
        ops.size(), batches, errors.size(), static_cast<int>(s::api_version.size()),
        s::api_version.data(), static_cast<int>(s::botocore_version.size()),
        s::botocore_version.data());
    return 0;
}

#ifdef KYTHIRA_SNS_NODE_SERVE

auto read_file(const std::string& path, std::string_view what) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + std::string(what) + " " + path);
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

/// A secret file's contents less trailing white space.
auto read_secret(const std::string& path, std::string_view what) -> std::string {
    auto v = read_file(path, what);
    while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) {
        v.pop_back();
    }
    if (v.empty()) {
        throw std::runtime_error(std::string(what) + " " + path + " is empty");
    }
    return v;
}

/// The delivery targets the settings name: HTTP always, Kythira SQS
/// through its API, real SQS for the listed accounts, SMTP when a relay is
/// given.
auto targets_from(const kythira::sns::sns_node_options& o) -> kythira::sns::delivery_targets {
    namespace s = kythira::sns;
    s::network_targets_config c;
    c._http._ca_path = o._http_ca;
    if (!o._sqs_endpoint.empty()) {
        s::sqs_api_config q;
        q._endpoint = o._sqs_endpoint;
        q._access_key_id = o._sqs_access_key_id;
        q._secret_access_key = read_secret(o._sqs_secret_key_file, "SNS_SQS_SECRET_KEY_FILE");
        q._ca_path = o._sqs_ca;
        c._kythira_sqs_api = std::move(q);
    }
    if (!o._aws_sqs_accounts.empty()) {
        s::sqs_api_config q;
        q._access_key_id = o._aws_access_key_id;
        q._secret_access_key = read_secret(o._aws_secret_key_file, "SNS_AWS_SECRET_KEY_FILE");
        if (!o._aws_session_token_file.empty()) {
            q._session_token = read_secret(o._aws_session_token_file, "SNS_AWS_SESSION_TOKEN_FILE");
        }
        c._aws_sqs = std::move(q);
        c._aws_sqs_accounts = o._aws_sqs_accounts;
    }
    if (!o._smtp_relay.empty()) {
        s::smtp_config m;
        m._relay = o._smtp_relay;
        m._tls = o._smtp_tls == "implicit" ? s::smtp_tls::implicit
                 : o._smtp_tls == "none"   ? s::smtp_tls::none
                                           : s::smtp_tls::starttls;
        m._username = o._smtp_username;
        if (!o._smtp_password_file.empty()) {
            m._password = read_secret(o._smtp_password_file, "SNS_SMTP_PASSWORD_FILE");
        }
        m._from = o._smtp_from;
        c._smtp = std::move(m);
    }
    return s::network_targets(c);
}

auto wait_for_signal() -> void {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    int sig = 0;
    (void)sigwait(&set, &sig);
}

/// A scratch directory for the publish log, removed when the node stops
/// (the topics that index it are in memory too).
class scratch_dir {
public:
    scratch_dir() {
        const auto* tmp = std::getenv("TMPDIR");
        std::string pattern =
            std::string(tmp != nullptr && *tmp != '\0' ? tmp : "/tmp") + "/sns_node.XXXXXX";
        if (mkdtemp(pattern.data()) == nullptr) {
            throw std::runtime_error("cannot make a scratch directory under " + pattern);
        }
        _path = pattern;
    }
    scratch_dir(const scratch_dir&) = delete;
    scratch_dir(scratch_dir&&) = delete;
    auto operator=(const scratch_dir&) -> scratch_dir& = delete;
    auto operator=(scratch_dir&&) -> scratch_dir& = delete;
    ~scratch_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
    [[nodiscard]] auto path() const -> const std::string& { return _path; }

private:
    std::string _path;
};

auto serve(char* program_name) -> int {
    namespace s = kythira::sns;
    namespace az = kythira::aws_auth;
    using front_end_t = s::front_end<az::static_key_authorizer>;
    // Block the stop signals before any thread starts, so only sigwait
    // takes them.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    // folly::Init (where Folly is linked) with only the program name, after
    // the mask so Folly's threads inherit it.
    const kythira::process_init process_init(program_name);

    auto parsed =
        s::sns_node_options_from_env([](std::string_view name) -> std::optional<std::string> {
            const auto* v = std::getenv(std::string(name).c_str());
            return v == nullptr ? std::nullopt : std::optional<std::string>(v);
        });
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        std::cerr << "sns_node: " << *refused << std::endl;
        return 2;
    }
    const auto opt = std::get<s::sns_node_options>(parsed);
    if (!opt.has(kythira::layers::role::data) || !opt.has(kythira::layers::role::front_end) ||
        !opt.has(kythira::layers::role::delivery)) {
        std::cerr << "sns_node: KYTHIRA_SNS_ROLES other than every layer needs the durable "
                     "module (KYTHIRA_NODE_DATA_DIR)"
                  << std::endl;
        return 2;
    }
    try {
        az::static_key_authorizer auth(
            az::parse_static_keys(read_file(opt._static_keys_file, "SNS_STATIC_KEYS_FILE")),
            opt._partition);
        auth.register_service(s::sns_static_roles());
        std::string bad;
        const auto profile = s::cluster_profile(opt._compat, &bad);
        if (!profile) {
            std::cerr << "sns_node: SNS_COMPAT refused: " << bad << std::endl;
            return 2;
        }
        auto targets = targets_from(opt);
        std::unique_ptr<s::sns_sse> sse;
        if (opt._kms.enabled()) {
            s::sse_config ssec;
            ssec._provider = s::make_sns_kms_provider(opt._kms, read_file);
            sse = std::make_unique<s::sns_sse>(std::move(ssec));
        }

        const scratch_dir scratch;
        kythira::record_segment_store_options so;
        so._data_dir = scratch.path();
        so._barriers_enabled = false;  // nothing here outlives the process
        kythira::record_segment_store segments(so);
        s::local_node_state state(segments);

        kythira::https::server_config hc;
        hc.bind_address = opt._listen_host;
        hc.port = opt._listen_port;
        hc.tls_cert_path = opt._tls_cert_path;
        hc.tls_key_path = opt._tls_key_path;
        hc.insecure_plaintext = opt._allow_plaintext;
        hc.max_body_bytes = opt._max_body_bytes;

        // The links and the certificate URL need the public endpoint, which
        // may need the port the listener picked: the handler is bound late
        // through this pointer.
        std::unique_ptr<s::sns_http_handler<front_end_t>> handler;
        kythira::https::server server(
            hc,
            [&handler](const kythira::https::request& req,
                       const kythira::https::request_context& ctx) { return (*handler)(req, ctx); },
            [](bool warning, std::string_view message) {
                std::cerr << "sns_node: " << (warning ? "warning: " : "") << message << std::endl;
            });
        if (opt._listen_port == 0) {
            server.start();
        }
        const auto port = opt._listen_port == 0 ? server.port() : opt._listen_port;
        const auto endpoint =
            (opt._endpoint.empty() ? std::string(opt._allow_plaintext ? "http" : "https") +
                                         "://localhost:" + std::to_string(port)
                                   : opt._endpoint) +
            "/";

        // Signing: the configured key, else one generated now (a lone
        // in-memory node; its subscribers fetch the certificate from here).
        s::keyring_config kc;
        kc._cert_base_url = endpoint;
        s::signing_keyring keyring(kc);
        const auto now_ms = s::service_detail::system_now_ms();
        keyring.add(opt._signing_key_file.empty()
                        ? s::signing_key::generate("sns." + opt._region + ".kythira", now_ms / 1000)
                        : s::signing_key::from_pem(
                              read_file(opt._signing_key_file, "SNS_SIGNING_KEY_FILE"),
                              read_file(opt._signing_cert_file, "SNS_SIGNING_CERT_FILE")),
                    now_ms);

        s::delivery_config dc;
        dc._owner = "sns_node";
        dc._region = opt._region;
        dc._partition = opt._partition;
        dc._public_endpoint = endpoint;
        s::use_keyring(dc, keyring);
        if (sse) {
            s::use_sse(dc, *sse);
        }
        s::delivery_worker worker(state.delivery(), targets, dc);
        s::delivery_runner runner(worker, std::chrono::milliseconds(opt._delivery_idle_ms));
        state.set_on_commit([&runner] { runner.wake(); });

        s::service_config sc;
        sc._profile = *profile;
        sc._sse = sse.get();
        sc._on_confirmation_needed = [&runner, &targets, &dc](const s::topic_record& t,
                                                              const s::subscription_record& sub) {
            runner.post([&targets, &dc, t, sub] {
                const auto r = s::send_confirmation(targets, dc, t, sub);
                if (r._outcome != s::delivery_outcome::delivered) {
                    std::cerr << "sns_node: the confirmation to " << sub._endpoint
                              << " was not delivered: " << r._error_code << " " << r._error_message
                              << std::endl;
                }
            });
        };
        s::sns_service service(state.topics(), sc);

        s::front_end_config fc;
        fc._region = opt._region;
        fc._partition = opt._partition;
        fc._max_body = opt._max_body_bytes;
        front_end_t front_end(fc, auth);
        service.attach(front_end);
        front_end.set_public_route(
            s::chain_routes({s::certificate_route(keyring),
                             s::subscription_link_route(service, opt._region, opt._partition),
                             s::unsubscribe_link_route(service, opt._region, opt._partition)}));
        handler = std::make_unique<s::sns_http_handler<front_end_t>>(front_end);

        runner.start();
        if (opt._listen_port != 0) {
            server.start();
        }
        std::cout << "sns_node ready: " << (opt._allow_plaintext ? "http" : "https") << " port "
                  << server.port() << ", links and certificates on " << endpoint
                  << " (single node, topics kept in memory)" << std::endl;
        wait_for_signal();
        server.stop();
        runner.stop();
        state.set_on_commit({});
        std::cout << "sns_node stopped" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "sns_node: " << e.what() << std::endl;
        return 1;
    }
}

#endif

#ifdef KYTHIRA_SNS_NODE_DURABLE

auto process_env(std::string_view name) -> std::optional<std::string> {
    const auto* v = std::getenv(std::string(name).c_str());
    return v == nullptr || *v == '\0' ? std::nullopt : std::optional<std::string>(v);
}

/// The SNS module alone on a node: kythira_node's transport and host, the
/// module in a stand-alone group space (no id offset or key prefix).
auto serve_durable(char* program_name) -> int {
    namespace sn = kythira::service_node;
    using host_type = sn::kythira_node_host;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    // folly::Init (where Folly is linked) after the mask, so Folly's
    // threads inherit it and future timeouts find the Timekeeper.
    const kythira::process_init process_init(program_name);

    auto parsed = sn::node_config_from_env(process_env);
    if (const auto* refused = std::get_if<std::string>(&parsed)) {
        std::cerr << "sns_node: " << *refused << std::endl;
        return 2;
    }
    const auto config = std::get<sn::node_config>(parsed);
    int status = 0;
    try {
        sn::kythira_node_stack stack(config);
        host_type host(config, sn::kythira_node_stack::parse_id(config.node_id), stack.client(),
                       stack.server());
        sn::module_plan<host_type> plan;
        plan.modules.push_back(kythira::sns_node::make_sns_module(true));
        plan.spaces.push_back(sn::group_space::standalone(sn::module_numbers::sns));
        sn::node_runner<host_type> runner(
            std::move(plan), config, [](bool error, std::string_view line) {
                std::cerr << "sns_node: " << (error ? "error: " : "") << line << std::endl;
            });
        try {
            runner.start(host, process_env);
            wait_for_signal();
        } catch (const std::invalid_argument& e) {
            std::cerr << "sns_node: " << e.what() << std::endl;
            status = 2;
        } catch (const std::exception& e) {
            std::cerr << "sns_node: " << e.what() << std::endl;
            status = 1;
        }
        // The module closes its listener, stops its delivery worker and its
        // group before the transport goes.
        runner.stop([&stack] { stack.shutdown(); });
    } catch (const std::exception& e) {
        std::cerr << "sns_node: " << e.what() << std::endl;
        return 1;
    }
    if (status == 0) {
        std::cout << "sns_node stopped" << std::endl;
    }
    return status;
}

#endif

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view arg = argc > 1 ? std::string_view(argv[1]) : std::string_view();
    if (argc == 2 && arg == "--self-test") {
        return self_test();
    }
#ifdef KYTHIRA_SNS_NODE_DURABLE
    if (argc == 1 && process_env("KYTHIRA_NODE_DATA_DIR")) {
        return serve_durable(argv[0]);
    }
#endif
#ifdef KYTHIRA_SNS_NODE_SERVE
    if (argc == 1) {
        return serve(argv[0]);
    }
#endif
    std::fputs(usage.data(), argc == 2 && arg == "--help" ? stdout : stderr);
    return argc == 2 && arg == "--help" ? 0 : 2;
}
