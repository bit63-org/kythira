// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file sns_transports.hpp
/// @brief The network clients behind `delivery_targets`
///        (`.kiro/specs/sns-compatible-notifications/` task 6, Requirements
///        6.3-6.5).
///
/// - `http_transport`: one POST per delivery to an HTTP or HTTPS endpoint,
///   with SNS's 15 second timeout. HTTPS certificates chain to the system
///   store (or `_ca_path`) and must name the host, as SNS checks them.
/// - `sqs_api_transport`: `SendMessage` over SQS's JSON protocol, signed
///   with SigV4. One instance with AWS credentials is the real Amazon SQS
///   target; another pointed at a Kythira SQS endpoint with Kythira
///   credentials is the "Kythira SQS through its API" target, for a
///   delivery node apart from SQS (Requirement 6.3). The queue URL comes
///   from the ARN: `<endpoint>/<account>/<name>`, the endpoint being
///   `https://sqs.<region>.amazonaws.com` unless set.
/// - `smtp_transport`: one message per delivery through a relay, plain,
///   STARTTLS or implicit TLS, with optional `AUTH PLAIN`.
///
/// Each maps its answer onto `delivery_result`: an HTTP status by
/// `http_status_result`; an SQS error by its type (a queue that does not
/// exist, access denied, a KMS key that cannot be used and an invalid
/// message are refused, as SNS sends them to the dead-letter queue at once;
/// anything else is retried); an SMTP 5xx reply to the recipient or the
/// message is refused, and everything else that fails is retried.

#include <kythira/sns/sns_query.hpp>
#include <kythira/sns/sns_targets.hpp>

#include <raft/beast_deadline.hpp>
#include <raft/bounded_resolver.hpp>
#include <raft/https_peer_client.hpp>
#include <raft/sigv4_verifier.hpp>

#include <boost/asio/read_until.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/json.hpp>

#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <exception>
#include <functional>
#include <array>
#include <istream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace kythira::sns {

// ---- URLs -----------------------------------------------------------------

/// An `http://` or `https://` URL cut into what a request needs.
struct parsed_url {
    bool _tls = true;
    /// `host:port` (`[v6]:port`), the port always present.
    std::string _host_port{};
    /// The `Host` header: the host, with the port only when not the
    /// scheme's default.
    std::string _host_header{};
    /// Path and query, at least `/`.
    std::string _target = "/";
};

[[nodiscard]] inline auto parse_url(std::string_view url) -> std::optional<parsed_url> {
    parsed_url out;
    if (url.starts_with("https://")) {
        url.remove_prefix(8);
    } else if (url.starts_with("http://")) {
        out._tls = false;
        url.remove_prefix(7);
    } else {
        return std::nullopt;
    }
    const auto slash = url.find_first_of("/?#");
    auto authority = url.substr(0, slash);
    if (slash != std::string_view::npos) {
        auto rest = url.substr(slash);
        rest = rest.substr(0, rest.find('#'));
        out._target = rest.starts_with('/') ? std::string(rest) : "/" + std::string(rest);
    }
    if (authority.empty() || authority.find('@') != std::string_view::npos) {
        return std::nullopt;
    }
    const std::string default_port = out._tls ? "443" : "80";
    std::string_view host = authority;
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto close = authority.find(']');
        if (close == std::string_view::npos) {
            return std::nullopt;
        }
        host = authority.substr(0, close + 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                return std::nullopt;
            }
            port = authority.substr(close + 2);
        }
    } else if (const auto colon = authority.rfind(':'); colon != std::string_view::npos) {
        host = authority.substr(0, colon);
        port = authority.substr(colon + 1);
    }
    if (host.empty()) {
        return std::nullopt;
    }
    const auto p = port.empty() ? default_port : std::string(port);
    out._host_port = std::string(host) + ":" + p;
    out._host_header = p == default_port ? std::string(host) : out._host_port;
    if (!https_peer::split_host_port(out._host_port)) {
        return std::nullopt;
    }
    return out;
}

// ---- HTTP and HTTPS -------------------------------------------------------

struct http_transport_config {
    /// CA bundle for HTTPS endpoints; empty uses the system store.
    std::string _ca_path{};
    std::chrono::milliseconds _timeout{k_http_delivery_timeout_ms};
};

class http_transport {
public:
    explicit http_transport(http_transport_config config = {}) : _config(std::move(config)) {}

    auto operator()(const http_delivery& d) const -> delivery_result {
        const auto url = parse_url(d._url);
        if (!url) {
            return delivery_result::refused("InvalidEndpoint", "not an HTTP or HTTPS URL");
        }
        https_peer::peer_client_config c;
        c._tls = url->_tls;
        c._ca_path = _config._ca_path;
        c._timeout = _config._timeout;
        c._max_body_bytes = std::uint64_t{64} * 1024;
        c._user_agent = std::string(k_delivery_user_agent);
        https_peer::peer_client client(c);
        https_peer::peer_client::headers extra;
        for (const auto& [k, v] : d._headers) {
            if (k != "user-agent") {
                extra.emplace_back(k, v);
            }
        }
        extra.emplace_back("host", url->_host_header);
        const auto res = client.request(url->_host_port, boost::beast::http::verb::post,
                                        url->_target, extra, d._body);
        return http_status_result(res ? static_cast<int>(res->_status) : 0);
    }

private:
    http_transport_config _config;
};

// ---- SQS ------------------------------------------------------------------

struct sqs_api_config {
    std::string _access_key_id{};
    std::string _secret_access_key{};
    std::string _session_token{};
    /// `https://host[:port]` of the SQS API; empty means AWS's endpoint for
    /// the queue's region.
    std::string _endpoint{};
    std::string _ca_path{};
    std::chrono::milliseconds _timeout{10'000};
    /// The signing clock. Tests set it.
    std::function<std::chrono::system_clock::time_point()> _now = [] {
        return std::chrono::system_clock::now();
    };
};

/// The parts of `arn:<partition>:sqs:<region>:<account>:<name>`.
struct sqs_queue_arn {
    std::string _region{};
    std::string _account{};
    std::string _name{};
};

[[nodiscard]] inline auto parse_sqs_arn(std::string_view arn) -> std::optional<sqs_queue_arn> {
    std::vector<std::string_view> parts;
    while (parts.size() < 5) {
        const auto colon = arn.find(':');
        if (colon == std::string_view::npos) {
            return std::nullopt;
        }
        parts.push_back(arn.substr(0, colon));
        arn.remove_prefix(colon + 1);
    }
    if (parts[0] != "arn" || parts[2] != "sqs" || parts[3].empty() || parts[4].empty() ||
        arn.empty() || arn.find_first_of(":/") != std::string_view::npos) {
        return std::nullopt;
    }
    return sqs_queue_arn{std::string(parts[3]), std::string(parts[4]), std::string(arn)};
}

/// One signed request, for the transport and for tests.
struct signed_sqs_request {
    parsed_url _url;
    std::vector<std::pair<std::string, std::string>> _headers;
    std::string _body;
};

/// Whether an SQS error type means the message will never be taken there.
[[nodiscard]] inline auto sqs_error_is_permanent(std::string_view type) -> bool {
    if (const auto hash = type.rfind('#'); hash != std::string_view::npos) {
        type.remove_prefix(hash + 1);
    }
    for (const std::string_view t :
         {"QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue", "AccessDenied",
          "AccessDeniedException", "KmsDisabled", "KmsNotFound", "KmsAccessDenied",
          "KmsInvalidState", "KmsInvalidKeyUsage", "InvalidMessageContents",
          "InvalidParameterValue", "InvalidAttributeValue", "UnsupportedOperation"}) {
        if (type == t) {
            return true;
        }
    }
    return false;
}

class sqs_api_transport {
public:
    explicit sqs_api_transport(sqs_api_config config) : _config(std::move(config)) {}

    /// The signed `SendMessage` for `d`; nullopt when the ARN or endpoint
    /// is not usable.
    [[nodiscard]] auto sign(const sqs_delivery& d) const -> std::optional<signed_sqs_request> {
        const auto arn = parse_sqs_arn(d._queue_arn);
        if (!arn) {
            return std::nullopt;
        }
        const auto endpoint = _config._endpoint.empty()
                                  ? "https://sqs." + arn->_region + ".amazonaws.com"
                                  : _config._endpoint;
        auto base = endpoint;
        while (base.ends_with('/')) {
            base.pop_back();
        }
        const auto url = parse_url(base + "/");
        if (!url) {
            return std::nullopt;
        }
        boost::json::object body{
            {"QueueUrl", base + "/" + arn->_account + "/" + arn->_name},
            {"MessageBody", d._body},
        };
        if (!d._attributes.empty()) {
            boost::json::object attrs;
            for (const auto& [name, a] : d._attributes) {
                boost::json::object v{{"DataType", a._data_type}};
                if (a._binary_value) {
                    v["BinaryValue"] = base64_encode(*a._binary_value);
                } else {
                    v["StringValue"] = a._string_value.value_or("");
                }
                attrs[name] = std::move(v);
            }
            body["MessageAttributes"] = std::move(attrs);
        }
        if (!d._group_id.empty()) {
            body["MessageGroupId"] = d._group_id;
        }
        if (!d._dedup_id.empty()) {
            body["MessageDeduplicationId"] = d._dedup_id;
        }

        signed_sqs_request out;
        out._url = *url;
        out._body = boost::json::serialize(body);
        const auto t = std::chrono::floor<std::chrono::seconds>(_config._now());
        const auto date = sigv4::detail::format_amz_date(t);
        out._headers = {
            {"Host", url->_host_header},
            {"Content-Type", "application/x-amz-json-1.0"},
            {"X-Amz-Date", date},
            {"X-Amz-Target", "AmazonSQS.SendMessage"},
        };
        std::string signed_names = "content-type;host;x-amz-date";
        if (!_config._session_token.empty()) {
            out._headers.emplace_back("X-Amz-Security-Token", _config._session_token);
            signed_names += ";x-amz-security-token";
        }
        signed_names += ";x-amz-target";
        const sigv4::credential_scope scope{date.substr(0, 8), arn->_region, "sqs"};
        out._headers.emplace_back("Authorization",
                                  "AWS4-HMAC-SHA256 Credential=" + _config._access_key_id + "/" +
                                      scope.text() + ", SignedHeaders=" + signed_names +
                                      ", Signature=" + std::string(64, '0'));
        sigv4::service_rules rules;
        rules.service = "sqs";
        rules.protocol = sigv4::error_protocol::json;
        const auto parsed =
            sigv4::parse(sigv4::request{"POST", "/", "", out._headers, out._body}, rules, t);
        if (!parsed) {
            return std::nullopt;
        }
        const auto sig = sigv4::compute_signature(
            *parsed, sigv4::derive_signing_key(_config._secret_access_key, scope));
        auto& auth = out._headers.back().second;
        auth.replace(auth.size() - 64, 64, sig);
        return out;
    }

    auto operator()(const sqs_delivery& d) const -> delivery_result {
        const auto r = sign(d);
        if (!r) {
            return delivery_result::refused("InvalidEndpoint", "cannot address " + d._queue_arn);
        }
        https_peer::peer_client_config c;
        c._tls = r->_url._tls;
        c._ca_path = _config._ca_path;
        c._timeout = _config._timeout;
        c._max_body_bytes = std::uint64_t{1} * 1024 * 1024;
        c._user_agent = "kythira-sns";
        https_peer::peer_client client(c);
        https_peer::peer_client::headers extra;
        for (const auto& [k, v] : r->_headers) {
            extra.emplace_back(k, v);
        }
        const auto res = client.request(r->_url._host_port, boost::beast::http::verb::post, "/",
                                        extra, r->_body);
        if (!res) {
            return delivery_result::retry(
                "ConnectionFailure", "the SQS endpoint for " + d._queue_arn + " did not answer");
        }
        if (res->_status >= 200 && res->_status < 300) {
            return delivery_result::ok();
        }
        std::string type = "HttpStatus" + std::to_string(res->_status);
        std::string message;
        boost::system::error_code ec;
        const auto doc = boost::json::parse(res->_body, ec);
        if (const auto* o = ec ? nullptr : doc.if_object()) {
            if (const auto* v = o->if_contains("__type"); v != nullptr && v->is_string()) {
                type = std::string(v->get_string());
            }
            for (const auto* key : {"message", "Message"}) {
                if (const auto* v = o->if_contains(key); v != nullptr && v->is_string()) {
                    message = std::string(v->get_string());
                }
            }
        }
        if (const auto hash = type.rfind('#'); hash != std::string::npos) {
            type.erase(0, hash + 1);
        }
        if (res->_status < 500 && sqs_error_is_permanent(type)) {
            return delivery_result::refused(type, message);
        }
        return delivery_result::retry(type, message);
    }

private:
    sqs_api_config _config;
};

// ---- SMTP -----------------------------------------------------------------

enum class smtp_tls : std::uint8_t {
    none,
    starttls,
    /// TLS from the first byte (port 465).
    implicit,
};

struct smtp_config {
    /// `host:port` of the relay.
    std::string _relay{};
    smtp_tls _tls = smtp_tls::starttls;
    std::string _ca_path{};
    /// `AUTH PLAIN` when set.
    std::string _username{};
    std::string _password{};
    /// The envelope sender and `From:`.
    std::string _from = "no-reply@sns.kythira";
    /// The name sent with `EHLO`.
    std::string _helo = "kythira-sns";
    std::chrono::milliseconds _timeout{30'000};
    /// The `Date:` clock. Tests set it.
    std::function<std::chrono::system_clock::time_point()> _now = [] {
        return std::chrono::system_clock::now();
    };
};

namespace smtp_detail {

/// One SMTP reply: the code and the text of its last line.
struct reply {
    int _code = 0;
    std::string _text{};
};

/// `body` with bare LFs as CRLF and lines starting with `.` doubled
/// (RFC 5321 4.5.2).
[[nodiscard]] inline auto dot_stuff(std::string_view body) -> std::string {
    std::string out;
    out.reserve(body.size() + 16);
    bool line_start = true;
    for (std::size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (c == '\r' && i + 1 < body.size() && body[i + 1] == '\n') {
            continue;  // the '\n' writes the CRLF
        }
        if (c == '\n') {
            out += "\r\n";
            line_start = true;
            continue;
        }
        if (line_start && c == '.') {
            out.push_back('.');
        }
        out.push_back(c);
        line_start = false;
    }
    return out;
}

[[nodiscard]] inline auto has_line_break(std::string_view s) -> bool {
    return s.find_first_of("\r\n") != std::string_view::npos;
}

[[nodiscard]] inline auto rfc5322_date(std::chrono::system_clock::time_point now) -> std::string {
    const auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::array<char, 64> buf{};
    std::strftime(buf.data(), buf.size(), "%a, %d %b %Y %H:%M:%S +0000", &tm);
    return buf.data();
}

}  // namespace smtp_detail

/// The message text (headers and body, before dot-stuffing) for `e`.
[[nodiscard]] inline auto smtp_message(const smtp_config& c, const email_delivery& e)
    -> std::string {
    std::string m;
    m += "From: " + c._from + "\r\n";
    m += "To: " + e._to + "\r\n";
    m += "Subject: " + e._subject + "\r\n";
    m += "Date: " + smtp_detail::rfc5322_date(c._now()) + "\r\n";
    m += "MIME-Version: 1.0\r\n";
    m += e._json ? "Content-Type: application/json; charset=UTF-8\r\n"
                 : "Content-Type: text/plain; charset=UTF-8\r\n";
    m += "Content-Transfer-Encoding: 8bit\r\n\r\n";
    m += e._body;
    return m;
}

class smtp_transport {
public:
    explicit smtp_transport(smtp_config config) : _config(std::move(config)) {}

    auto operator()(const email_delivery& e) const -> delivery_result {
        if (smtp_detail::has_line_break(e._to) || smtp_detail::has_line_break(e._subject) ||
            e._to.find_first_of("<>") != std::string::npos || e._to.empty()) {
            return delivery_result::refused("InvalidEndpoint", "not a usable address");
        }
        const auto hp = https_peer::split_host_port(_config._relay);
        if (!hp) {
            return delivery_result::retry("NoRelay", "the SMTP relay address is not host:port");
        }
        try {
            return send(hp->first, hp->second, e);
        } catch (const std::exception& ex) {
            return delivery_result::retry("SmtpFailure", ex.what());
        }
    }

private:
    using tcp_stream = boost::beast::tcp_stream;
    using tls_stream = boost::beast::ssl_stream<tcp_stream>;

    /// What the dialogue says about the delivery, or nullopt to go on.
    struct step_error {
        delivery_result _result;
    };

    [[nodiscard]] auto send(const std::string& host, const std::string& port,
                            const email_delivery& e) const -> delivery_result {
        boost::asio::io_context ioc;
        tcp_stream plain(ioc);
        plain.expires_after(_config._timeout);
        const auto addresses = net_resolve::resolve(host, port, SOCK_STREAM, _config._timeout);
        if (!addresses || addresses->empty()) {
            return delivery_result::retry("SmtpUnreachable", "cannot resolve " + host);
        }
        std::vector<boost::asio::ip::tcp::endpoint> endpoints;
        for (const auto& a : *addresses) {
            boost::asio::ip::tcp::endpoint ep;
            if (a.len > ep.capacity()) {
                continue;
            }
            std::memcpy(ep.data(), &a.addr, a.len);
            ep.resize(a.len);
            endpoints.push_back(ep);
        }
        if (beast_deadline::run(ioc,
                                [&](auto h) { plain.async_connect(endpoints, std::move(h)); })) {
            return delivery_result::retry("SmtpUnreachable", "cannot connect to " + host);
        }
        boost::asio::ssl::context ctx(boost::asio::ssl::context::tls_client);
        ctx.set_options(boost::asio::ssl::context::default_workarounds |
                        boost::asio::ssl::context::no_tlsv1 |
                        boost::asio::ssl::context::no_tlsv1_1);
        if (_config._ca_path.empty()) {
            ctx.set_default_verify_paths();
        } else {
            ctx.load_verify_file(_config._ca_path);
        }
        ctx.set_verify_mode(boost::asio::ssl::verify_peer);

        boost::asio::streambuf buf;
        if (_config._tls == smtp_tls::implicit) {
            tls_stream tls(std::move(plain), ctx);
            if (!handshake(ioc, tls, host)) {
                return delivery_result::retry("SmtpTls", "TLS handshake failed");
            }
            return dialogue(ioc, tls, buf, e, false);
        }
        if (auto r = expect(ioc, plain, buf, 220)) {
            return r->_result;
        }
        if (auto r = command(ioc, plain, buf, "EHLO " + _config._helo, 250)) {
            return r->_result;
        }
        if (_config._tls == smtp_tls::starttls) {
            if (auto r = command(ioc, plain, buf, "STARTTLS", 220)) {
                return r->_result;
            }
            tls_stream tls(std::move(plain), ctx);
            if (!handshake(ioc, tls, host)) {
                return delivery_result::retry("SmtpTls", "TLS handshake failed");
            }
            boost::asio::streambuf fresh;
            if (auto r = command(ioc, tls, fresh, "EHLO " + _config._helo, 250)) {
                return r->_result;
            }
            return dialogue(ioc, tls, fresh, e, true);
        }
        return dialogue(ioc, plain, buf, e, true);
    }

    [[nodiscard]] auto handshake(boost::asio::io_context& ioc, tls_stream& tls,
                                 const std::string& host) const -> bool {
        if (SSL_set_tlsext_host_name(tls.native_handle(), host.c_str()) != 1) {
            return false;
        }
        tls.set_verify_callback(boost::asio::ssl::host_name_verification(host));
        boost::beast::get_lowest_layer(tls).expires_after(_config._timeout);
        return !beast_deadline::run(ioc, [&](auto h) {
            tls.async_handshake(boost::asio::ssl::stream_base::client, std::move(h));
        });
    }

    /// From after EHLO (or from the greeting with implicit TLS) to QUIT.
    template<typename Stream>
    [[nodiscard]] auto dialogue(boost::asio::io_context& ioc, Stream& s,
                                boost::asio::streambuf& buf, const email_delivery& e,
                                bool greeted) const -> delivery_result {
        if (!greeted) {
            if (auto r = expect(ioc, s, buf, 220)) {
                return r->_result;
            }
            if (auto r = command(ioc, s, buf, "EHLO " + _config._helo, 250)) {
                return r->_result;
            }
        }
        if (!_config._username.empty()) {
            std::string plain;
            plain.push_back('\0');
            plain += _config._username;
            plain.push_back('\0');
            plain += _config._password;
            if (auto r = command(ioc, s, buf, "AUTH PLAIN " + base64_encode(plain), 235)) {
                return r->_result;
            }
        }
        if (auto r = command(ioc, s, buf, "MAIL FROM:<" + _config._from + ">", 250)) {
            return r->_result;
        }
        if (auto r = command(ioc, s, buf, "RCPT TO:<" + e._to + ">", 250, 251)) {
            return r->_result;
        }
        if (auto r = command(ioc, s, buf, "DATA", 354)) {
            return r->_result;
        }
        auto data = smtp_detail::dot_stuff(smtp_message(_config, e));
        if (!data.ends_with("\r\n")) {
            data += "\r\n";
        }
        data += ".";
        if (auto r = command(ioc, s, buf, data, 250)) {
            return r->_result;
        }
        static_cast<void>(command(ioc, s, buf, "QUIT", 221));
        return delivery_result::ok();
    }

    template<typename Stream>
    [[nodiscard]] auto command(boost::asio::io_context& ioc, Stream& s, boost::asio::streambuf& buf,
                               std::string line, int want, int also = 0) const
        -> std::optional<step_error> {
        line += "\r\n";
        boost::beast::get_lowest_layer(s).expires_after(_config._timeout);
        if (beast_deadline::run(ioc, [&](auto h) {
                boost::asio::async_write(s, boost::asio::buffer(line), std::move(h));
            })) {
            return step_error{delivery_result::retry("SmtpFailure", "write failed")};
        }
        return expect(ioc, s, buf, want, also);
    }

    template<typename Stream>
    [[nodiscard]] auto expect(boost::asio::io_context& ioc, Stream& s, boost::asio::streambuf& buf,
                              int want, int also = 0) const -> std::optional<step_error> {
        const auto r = read_reply(ioc, s, buf);
        if (!r) {
            return step_error{delivery_result::retry("SmtpFailure", "no reply from the relay")};
        }
        if (r->_code == want || (also != 0 && r->_code == also)) {
            return std::nullopt;
        }
        const auto code = "Smtp" + std::to_string(r->_code);
        if (r->_code >= 500 && r->_code < 600) {
            return step_error{delivery_result::refused(code, r->_text)};
        }
        return step_error{delivery_result::retry(code, r->_text)};
    }

    /// A reply, its continuation lines (`250-...`) read through.
    template<typename Stream>
    [[nodiscard]] auto read_reply(boost::asio::io_context& ioc, Stream& s,
                                  boost::asio::streambuf& buf) const
        -> std::optional<smtp_detail::reply> {
        for (int lines = 0; lines < 100; ++lines) {
            boost::beast::get_lowest_layer(s).expires_after(_config._timeout);
            if (beast_deadline::run(ioc, [&](auto h) {
                    boost::asio::async_read_until(s, buf, "\r\n", std::move(h));
                })) {
                return std::nullopt;
            }
            std::istream in(&buf);
            std::string line;
            std::getline(in, line);
            if (line.ends_with('\r')) {
                line.pop_back();
            }
            if (line.size() < 3) {
                return std::nullopt;
            }
            int code = 0;
            for (int i = 0; i < 3; ++i) {
                const char c = line[static_cast<std::size_t>(i)];
                if (c < '0' || c > '9') {
                    return std::nullopt;
                }
                code = code * 10 + (c - '0');
            }
            if (line.size() > 3 && line[3] == '-') {
                continue;
            }
            return smtp_detail::reply{code, line.size() > 4 ? line.substr(4) : std::string{}};
        }
        return std::nullopt;
    }

    smtp_config _config;
};

// ---- all together ---------------------------------------------------------

/// The network side of a delivery node's targets. Kythira SQS in-process
/// is bound by the daemon on top (`delivery_targets::_kythira_sqs`), which
/// replaces `_kythira_sqs_api` when SQS runs in the same process.
struct network_targets_config {
    http_transport_config _http{};
    /// Real Amazon SQS, for queues of `_aws_sqs_accounts`.
    std::optional<sqs_api_config> _aws_sqs{};
    std::vector<std::string> _aws_sqs_accounts{};
    /// Kythira SQS through its API.
    std::optional<sqs_api_config> _kythira_sqs_api{};
    /// Unset: email off.
    std::optional<smtp_config> _smtp{};
};

[[nodiscard]] inline auto network_targets(const network_targets_config& c) -> delivery_targets {
    delivery_targets t;
    t._http = http_transport(c._http);
    if (c._aws_sqs) {
        t._aws_sqs = sqs_api_transport(*c._aws_sqs);
        t._aws_sqs_accounts = c._aws_sqs_accounts;
    }
    if (c._kythira_sqs_api) {
        t._kythira_sqs = sqs_api_transport(*c._kythira_sqs_api);
    }
    if (c._smtp) {
        t._smtp = smtp_transport(*c._smtp);
    }
    return t;
}

}  // namespace kythira::sns
