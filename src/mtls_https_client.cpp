// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The out-of-line half of <raft/mtls_https_client.hpp>: attempt_request()
// and open(), the two entries to the per-stream exchange templates. Every
// stream type and Beast operation the client instantiates is compiled here,
// once, instead of in each translation unit that sends a request; see the
// header's "Where it compiles" note.

#include <raft/mtls_https_client.hpp>

namespace kythira::mtls {

auto client::attempt_request(std::string_view method, std::string_view base_url,
                             const std::string& target, std::string body,
                             std::string_view content_type, std::string_view agent,
                             const std::vector<std::pair<std::string, std::string>>& headers) const
    -> attempt {
    attempt out;
    const auto e = parse(base_url);
    if (!e || e->tls == _config.plaintext) {
        return out;  // a plaintext URL needs plaintext asked for, and the reverse
    }
    try {
        namespace http = boost::beast::http;
        http::request<http::string_body> req{http::string_to_verb(method), target, 11};
        req.set(http::field::host, e->host_header());
        req.set(http::field::user_agent, agent);
        req.set(http::field::content_type, content_type);
        for (const auto& [name, value] : headers) {
            req.set(name, value);
        }
        req.body() = std::move(body);
        req.prepare_payload();
        out.answer = e->tls ? exchange<tls_stream>(*e, req, out.may_have_arrived)
                            : exchange<plain_stream>(*e, req, out.may_have_arrived);
    } catch (const std::exception&) {
        out.answer.reset();
    }
    return out;
}

auto client::open(std::string_view method, std::string_view base_url, const std::string& target,
                  std::string_view content_type, std::string_view agent,
                  const std::vector<std::pair<std::string, std::string>>& headers,
                  bool expect_continue) const -> std::unique_ptr<streamed_request> {
    const auto e = parse(base_url);
    if (!e || e->tls == _config.plaintext) {
        return nullptr;
    }
    try {
        namespace http = boost::beast::http;
        http::request<http::empty_body> req{http::string_to_verb(method), target, 11};
        req.set(http::field::host, e->host_header());
        req.set(http::field::user_agent, agent);
        req.set(http::field::content_type, content_type);
        for (const auto& [name, value] : headers) {
            req.set(name, value);
        }
        req.chunked(true);
        if (expect_continue) {
            req.set(http::field::expect, "100-continue");
        }
        if (e->tls) {
            return open_on<tls_stream>(*e, req, expect_continue);
        }
        return open_on<plain_stream>(*e, req, expect_continue);
    } catch (const std::exception&) {
        return nullptr;
    }
}

}  // namespace kythira::mtls
