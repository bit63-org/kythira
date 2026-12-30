// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// `khold_testctl s3`: a stand-in S3 endpoint for the snapshot container
// scenario (.kiro/specs/khold-block-service/ task 27f). It serves the
// requests antikythera's S3ObjectStore makes, path style, over plain HTTP,
// from memory:
//
//   GET    /<bucket>/<key>                     the object (200), or with
//          Range: bytes=A-B                    that range (206, Content-Range)
//   HEAD   /<bucket>/<key>                     its size
//   PUT    /<bucket>/<key>                     store the body (200)
//   DELETE /<bucket>/<key>                     204, there or not
//   GET    /<bucket>?list-type=2&prefix=P[&start-after=S]
//                                              ListObjectsV2, 1000 keys a page
//
// It checks no signature (the store's SigV4 is antikythera's to test,
// against botocore's vectors) and serves one bucket per name it is asked
// for. Anything else answers 400, a missing object 404. One thread per
// connection; the scenario's traffic is a few nodes uploading and one
// controller host reading.

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace khold_testctl::s3 {

namespace net = boost::asio;
namespace http = boost::beast::http;
using tcp = net::ip::tcp;

inline auto unhex(char c) -> int {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

// Percent-decoding; nullopt for a malformed escape.
inline auto decode(std::string_view s) -> std::optional<std::string> {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '%') {
            out.push_back(s[i]);
            continue;
        }
        const int hi = i + 1 < s.size() ? unhex(s[i + 1]) : -1;
        const int lo = i + 2 < s.size() ? unhex(s[i + 2]) : -1;
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
    }
    return out;
}

inline auto xml_escape(std::string_view s) -> std::string {
    std::string out;
    for (const char c : s) {
        switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            case '\'':
                out += "&apos;";
                break;
            default:
                out.push_back(c);
        }
    }
    return out;
}

// "bytes=A-B" with A <= B.
inline auto parse_range(std::string_view r)
    -> std::optional<std::pair<std::uint64_t, std::uint64_t>> {
    constexpr std::string_view unit = "bytes=";
    if (!r.starts_with(unit)) {
        return std::nullopt;
    }
    r.remove_prefix(unit.size());
    const auto dash = r.find('-');
    if (dash == std::string_view::npos) {
        return std::nullopt;
    }
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    const auto ra = std::from_chars(r.data(), r.data() + dash, a);
    const auto rb = std::from_chars(r.data() + dash + 1, r.data() + r.size(), b);
    if (ra.ec != std::errc{} || ra.ptr != r.data() + dash || rb.ec != std::errc{} ||
        rb.ptr != r.data() + r.size() || b < a) {
        return std::nullopt;
    }
    return std::pair{a, b};
}

class Server {
public:
    using Request = http::request<http::vector_body<char>>;
    using Response = http::response<http::vector_body<char>>;

    // Everything the scenario needs to see from outside.
    struct Counters {
        std::uint64_t puts{0};
        std::uint64_t gets{0};
        std::uint64_t deletes{0};
        std::uint64_t lists{0};
    };

    auto handle(const Request& req) -> Response {
        Response res{http::status::ok, req.version()};
        res.keep_alive(req.keep_alive());
        const std::string_view target{req.target().data(), req.target().size()};
        const auto q = target.find('?');
        const auto path = decode(target.substr(0, q));
        if (!path || path->size() < 2 || (*path)[0] != '/') {
            return status(std::move(res), http::status::bad_request);
        }
        const auto slash = path->find('/', 1);
        const std::string bucket =
            path->substr(1, slash == std::string::npos ? std::string::npos : slash - 1);
        const std::string key = slash == std::string::npos ? "" : path->substr(slash + 1);
        const std::lock_guard lock{_mu};
        auto& objects = _buckets[bucket];
        if (key.empty()) {
            if (req.method() != http::verb::get || q == std::string_view::npos) {
                return status(std::move(res), http::status::bad_request);
            }
            ++_counters.lists;
            return list(std::move(res), objects, target.substr(q + 1));
        }
        const auto it = objects.find(key);
        switch (req.method()) {
            case http::verb::put:
                ++_counters.puts;
                objects[key] = req.body();
                res.prepare_payload();
                return res;
            case http::verb::delete_:
                ++_counters.deletes;
                objects.erase(key);
                res.result(http::status::no_content);
                return res;
            case http::verb::head:
                if (it == objects.end()) {
                    return status(std::move(res), http::status::not_found, false);
                }
                res.content_length(it->second.size());
                return res;
            case http::verb::get: {
                ++_counters.gets;
                if (it == objects.end()) {
                    return status(std::move(res), http::status::not_found);
                }
                const auto& obj = it->second;
                const auto range = req[http::field::range];
                if (range.empty()) {
                    res.body() = obj;
                    res.prepare_payload();
                    return res;
                }
                const auto span = parse_range({range.data(), range.size()});
                if (!span) {
                    return status(std::move(res), http::status::bad_request);
                }
                const auto [first, last] = *span;
                if (last >= obj.size()) {
                    return status(std::move(res), http::status::range_not_satisfiable);
                }
                res.result(http::status::partial_content);
                res.set(http::field::content_range, "bytes " + std::to_string(first) + "-" +
                                                        std::to_string(last) + "/" +
                                                        std::to_string(obj.size()));
                res.body().assign(obj.begin() + static_cast<std::ptrdiff_t>(first),
                                  obj.begin() + static_cast<std::ptrdiff_t>(last + 1));
                res.prepare_payload();
                return res;
            }
            default:
                return status(std::move(res), http::status::bad_request);
        }
    }

    [[nodiscard]] auto counters() -> Counters {
        const std::lock_guard lock{_mu};
        return _counters;
    }

    // Serves until the process ends.
    auto serve(const std::string& bind, std::uint16_t port) -> void {
        net::io_context io;
        tcp::acceptor acceptor{io, {net::ip::make_address(bind), port}};
        std::cout << "s3: listening on port " << port << "\n" << std::flush;
        for (;;) {
            tcp::socket sock{io};
            acceptor.accept(sock);
            std::thread{[this, s = std::move(sock)]() mutable {
                connection(std::move(s));
            }}.detach();
        }
    }

private:
    static auto status(Response res, http::status s, bool body = true) -> Response {
        res.result(s);
        if (body) {
            const std::string text =
                "<Error><Code>" + std::string(http::obsolete_reason(s)) + "</Code></Error>";
            res.body().assign(text.begin(), text.end());
        }
        res.prepare_payload();
        return res;
    }

    static auto list(Response res, const std::map<std::string, std::vector<char>>& objects,
                     std::string_view query) -> Response {
        std::map<std::string, std::string> params;
        while (!query.empty()) {
            const auto amp = query.find('&');
            const auto item = query.substr(0, amp);
            const auto eq = item.find('=');
            const auto name = decode(item.substr(0, eq));
            const auto value =
                decode(eq == std::string_view::npos ? std::string_view{} : item.substr(eq + 1));
            if (!name || !value) {
                return status(std::move(res), http::status::bad_request);
            }
            params[*name] = *value;
            query = amp == std::string_view::npos ? std::string_view{} : query.substr(amp + 1);
        }
        if (params["list-type"] != "2") {
            return status(std::move(res), http::status::bad_request);
        }
        const auto& prefix = params["prefix"];
        const auto& after = params["start-after"];
        std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult>";
        std::string contents;
        bool truncated = false;
        std::size_t n = 0;
        for (auto it = objects.upper_bound(after); it != objects.end(); ++it) {
            if (!it->first.starts_with(prefix)) {
                if (it->first > prefix) {
                    break;  // sorted: nothing later matches
                }
                continue;
            }
            if (n == 1000) {
                truncated = true;
                break;
            }
            contents += "<Contents><Key>" + xml_escape(it->first) + "</Key><Size>" +
                        std::to_string(it->second.size()) + "</Size></Contents>";
            ++n;
        }
        xml += std::string("<IsTruncated>") + (truncated ? "true" : "false") + "</IsTruncated>";
        xml += contents + "</ListBucketResult>";
        res.set(http::field::content_type, "application/xml");
        res.body().assign(xml.begin(), xml.end());
        res.prepare_payload();
        return res;
    }

    auto connection(tcp::socket sock) -> void {
        boost::beast::flat_buffer buf;
        boost::system::error_code ec;
        for (;;) {
            http::request_parser<http::vector_body<char>> parser;
            parser.body_limit(std::uint64_t{256} << 20U);
            http::read(sock, buf, parser, ec);
            if (ec) {
                return;
            }
            const auto& req = parser.get();
            auto res = handle(req);
            if (req.method() == http::verb::head) {
                http::response<http::empty_body> head{res.result(), res.version()};
                for (const auto& f : res.base()) {
                    head.set(f.name_string(), f.value());
                }
                head.keep_alive(res.keep_alive());
                http::response_serializer<http::empty_body> sr{head};
                sr.split(true);
                http::write_header(sock, sr, ec);
            } else {
                http::write(sock, res, ec);
            }
            if (ec || !res.keep_alive()) {
                return;
            }
        }
    }

    std::mutex _mu;
    std::map<std::string, std::map<std::string, std::vector<char>>> _buckets;
    Counters _counters;
};

}  // namespace khold_testctl::s3
