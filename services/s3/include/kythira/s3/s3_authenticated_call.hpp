// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file s3_authenticated_call.hpp
/// @brief The call a gateway hands a front end, how it travels, and which
///        front end takes it (.kiro/specs/s3-compatible-storage/ task 17;
///        Requirements 13.2, 14.3-14.5).
///
/// A gateway (`s3_gateway.hpp`) routes a request, verifies its SigV4
/// signature and its body (chunk signatures, the payload hash), and hands
/// a front end an `authenticated_call`: the request as the client sent it
/// (method, `Host`, target, headers, source address), the principal the
/// signature proved, and the verified body. The front end
/// (`s3_service::execute`) takes the principal on trust and runs
/// everything after authentication: the bucket, the rate bucket, the
/// access check, the handler. Requests that are not authenticated by
/// SigV4 headers or a presigned URL travel as `unauthenticated` calls and
/// are served by the front end as a co-located node serves them: CORS
/// preflights and website requests (anonymous by definition) and browser
/// POST uploads, whose signature is a form field inside the body.
///
/// ## Wire
///
/// One route on a front end's internal listener:
///
///   POST /_kythira/s3/fe/v1/call     call + body frames -> answer
///
/// The request body is the call, then the body as frames, written as the
/// gateway verifies it (task 17b), so no layer holds an object body whole
/// (Requirement 14.4):
///
///   u8 format, str call,
///   { 'D' str bytes }*            verified body bytes, in order
///   'E' u32 n { str name, str value }*n     the end, with the trailers
///
/// A body that stops before its `E` frame is incomplete, never a short
/// object: the front end answers `IncompleteBody` and commits nothing. A
/// gateway that finds a bad chunk signature or payload hash midway stops
/// there and cuts the connection, so what the front end already took is
/// never committed. The answer is
///
///   u8 format, u16 status, headers, bool streamed, u64 length, body
///
/// the client's response, which the gateway sends on unchanged: `length`
/// body bytes follow (a HEAD answer's length is its Content-Length header's
/// business, and it sends none), streamed as the front end produces them
/// when `streamed`. The internal route's answer is chunked; one that ends
/// before `length` bytes was cut short, and the gateway cuts the client's
/// connection in turn, as S3 does for a read that fails midway. Strings are
/// a u32 length and the bytes, as in the index records.
///
/// ## Who may call
///
/// The front end believes the principal, so only a gateway may hand one
/// over (Requirement 14.5): the route guard admits the route to callers
/// whose layer identity has the `gateway` role (`internal_route_rules`).
///
/// ## Which front end
///
/// Rate buckets live in the front end (Requirement 13.2), so every request
/// against one prefix must reach the same front end, from whichever
/// gateway. `affinity_order` ranks the front ends for a request by
/// rendezvous hashing of its bucket and rate prefix (`rate_prefix`) with a
/// hash that is the same on every node, as Kinesis routes by shard. The
/// gateway tries them in that order.
///
/// ## Not executed
///
/// A call moves to the next front end only when it cannot have run, and so
/// only before any of its body was sent: the connection failed before the
/// request was written, or the front end answered before asking for the
/// body (the gateway sends `Expect: 100-continue` and writes the call only
/// on the interim 100) with 503 and the `not executed` body (it runs no
/// front end, or is stopping). A call that was sent and got no answer may
/// have run, so the gateway answers `500 InternalError`, which every S3
/// client retries, rather than run a write twice; every front end refusing
/// is `503 ServiceUnavailable`.

#include <kythira/s3/s3_auth.hpp>
#include <kythira/s3/s3_context.hpp>
#include <kythira/s3/s3_http.hpp>
#include <kythira/s3/s3_index_records.hpp>
#include <kythira/s3/s3_rates.hpp>
#include <kythira/s3/s3_roles.hpp>

#include <raft/aws_request_authorizer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::s3 {

namespace front_end_api {

/// Path prefix of the front-end routes (the route guard's rule).
inline constexpr std::string_view prefix = front_end_route_prefix;
inline constexpr std::string_view call_path = "/_kythira/s3/fe/v1/call";
/// The first byte of every call and answer. 2 since answers stream (task
/// 17b): an answer says how its body follows.
inline constexpr std::uint8_t format = 2;
/// A 503 with this body: the call did not run, so another front end may
/// take it.
inline constexpr std::string_view not_executed_body = "not executed\n";
/// The most body bytes one data frame carries.
inline constexpr std::size_t max_frame_bytes = std::size_t{1} << 20U;
/// The most bytes read from a socket at a time on either side of the hop,
/// and so about what a call in flight holds of its body.
inline constexpr std::size_t piece_bytes = std::size_t{256} * 1024;
/// The largest answer body that is not streamed (an error or XML
/// document); a larger one is not an answer.
inline constexpr std::uint64_t max_whole_answer_bytes = std::uint64_t{16} << 20U;

inline constexpr char data_frame = 'D';
inline constexpr char end_frame = 'E';

}  // namespace front_end_api

/// The raw body through `reader`: only bytes the signature vouches for
/// come out, and a bad chunk signature or payload hash is the body's error.
[[nodiscard]] inline auto signed_body(std::shared_ptr<payload_reader> reader, body_source raw)
    -> body_source {
    auto done = std::make_shared<bool>(false);
    return [reader, done, raw = std::move(raw)](std::string& out) -> aws_rest_xml::result<bool> {
        if (*done) {
            return false;
        }
        std::string chunk;
        bool more = false;
        if (raw) {
            auto r = raw(chunk);
            if (!r) {
                return r.error();
            }
            more = *r;
        }
        if (auto e = reader->feed(chunk, out)) {
            return *e;
        }
        if (!more) {
            *done = true;
            if (auto e = reader->finish()) {
                return *e;
            }
        }
        return more;
    };
}

enum class call_kind : std::uint8_t {
    /// SigV4 verified at the gateway; the front end skips authentication.
    authenticated,
    /// A preflight, a website request or a browser POST upload: served as
    /// a co-located node serves it.
    unauthenticated,
};

/// What a gateway hands a front end.
struct authenticated_call {
    call_kind kind = call_kind::authenticated;
    std::string request_id;
    std::string method;
    std::string host;
    std::string target;
    header_list headers;
    std::string source_ip;
    bool secure_transport = true;
    /// How the request was signed; anonymous when it was not.
    auth_kind auth = auth_kind::anonymous;
    std::optional<aws_auth::principal_context> who;
    std::optional<std::int64_t> signature_age_ms;

    /// What authentication established, as the access check reads it.
    [[nodiscard]] auto authentication() const -> authenticated {
        authenticated a;
        a.kind = auth;
        a.who = who;
        a.signature_age_ms = signature_age_ms;
        return a;
    }
};

namespace call_detail {

inline void put_pairs(detail::writer& w, const header_list& v) {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& [k, x] : v) {
        w.str(k).str(x);
    }
}

[[nodiscard]] inline auto get_pairs(detail::reader& r) -> header_list {
    const auto n = r.u32();
    header_list out;
    for (std::uint32_t i = 0; i < n; ++i) {
        auto k = r.str();
        out.emplace_back(std::move(k), r.str());
    }
    return out;
}

inline void put_strs(detail::writer& w, const std::vector<std::string>& v) {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& x : v) {
        w.str(x);
    }
}

[[nodiscard]] inline auto get_strs(detail::reader& r) -> std::vector<std::string> {
    const auto n = r.u32();
    std::vector<std::string> out;
    for (std::uint32_t i = 0; i < n; ++i) {
        out.push_back(r.str());
    }
    return out;
}

inline void put_time(detail::writer& w,
                     const std::optional<std::chrono::system_clock::time_point>& t) {
    w.boolean(t.has_value());
    if (t) {
        w.u64(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(t->time_since_epoch()).count()));
    }
}

[[nodiscard]] inline auto get_time(detail::reader& r)
    -> std::optional<std::chrono::system_clock::time_point> {
    if (!r.boolean()) {
        return std::nullopt;
    }
    return std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(
            std::chrono::nanoseconds(static_cast<std::int64_t>(r.u64()))));
}

inline void put_principal(detail::writer& w, const aws_auth::principal_context& p) {
    w.u8(static_cast<std::uint8_t>(p.type));
    w.str(p.account).str(p.arn).str(p.userid).str(p.username).str(p.access_key_id);
    w.str(p.role_arn).str(p.role_name).str(p.session_name).str(p.user_arn);
    put_pairs(w, p.tags);
    put_time(w, p.token_issue_time);
    put_time(w, p.expires);
    w.str(p.source_identity);
    put_strs(w, p.session_policies);
    put_strs(w, p.transitive_tag_keys);
    w.boolean(p.session_token);
}

[[nodiscard]] inline auto get_principal(detail::reader& r) -> aws_auth::principal_context {
    aws_auth::principal_context p;
    const auto type = r.u8();
    if (type > static_cast<std::uint8_t>(aws_auth::principal_type::federated_user)) {
        throw index_format_error("s3 call: unknown principal type");
    }
    p.type = static_cast<aws_auth::principal_type>(type);
    p.account = r.str();
    p.arn = r.str();
    p.userid = r.str();
    p.username = r.str();
    p.access_key_id = r.str();
    p.role_arn = r.str();
    p.role_name = r.str();
    p.session_name = r.str();
    p.user_arn = r.str();
    p.tags = get_pairs(r);
    p.token_issue_time = get_time(r);
    p.expires = get_time(r);
    p.source_identity = r.str();
    p.session_policies = get_strs(r);
    p.transitive_tag_keys = get_strs(r);
    p.session_token = r.boolean();
    return p;
}

[[nodiscard]] inline auto encode_header(const authenticated_call& c) -> std::string {
    detail::writer w;
    w.u8(static_cast<std::uint8_t>(c.kind)).str(c.request_id);
    w.str(c.method).str(c.host).str(c.target);
    put_pairs(w, c.headers);
    w.str(c.source_ip).boolean(c.secure_transport);
    w.u8(static_cast<std::uint8_t>(c.auth));
    w.boolean(c.who.has_value());
    if (c.who) {
        put_principal(w, *c.who);
    }
    w.boolean(c.signature_age_ms.has_value());
    if (c.signature_age_ms) {
        w.u64(static_cast<std::uint64_t>(*c.signature_age_ms));
    }
    return w.take();
}

[[nodiscard]] inline auto decode_header(std::string_view bytes) -> authenticated_call {
    detail::reader r(bytes);
    authenticated_call c;
    const auto kind = r.u8();
    if (kind > static_cast<std::uint8_t>(call_kind::unauthenticated)) {
        throw index_format_error("s3 call: unknown call kind");
    }
    c.kind = static_cast<call_kind>(kind);
    c.request_id = r.str();
    c.method = r.str();
    c.host = r.str();
    c.target = r.str();
    c.headers = get_pairs(r);
    c.source_ip = r.str();
    c.secure_transport = r.boolean();
    const auto auth = r.u8();
    if (auth > static_cast<std::uint8_t>(auth_kind::post)) {
        throw index_format_error("s3 call: unknown authentication kind");
    }
    c.auth = static_cast<auth_kind>(auth);
    if (r.boolean()) {
        c.who = get_principal(r);
    }
    if (r.boolean()) {
        c.signature_age_ms = static_cast<std::int64_t>(r.u64());
    }
    r.done("call");
    if (c.kind == call_kind::authenticated && (c.auth == auth_kind::anonymous) != !c.who) {
        throw index_format_error("s3 call: a signed call names a principal, an anonymous one none");
    }
    return c;
}

}  // namespace call_detail

/// The request body of a call whose body is `body` and whose trailers are
/// `trailers`.
[[nodiscard]] inline auto encode_call(const authenticated_call& c, std::string_view body,
                                      const header_list& trailers = {}) -> std::string {
    detail::writer w;
    w.u8(front_end_api::format).str(call_detail::encode_header(c));
    while (!body.empty()) {
        const auto n = std::min(body.size(), front_end_api::max_frame_bytes);
        w.u8(static_cast<std::uint8_t>(front_end_api::data_frame)).str(body.substr(0, n));
        body.remove_prefix(n);
    }
    w.u8(static_cast<std::uint8_t>(front_end_api::end_frame));
    call_detail::put_pairs(w, trailers);
    return w.take();
}

/// Reads a call off the bytes a front end receives, pulling from `raw` as
/// it needs them: first the call (`open`), then its body (`body`), whose
/// trailers are there once the body has reported its end.
class call_reader {
public:
    explicit call_reader(body_source raw) : _raw(std::move(raw)) {}

    /// The call, or why the bytes are not one.
    auto open() -> aws_rest_xml::result<authenticated_call> {
        try {
            if (static_cast<std::uint8_t>(take(1)[0]) != front_end_api::format) {
                return malformed("unknown call format");
            }
            return call_detail::decode_header(take_str());
        } catch (const std::exception& e) {
            return malformed(e.what());
        }
    }

    /// The body's bytes; an error unless it ends with its end frame.
    [[nodiscard]] auto body() -> body_source {
        return [this](std::string& out) -> aws_rest_xml::result<bool> {
            if (_ended) {
                return false;
            }
            try {
                const auto tag = take(1)[0];
                if (tag == front_end_api::data_frame) {
                    out.append(take_str());
                    return true;
                }
                if (tag == front_end_api::end_frame) {
                    const auto n = take_u32();
                    for (std::uint32_t i = 0; i < n; ++i) {
                        auto k = take_str();
                        _trailers.emplace_back(std::move(k), take_str());
                    }
                    if (!at_end()) {
                        return malformed("bytes after the end of the body");
                    }
                    _ended = true;
                    return false;
                }
                return malformed("unknown body frame");
            } catch (const index_format_error&) {
                return incomplete();
            }
        };
    }

    [[nodiscard]] auto trailers() const -> const header_list& { return _trailers; }
    [[nodiscard]] auto ended() const noexcept -> bool { return _ended; }

private:
    [[nodiscard]] static auto malformed(std::string_view why) -> aws_rest_xml::error {
        return aws_rest_xml::errors::make(400, "InvalidRequest",
                                          "malformed internal call: " + std::string(why));
    }
    [[nodiscard]] static auto incomplete() -> aws_rest_xml::error {
        return aws_rest_xml::errors::make(
            400, "IncompleteBody",
            "The request body ended before the gateway finished sending it.");
    }

    /// Pulls until `n` bytes are buffered; throws when the source ends
    /// first or fails.
    void need(std::size_t n) {
        while (_buf.size() - _at < n) {
            if (_drained) {
                throw index_format_error("s3 call: truncated");
            }
            if (_at > 0) {
                _buf.erase(0, _at);
                _at = 0;
            }
            if (!_raw) {
                _drained = true;
                continue;
            }
            auto more = _raw(_buf);
            if (!more) {
                throw index_format_error("s3 call: " + more.error().message);
            }
            _drained = !*more;
        }
    }
    auto take(std::size_t n) -> std::string_view {
        need(n);
        const std::string_view out(_buf.data() + _at, n);
        _at += n;
        return out;
    }
    auto take_u32() -> std::uint32_t {
        const auto b = take(4);
        std::uint32_t v = 0;
        for (const char c : b) {
            v = (v << 8U) | static_cast<std::uint8_t>(c);
        }
        return v;
    }
    auto take_str() -> std::string {
        const auto n = take_u32();
        return std::string(take(n));
    }
    auto at_end() -> bool {
        while (_buf.size() == _at && !_drained) {
            if (!_raw) {
                _drained = true;
                break;
            }
            auto more = _raw(_buf);
            if (!more) {
                return false;
            }
            _drained = !*more;
        }
        return _buf.size() == _at;
    }

    body_source _raw;
    std::string _buf;
    std::size_t _at = 0;
    bool _drained = false;
    bool _ended = false;
    header_list _trailers;
};

/// Writes bytes onward; false once they cannot go.
using byte_writer = std::function<bool(std::string_view)>;

/// The start of an answer: the client's status and headers, and how many
/// body bytes follow (`stream_length` for a streamed response).
[[nodiscard]] inline auto encode_answer_head(const s3_response& r) -> std::string {
    detail::writer w;
    w.u8(front_end_api::format).u16(static_cast<std::uint16_t>(r.status));
    call_detail::put_pairs(w, r.headers);
    const bool streamed = static_cast<bool>(r.stream);
    w.boolean(streamed).u64(streamed ? r.stream_length : r.body.size());
    return w.take();
}

/// Writes `r` as an answer through `out`, streaming an object body as it
/// is read. False when `out` refused bytes or the object read failed
/// after the head went out: the answer is then cut short.
[[nodiscard]] inline auto write_answer(s3_response r, const byte_writer& out) -> bool {
    if (!out(encode_answer_head(r))) {
        return false;
    }
    if (!r.stream) {
        return r.body.empty() || out(r.body);
    }
    std::uint64_t sent = 0;
    bool refused = false;
    const auto err = r.stream([&](std::span<const std::byte> b) {
        sent += b.size();
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        refused = !out(std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
        return !refused;
    });
    return !err && !refused && sent == r.stream_length;
}

/// The answer to a call with its body whole (tests, and small answers).
/// Throws when an object read fails midway.
[[nodiscard]] inline auto encode_answer(s3_response r) -> std::string {
    std::string out;
    if (!write_answer(std::move(r), [&out](std::string_view b) {
            out.append(b);
            return true;
        })) {
        // After its headers an object read can only be cut short; the
        // gateway sees no answer and the client a failed request.
        throw std::runtime_error("object read failed midway");
    }
    return out;
}

/// What an answer's head says.
struct answer_head {
    unsigned status = 0;
    header_list headers;
    bool streamed = false;
    std::uint64_t length = 0;
};

/// The head at the start of `bytes`, and where the body starts; nullopt
/// while `bytes` holds less than a whole head. Throws
/// `std::invalid_argument` when it is not an answer at all.
[[nodiscard]] inline auto parse_answer_head(std::string_view bytes)
    -> std::optional<std::pair<answer_head, std::size_t>> {
    if (bytes.empty()) {
        return std::nullopt;
    }
    if (static_cast<std::uint8_t>(bytes.front()) != front_end_api::format) {
        throw std::invalid_argument("s3 answer: unknown format");
    }
    try {
        detail::reader r(bytes);
        (void)r.u8();
        answer_head h;
        h.status = r.u16();
        h.headers = call_detail::get_pairs(r);
        h.streamed = r.boolean();
        h.length = r.u64();
        return std::pair{std::move(h), r.position()};
    } catch (const index_format_error&) {
        return std::nullopt;  // truncated: more bytes may complete it
    }
}

/// The response a whole answer holds; nullopt when it is not one.
[[nodiscard]] inline auto decode_answer(std::string_view bytes) -> std::optional<s3_response> {
    try {
        auto parsed = parse_answer_head(bytes);
        if (!parsed) {
            return std::nullopt;
        }
        auto& [h, at] = *parsed;
        if (bytes.size() - at != h.length) {
            return std::nullopt;
        }
        s3_response out;
        out.status = h.status;
        out.headers = std::move(h.headers);
        out.body = std::string(bytes.substr(at));
        return out;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

/// Runs a call a front end received: `execute` is the front end
/// (`s3_service::execute`).
using call_executor = std::function<s3_response(const authenticated_call&, body_source,
                                                std::function<header_list()>)>;

/// Where a front end writes its answer to a call: the internal route's
/// status first, then the answer's bytes as they are produced.
struct answer_writer {
    std::function<bool(unsigned status)> start;
    byte_writer write;
};

/// Reads a call from `raw` as it arrives, runs it, and streams its answer
/// to `out`. A call that cannot be read is the route's 400. False when
/// the answer could not be written whole: the caller cuts the connection
/// rather than end it.
///
/// A call answered before its body was read (refused by a check on its
/// headers, say) has the rest of its body read and dropped before the
/// answer goes: the gateway sends the whole body before it reads the
/// answer, so a front end that answered and closed would cut its write,
/// and the client would get the gateway's 500 in place of this answer.
[[nodiscard]] inline auto serve_call(body_source raw, const call_executor& execute,
                                     const answer_writer& out) -> bool {
    auto reader = std::make_shared<call_reader>(std::move(raw));
    auto call = reader->open();
    if (!call) {
        return out.start(400) && out.write(call.error().message + "\n");
    }
    auto body = reader->body();
    auto answer = execute(
        *call, [reader, body](std::string& o) { return body(o); },
        [reader] { return reader->trailers(); });
    std::string dropped;
    while (!reader->ended()) {
        dropped.clear();
        const auto more = body(dropped);
        if (!more || !*more) {
            break;  // cut or malformed: the gateway gets what it can read
        }
    }
    return out.start(200) && write_answer(std::move(answer), out.write);
}

/// `serve_call` with the route's answer collected whole.
[[nodiscard]] inline auto serve_call(body_source raw, const call_executor& execute)
    -> std::pair<unsigned, std::string> {
    std::pair<unsigned, std::string> out{0, {}};
    const bool whole = serve_call(std::move(raw), execute,
                                  {[&out](unsigned status) {
                                       out.first = status;
                                       return true;
                                   },
                                   [&out](std::string_view b) {
                                       out.second.append(b);
                                       return true;
                                   }});
    if (!whole) {
        throw std::runtime_error("object read failed midway");
    }
    return out;
}

// ---------------------------------------------------------------------------
// Which front end
// ---------------------------------------------------------------------------

/// A front end a gateway reaches: its node id and internal listener.
struct front_end_endpoint {
    std::string id;
    std::string url;
};

namespace call_detail {

/// FNV-1a then a 64-bit finalizer: the same on every node and build, which
/// `std::hash` is not.
[[nodiscard]] inline auto stable_hash(std::string_view a, std::string_view b) -> std::uint64_t {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    const auto mix = [&h](std::string_view s) {
        for (const char c : s) {
            h ^= static_cast<std::uint8_t>(c);
            h *= 0x100000001b3ULL;
        }
    };
    mix(a);
    mix(std::string_view("\n", 1));
    mix(b);
    h ^= h >> 33U;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33U;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33U;
    return h;
}

}  // namespace call_detail

/// What a request's rate counts against, and so where it is routed: its
/// bucket and the rate prefix of its key (or of a listing's `prefix`).
[[nodiscard]] inline auto affinity_key(std::string_view bucket, std::string_view key_or_prefix)
    -> std::string {
    std::string out(bucket);
    out.push_back('/');
    out.append(rate_prefix(key_or_prefix));
    return out;
}

/// The front ends in the order a request with `key` tries them:
/// rendezvous hashing, so adding or removing one moves only the prefixes
/// it gains or held.
[[nodiscard]] inline auto affinity_order(std::string_view key,
                                         const std::vector<front_end_endpoint>& endpoints)
    -> std::vector<std::size_t> {
    std::vector<std::pair<std::uint64_t, std::size_t>> scored;
    scored.reserve(endpoints.size());
    for (std::size_t i = 0; i < endpoints.size(); ++i) {
        scored.emplace_back(call_detail::stable_hash(key, endpoints[i].id), i);
    }
    std::sort(scored.begin(), scored.end(), [&](const auto& x, const auto& y) {
        return x.first != y.first ? x.first > y.first
                                  : endpoints[x.second].id < endpoints[y.second].id;
    });
    std::vector<std::size_t> out;
    out.reserve(scored.size());
    for (const auto& [score, i] : scored) {
        out.push_back(i);
    }
    return out;
}

/// A call open to one front end, which asked for its bytes: the sending
/// side of the wire (s3_node.hpp's is the mutual-TLS client's streamed
/// request). Each step fails for good once one has.
class call_channel {
public:
    call_channel() = default;
    call_channel(const call_channel&) = delete;
    auto operator=(const call_channel&) -> call_channel& = delete;
    call_channel(call_channel&&) = delete;
    auto operator=(call_channel&&) -> call_channel& = delete;
    /// Without `finish`, cuts the connection: the front end sees the call
    /// end before its end frame.
    virtual ~call_channel() = default;

    /// Sends the next bytes of the call. False when they did not go.
    virtual auto write(std::string_view bytes) -> bool = 0;
    /// Ends the call and waits for the internal route's status; nothing
    /// when no answer came.
    virtual auto finish() -> std::optional<unsigned> = 0;
    /// Appends at most `max` more bytes of the route's answer to `out`:
    /// true while it appended bytes or more may follow, false at the end,
    /// nothing when the answer was cut short.
    virtual auto read(std::string& out, std::size_t max) -> std::optional<bool> = 0;
};

/// What opening a call to a front end gave: a channel when the front end
/// asked for the call's bytes; the route's status and body when it
/// answered before asking (the call cannot have run); neither when it was
/// not reached (nothing was written).
struct call_opening {
    std::unique_ptr<call_channel> channel;
    std::optional<std::pair<unsigned, std::string>> early;
};

/// Opens a call to the front end at `url`.
using call_open = std::function<call_opening(const std::string& url)>;

/// Logs a failed attempt: (front end id, what happened).
using call_log = std::function<void(const std::string&, const std::string&)>;

struct front_end_link_stats {
    std::atomic<std::uint64_t> local{0};
    std::atomic<std::uint64_t> forwarded{0};
    std::atomic<std::uint64_t> failovers{0};
    std::atomic<std::uint64_t> unanswered{0};
    /// Calls cut because their body failed at the gateway midway.
    std::atomic<std::uint64_t> body_failures{0};
};

/// A gateway's way to its front ends.
class front_end_link {
public:
    /// The front end in this process, for an endpoint whose id is this
    /// node's: no hop (Requirement 14.7).
    using local_fn = call_executor;

    front_end_link(std::vector<front_end_endpoint> endpoints, call_open open,
                   std::string self_id = {}, local_fn local = {}, call_log log = {})
        : _endpoints(std::move(endpoints)),
          _open(std::move(open)),
          _self(std::move(self_id)),
          _local(std::move(local)),
          _log(std::move(log)) {
        if (_endpoints.empty()) {
            throw std::invalid_argument("s3 front-end link: needs at least one front end");
        }
        const bool all_local = std::all_of(_endpoints.begin(), _endpoints.end(),
                                           [&](const auto& e) { return is_local(e); });
        if (!_open && !all_local) {
            throw std::invalid_argument("s3 front-end link: needs a sender for remote front ends");
        }
    }

    /// Hands `c` to the front end `affinity` picks, failing over while the
    /// call cannot have run, and streams `body` to it as it is read (its
    /// trailers once it has ended). A body that fails midway is answered
    /// with its own error and the call is cut, so the front end commits
    /// none of it. The answer's body streams back as the front end sends
    /// it.
    auto call(const authenticated_call& c, body_source body,
              const std::function<header_list()>& trailers, std::string_view affinity)
        -> s3_response {
        const bool head = c.method == "HEAD";
        bool first = true;
        for (const auto at : affinity_order(affinity, _endpoints)) {
            const auto& e = _endpoints[at];
            if (!first) {
                ++_stats.failovers;
            }
            first = false;
            if (is_local(e)) {
                ++_stats.local;
                return _local(c, std::move(body), trailers);
            }
            ++_stats.forwarded;
            auto opened = _open(e.url);
            if (opened.early) {
                const auto& [status, answer] = *opened.early;
                if (status == 503 && answer == front_end_api::not_executed_body) {
                    log(e.id, "did not run the call");
                    continue;
                }
                // The route refused the call (a gateway without its layer
                // identity): the client's request did not fail, the
                // cluster's set-up did.
                ++_stats.unanswered;
                log(e.id, "refused the call with " + std::to_string(status) + ": " + answer);
                return error_response(unanswered(), c.request_id, head);
            }
            if (!opened.channel) {
                log(e.id, "not reached");
                continue;
            }
            // From here the front end may run the call: no other takes it.
            return send(e, std::shared_ptr<call_channel>(std::move(opened.channel)), c, body,
                        trailers);
        }
        return error_response(service_unavailable(), c.request_id, head);
    }

    [[nodiscard]] auto endpoints() const noexcept -> const std::vector<front_end_endpoint>& {
        return _endpoints;
    }
    [[nodiscard]] auto stats() const noexcept -> const front_end_link_stats& { return _stats; }

private:
    [[nodiscard]] static auto unanswered() -> aws_rest_xml::error {
        return aws_rest_xml::errors::make(500, "InternalError",
                                          "We encountered an internal error. Please try again.");
    }

    [[nodiscard]] auto is_local(const front_end_endpoint& e) const -> bool {
        return _local && !_self.empty() && e.id == _self;
    }

    void log(const std::string& id, const std::string& what) const {
        if (_log) {
            _log(id, what);
        }
    }

    /// Writes the call and its body to `ch`, then reads the answer.
    auto send(const front_end_endpoint& e, const std::shared_ptr<call_channel>& ch,
              const authenticated_call& c, const body_source& body,
              const std::function<header_list()>& trailers) -> s3_response {
        const bool head = c.method == "HEAD";
        const auto lost = [&](const std::string& what) {
            ++_stats.unanswered;
            log(e.id, what);
            return error_response(unanswered(), c.request_id, head);
        };
        detail::writer w;
        w.u8(front_end_api::format).str(call_detail::encode_header(c));
        if (!ch->write(w.take())) {
            return lost("lost while the call was sent");
        }
        std::string piece;
        for (bool more = static_cast<bool>(body); more;) {
            piece.clear();
            auto r = body(piece);
            if (!r) {
                // The body failed its signature, hash or size here: the
                // call is cut before its end frame, so nothing commits.
                ++_stats.body_failures;
                return error_response(r.error(), c.request_id, head);
            }
            more = *r;
            for (std::string_view rest = piece; !rest.empty();) {
                const auto n = std::min(rest.size(), front_end_api::max_frame_bytes);
                detail::writer f;
                f.u8(static_cast<std::uint8_t>(front_end_api::data_frame))
                    .u32(static_cast<std::uint32_t>(n));
                if (!ch->write(f.take()) || !ch->write(rest.substr(0, n))) {
                    return lost("lost while the body was sent");
                }
                rest.remove_prefix(n);
            }
        }
        detail::writer end;
        end.u8(static_cast<std::uint8_t>(front_end_api::end_frame));
        call_detail::put_pairs(end, trailers ? trailers() : header_list{});
        if (!ch->write(end.take())) {
            return lost("lost while the body was sent");
        }
        const auto status = ch->finish();
        if (!status) {
            // It may have run: answering is safe, running it twice is not.
            return lost("no answer after the call was sent");
        }
        std::string buf;
        if (*status != 200) {
            (void)read_up_to(*ch, buf, 4096);
            return lost("refused the call with " + std::to_string(*status) + ": " + buf);
        }
        std::optional<std::pair<answer_head, std::size_t>> parsed;
        try {
            while (!(parsed = parse_answer_head(buf))) {
                if (buf.size() > front_end_api::max_whole_answer_bytes) {
                    return lost("answered with a head too large to be an answer");
                }
                const auto r = ch->read(buf, front_end_api::piece_bytes);
                if (!r) {
                    return lost("answer cut short");
                }
                if (!*r && !parse_answer_head(buf)) {
                    return lost("answered with something that is not a call answer");
                }
            }
        } catch (const std::invalid_argument&) {
            return lost("answered with something that is not a call answer");
        }
        auto& [h, at] = *parsed;
        s3_response out;
        out.status = h.status;
        out.headers = std::move(h.headers);
        std::string rest = buf.substr(at);
        if (!h.streamed) {
            if (h.length > front_end_api::max_whole_answer_bytes) {
                return lost("answered with a document too large to hold");
            }
            if (!read_up_to(*ch, rest, static_cast<std::size_t>(h.length) + 1) ||
                rest.size() != h.length) {
                return lost("answer cut short");
            }
            out.body = std::move(rest);
            return out;
        }
        out.stream_length = h.length;
        out.stream = [ch, rest = std::move(rest), length = h.length](
                         const body_sink& sink) mutable -> std::optional<aws_rest_xml::error> {
            const auto cut = [] {
                return aws_rest_xml::errors::make(500, "InternalError",
                                                  "The object read failed midway.");
            };
            std::uint64_t sent = 0;
            std::string piece = std::move(rest);
            for (;;) {
                if (sent + piece.size() > length) {
                    return cut();
                }
                if (!piece.empty()) {
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
                    if (!sink({reinterpret_cast<const std::byte*>(piece.data()), piece.size()})) {
                        return cut();  // the client is gone
                    }
                    sent += piece.size();
                }
                piece.clear();
                const auto r = ch->read(piece, front_end_api::piece_bytes);
                if (!r) {
                    return cut();
                }
                if (!*r && piece.empty()) {
                    return sent == length ? std::nullopt
                                          : std::optional<aws_rest_xml::error>(cut());
                }
            }
        };
        return out;
    }

    /// Reads the rest of `ch`'s answer into `out`, at most `limit` bytes in
    /// all; false when it was cut short.
    static auto read_up_to(call_channel& ch, std::string& out, std::size_t limit) -> bool {
        while (out.size() < limit) {
            const auto r = ch.read(out, std::min(front_end_api::piece_bytes, limit - out.size()));
            if (!r) {
                return false;
            }
            if (!*r) {
                return true;
            }
        }
        return true;
    }

    std::vector<front_end_endpoint> _endpoints;
    call_open _open;
    std::string _self;
    local_fn _local;
    call_log _log;
    front_end_link_stats _stats;
};

}  // namespace kythira::s3
