// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file s3_gateway_test.cpp
/// @brief The gateway and the front end apart
///        (.kiro/specs/s3-compatible-storage/ task 17): the authenticated
///        call on the wire, gateways that verify signatures and bodies
///        as they stream them on and cut a call whose body fails (task
///        17b), prefix affinity keeping a prefix's rate bucket on one front
///        end, fail-over only while a call cannot have run, and the route
///        rule that lets only gateways hand calls over.

#define BOOST_TEST_MODULE s3_gateway_test
#include <boost/test/unit_test.hpp>

#include <kythira/s3/s3_authenticated_call.hpp>
#include <kythira/s3/s3_gateway.hpp>
#include <kythira/s3/s3_roles.hpp>
#include <kythira/s3/s3_service.hpp>

#include <raft/static_key_authorizer.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

BOOST_TEST_DONT_PRINT_LOG_VALUE(kythira::layers::role_set)

namespace {

namespace s3 = kythira::s3;
namespace sv4 = kythira::sigv4;
namespace az = kythira::aws_auth;
using kythira::chunk_read_result;
using kythira::chunk_read_status;
using kythira::chunk_sha;
using kythira::chunk_write_result;

/// Built at run time: test material, not a credential.
auto test_secret(int n) -> std::string {
    std::string out = "g";
    for (int i = 0; i < 20; ++i) {
        out.push_back(static_cast<char>('a' + ((n * 3 + i * 7) % 26)));
    }
    return out;
}

constexpr std::string_view k_owner = "111122223333";
constexpr std::string_view k_date = "20261128T120000Z";
const auto k_now = sv4::detail::parse_amz_date(k_date).value();
const sv4::credential_scope k_scope{"20261128", "us-east-1", "s3"};
constexpr std::string_view k_host = "s3.kythira.test";
constexpr std::string_view k_site = "site.kythira.test";

auto test_clock() -> std::chrono::system_clock::time_point {
    return std::chrono::system_clock::time_point(k_now);
}

auto keys() -> std::vector<az::static_key> {
    return {{"AKIDGATE", test_secret(1), std::string(k_owner), "owner", az::static_role::admin}};
}

struct memory_copy {
    std::mutex mu;
    std::map<chunk_sha, std::vector<std::byte>> chunks;

    auto write(const chunk_sha& sha, std::span<const std::byte> bytes) -> chunk_write_result {
        const std::lock_guard lock(mu);
        return chunks.emplace(sha, std::vector<std::byte>(bytes.begin(), bytes.end())).second
                   ? chunk_write_result::created
                   : chunk_write_result::present;
    }
    auto read(const chunk_sha& sha) -> chunk_read_result {
        const std::lock_guard lock(mu);
        auto it = chunks.find(sha);
        if (it == chunks.end()) {
            return {chunk_read_status::missing, {}};
        }
        return {chunk_read_status::found, it->second};
    }
};

using service = s3::s3_service<s3::local_metadata, az::static_key_authorizer>;

/// One front end: the pipeline over the shared index and blobs, with its
/// own rate buckets.
struct front_end {
    az::static_key_authorizer auth{keys(), "aws", test_clock};
    std::unique_ptr<service> svc;
    int calls = 0;

    front_end(s3::local_metadata& meta, s3::data_path& data, std::uint32_t put_rate) {
        auth.register_service(s3::s3_static_roles());
        s3::service_options o;
        o.addressing.domains = {std::string(k_host)};
        o.website_domains = {std::string(k_site)};
        o.clock = test_clock;
        o.profile.prefix_put_rate = put_rate;
        svc = std::make_unique<service>(meta, data, auth, std::move(o));
    }

    /// The front end's internal route, as the node serves it.
    auto route(std::string body) -> std::pair<unsigned, std::string> {
        ++calls;
        return s3::serve_call(s3::memory_body(std::move(body)),
                              [this](const s3::authenticated_call& c, s3::body_source b,
                                     std::function<s3::header_list()> t) {
                                  return svc->execute(c, std::move(b), std::move(t));
                              });
    }
};

/// What the transport does to a call sent to one front end.
enum class fault : std::uint8_t {
    none,
    unreachable,
    not_executed,
    lost_after_send,
    refused,
    lost_mid_body,    ///< the connection drops partway through the body
    lost_mid_answer,  ///< the answer stops partway through its body
};

/// A call in flight to one front end over a pipe: the front end runs on
/// its own thread and takes the call's bytes as the gateway writes them,
/// as it does across the internal listener, so a call cut midway reaches
/// it as a body that ends early.
class piped_channel final : public s3::call_channel {
public:
    /// Every byte any channel was given, for checks that a body moves on
    /// before the gateway reads the next of it.
    static inline std::atomic<std::uint64_t> piped_bytes{0};

    piped_channel(front_end& fe, fault f) : _fault(f) {
        ++fe.calls;
        _runner = std::thread([this, &fe] {
            auto answer = s3::serve_call(
                [this](std::string& out) -> kythira::aws_rest_xml::result<bool> {
                    std::unique_lock lock(_mu);
                    _cv.wait(lock, [&] { return !_in.empty() || _closed || _cut; });
                    if (!_in.empty()) {
                        out.append(_in);
                        _in.clear();
                        return true;
                    }
                    if (_cut) {
                        return kythira::aws_rest_xml::errors::make(400, "Cut", "connection lost");
                    }
                    return false;
                },
                [&fe](const s3::authenticated_call& c, s3::body_source b,
                      std::function<s3::header_list()> t) {
                    return fe.svc->execute(c, std::move(b), std::move(t));
                });
            const std::lock_guard lock(_mu);
            _answer = std::move(answer);
            _answered = true;
            _cv.notify_all();
        });
    }
    piped_channel(const piped_channel&) = delete;
    auto operator=(const piped_channel&) -> piped_channel& = delete;
    piped_channel(piped_channel&&) = delete;
    auto operator=(piped_channel&&) -> piped_channel& = delete;
    ~piped_channel() override {
        {
            const std::lock_guard lock(_mu);
            if (!_closed) {
                _cut = true;
            }
            _cv.notify_all();
        }
        _runner.join();
    }

    auto write(std::string_view bytes) -> bool override {
        const std::lock_guard lock(_mu);
        _written += bytes.size();
        piped_bytes += bytes.size();
        if (_fault == fault::lost_mid_body && _written > 20000) {
            _cut = true;
            _cv.notify_all();
            return false;
        }
        _in.append(bytes);
        _cv.notify_all();
        return true;
    }

    auto finish() -> std::optional<unsigned> override {
        std::unique_lock lock(_mu);
        _closed = true;
        _cv.notify_all();
        _cv.wait(lock, [&] { return _answered; });
        if (_fault == fault::lost_after_send) {
            return std::nullopt;  // it ran; the answer never came
        }
        if (_fault == fault::lost_mid_answer) {
            _answer.second.resize(_answer.second.size() / 2 + 20);
        }
        return _answer.first;
    }

    auto read(std::string& out, std::size_t max) -> std::optional<bool> override {
        const std::lock_guard lock(_mu);
        if (_at == _answer.second.size()) {
            if (_fault == fault::lost_mid_answer) {
                return std::nullopt;
            }
            return false;
        }
        const auto n = std::min(max, _answer.second.size() - _at);
        out.append(_answer.second, _at, n);
        _at += n;
        return true;
    }

    [[nodiscard]] auto written() const -> std::uint64_t {
        const std::lock_guard lock(_mu);
        return _written;
    }

private:
    fault _fault;
    mutable std::mutex _mu;
    std::condition_variable _cv;
    std::string _in;
    bool _closed = false;
    bool _cut = false;
    bool _answered = false;
    std::uint64_t _written = 0;
    std::pair<unsigned, std::string> _answer;
    std::size_t _at = 0;
    std::thread _runner;
};

struct answer {
    unsigned status = 0;
    s3::header_list headers;
    std::string body;

    [[nodiscard]] auto header(std::string_view name) const -> std::string {
        return s3::find_header(headers, name).value_or("");
    }
    [[nodiscard]] auto code() const -> std::string {
        const auto a = body.find("<Code>");
        return a == std::string::npos ? std::string{}
                                      : body.substr(a + 6, body.find("</Code>") - a - 6);
    }
};

/// Three front ends behind one or more gateways, over one index and one
/// blob copy.
struct cluster {
    s3::local_metadata meta;
    memory_copy blob;
    std::vector<s3::chunk_copy> copies;
    std::vector<std::string> replicas{"m1"};
    std::unique_ptr<s3::data_path> data;
    std::map<std::string, std::unique_ptr<front_end>> fronts;
    std::map<std::string, fault> faults;
    std::vector<s3::front_end_endpoint> endpoints;
    std::vector<std::string> sent_to;
    az::static_key_authorizer gate_auth{keys(), "aws", test_clock};
    std::unique_ptr<s3::front_end_link> link;
    std::unique_ptr<s3::s3_gateway<az::static_key_authorizer>> gateway;

    explicit cluster(std::uint32_t put_rate = 3500) {
        gate_auth.register_service(s3::s3_static_roles());
        copies.emplace_back("m1", blob);
        s3::data_path_options dp;
        dp.parallel_writes = false;
        data = std::make_unique<s3::data_path>(
            [this](const chunk_sha& sha) { return s3::place(s3::placement_map{}, sha, replicas); },
            s3::resolver_for(copies), dp);
        for (const auto* id : {"fe1", "fe2", "fe3"}) {
            fronts.emplace(id, std::make_unique<front_end>(meta, *data, put_rate));
            endpoints.push_back({id, std::string("https://") + id + ":9100"});
        }
        link = make_link({}, {});
        gateway = make_gateway(*link);
    }

    auto make_link(std::string self, s3::front_end_link::local_fn local)
        -> std::unique_ptr<s3::front_end_link> {
        return std::make_unique<s3::front_end_link>(
            endpoints,
            [this](const std::string& url) -> s3::call_opening {
                const auto id = url.substr(8, 3);
                sent_to.push_back(id);
                const auto f = faults[id];
                switch (f) {
                    case fault::unreachable:
                        return {};
                    case fault::not_executed:
                        return {nullptr,
                                std::pair<unsigned, std::string>(
                                    503, std::string(s3::front_end_api::not_executed_body))};
                    case fault::refused:
                        return {nullptr,
                                std::pair<unsigned, std::string>(403, "no gateway role\n")};
                    default:
                        break;
                }
                return {std::make_unique<piped_channel>(*fronts.at(id), f), std::nullopt};
            },
            std::move(self), std::move(local));
    }

    auto make_gateway(s3::front_end_link& l)
        -> std::unique_ptr<s3::s3_gateway<az::static_key_authorizer>> {
        s3::gateway_options o;
        o.addressing.domains = {std::string(k_host)};
        o.website_domains = {std::string(k_site)};
        o.clock = test_clock;
        o.max_body_bytes = 1 << 20;
        return std::make_unique<s3::s3_gateway<az::static_key_authorizer>>(gate_auth, o, l);
    }

    /// The front end a request against `bucket`/`key` goes to first.
    [[nodiscard]] auto home(std::string_view bucket, std::string_view key) const -> std::string {
        return endpoints[s3::affinity_order(s3::affinity_key(bucket, key), endpoints).front()].id;
    }

    [[nodiscard]] auto total_calls() const -> int {
        int n = 0;
        for (const auto& [id, f] : fronts) {
            n += f->calls;
        }
        return n;
    }

    /// A signed request. `payload` is the x-amz-content-sha256 value (the
    /// body's hash when empty); `secret` signs it.
    static auto signed_request(std::string method, std::string target, std::string body,
                               s3::header_list extra = {}, std::string payload = {},
                               const std::string& secret = test_secret(1)) -> s3::http_request {
        s3::header_list headers{
            {"Host", std::string(k_host)},
            {"X-Amz-Date", std::string(k_date)},
            {"x-amz-content-sha256", payload.empty() ? sv4::detail::sha256_hex(body) : payload}};
        for (auto& h : extra) {
            headers.push_back(std::move(h));
        }
        std::vector<std::string> names;
        for (const auto& [k, v] : headers) {
            names.push_back(sv4::detail::lower(k));
        }
        std::ranges::sort(names);
        std::string signed_names;
        for (const auto& n : names) {
            signed_names += (signed_names.empty() ? "" : ";") + n;
        }
        const auto authz = [&](std::string_view sig) {
            return "AWS4-HMAC-SHA256 Credential=AKIDGATE/" + k_scope.text() +
                   ", SignedHeaders=" + signed_names + ", Signature=" + std::string(sig);
        };
        headers.emplace_back("Authorization", authz(std::string(64, '0')));
        const auto q = target.find('?');
        const sv4::request view{
            method, std::string_view(target).substr(0, q),
            q == std::string::npos ? std::string_view{} : std::string_view(target).substr(q + 1),
            headers, std::nullopt};
        const auto parsed = sv4::parse(view, s3::s3_rules(), k_now);
        BOOST_REQUIRE_MESSAGE(parsed.has_value(), parsed.error().message);
        headers.back().second =
            authz(sv4::compute_signature(*parsed, sv4::derive_signing_key(secret, k_scope)));
        s3::http_request in;
        in.method = std::move(method);
        in.host = std::string(k_host);
        in.target = std::move(target);
        in.headers = std::move(headers);
        in.body = s3::memory_body(std::move(body));
        in.source_ip = "192.0.2.7";
        return in;
    }

    static auto collect(s3::s3_response r) -> answer {
        answer a{r.status, r.headers, r.body};
        if (r.stream) {
            (void)r.stream([&](std::span<const std::byte> b) {
                a.body.append(reinterpret_cast<const char*>(b.data()), b.size());  // NOLINT
                return true;
            });
        }
        return a;
    }

    auto send(s3::http_request in) -> answer { return collect(gateway->serve(std::move(in))); }
    auto send(std::string method, std::string target, std::string body = {},
              s3::header_list extra = {}) -> answer {
        return send(signed_request(std::move(method), std::move(target), std::move(body),
                                   std::move(extra)));
    }
};

/// The aws-chunked signed body for `chunks`, chained on the request's
/// seed signature.
auto signed_chunks(const std::string& seed, const std::vector<std::string>& chunks) -> std::string {
    std::string prev = seed;
    std::string out;
    const auto key = sv4::derive_signing_key(test_secret(1), k_scope);
    const auto add = [&](std::string_view data) {
        const auto sts = "AWS4-HMAC-SHA256-PAYLOAD\n" + std::string(k_date) + "\n" +
                         k_scope.text() + "\n" + prev + "\n" + std::string(sv4::k_empty_sha256) +
                         "\n" + sv4::detail::sha256_hex(data);
        prev = sv4::detail::to_hex(sv4::detail::hmac_sha256(key, sts));
        std::array<char, 32> size{};
        (void)std::snprintf(size.data(), size.size(), "%zx", data.size());
        out += std::string(size.data()) + ";chunk-signature=" + prev + "\r\n" + std::string(data) +
               "\r\n";
    };
    for (const auto& c : chunks) {
        add(c);
    }
    add("");
    return out;
}

auto md5_b64(std::string_view data) -> std::string {
    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int len = 0;
    (void)EVP_Digest(data.data(), data.size(), md.data(), &len, EVP_md5(), nullptr);
    std::array<unsigned char, 64> out{};
    const auto n = EVP_EncodeBlock(out.data(), md.data(), static_cast<int>(len));
    return {reinterpret_cast<const char*>(out.data()), static_cast<std::size_t>(n)};  // NOLINT
}

/// The seed signature of a signed request (its Authorization header's).
auto seed_of(const s3::http_request& in) -> std::string {
    const auto authz = s3::find_header(in.headers, "Authorization").value_or("");
    return authz.substr(authz.find("Signature=") + 10);
}

}  // namespace

// ---------------------------------------------------------------------------
// The call on the wire
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(a_call_round_trips_with_its_principal_body_and_trailers) {
    s3::authenticated_call c;
    c.request_id = "0123456789ABCDEF";
    c.method = "PUT";
    c.host = "bkt.s3.kythira.test";
    c.target = "/k?x=1";
    c.headers = {{"Content-Type", "text/plain"}, {"x-amz-meta-a", "1"}};
    c.source_ip = "198.51.100.4";
    c.secure_transport = false;
    c.auth = s3::auth_kind::presigned;
    az::principal_context who;
    who.type = az::principal_type::assumed_role;
    who.account = std::string(k_owner);
    who.arn = "arn:aws:sts::111122223333:assumed-role/r/s";
    who.tags = {{"team", "blue"}};
    who.expires = test_clock() + std::chrono::hours(1);
    who.session_policies = {"{}"};
    who.session_token = true;
    c.who = who;
    c.signature_age_ms = 1234;
    const std::string body(3 * s3::front_end_api::max_frame_bytes + 17, 'x');
    const auto wire = s3::encode_call(c, body, {{"x-amz-checksum-crc32", "AAAAAA=="}});

    s3::call_reader r(s3::memory_body(wire));
    auto got = r.open();
    BOOST_TEST_REQUIRE(got.has_value());
    BOOST_TEST(got->request_id == c.request_id);
    BOOST_TEST(got->target == c.target);
    BOOST_TEST(got->headers == c.headers);
    BOOST_TEST(!got->secure_transport);
    BOOST_TEST(got->who->arn == who.arn);
    BOOST_TEST(got->who->tags == who.tags);
    BOOST_TEST((got->who->expires == who.expires));
    BOOST_TEST(got->who->session_token);
    BOOST_TEST(*got->signature_age_ms == 1234);
    const auto a = got->authentication();
    BOOST_TEST(a.auth_type() == "REST-QUERY-STRING");
    BOOST_TEST(a.who->account == k_owner);

    const auto read = s3::read_all(r.body(), body.size() + 1,
                                   kythira::aws_rest_xml::errors::make(400, "TooBig", ""));
    BOOST_TEST_REQUIRE(read.has_value());
    BOOST_TEST(*read == body);
    BOOST_TEST(r.ended());
    BOOST_TEST_REQUIRE(r.trailers().size() == 1U);
    BOOST_TEST(r.trailers()[0].second == "AAAAAA==");
}

BOOST_AUTO_TEST_CASE(a_cut_or_forged_call_is_refused) {
    s3::authenticated_call c;
    c.method = "PUT";
    c.target = "/b/k";
    c.auth = s3::auth_kind::header;
    c.who = az::principal_context{};
    const auto wire = s3::encode_call(c, "some body bytes");

    // Cut before the end frame: the body is incomplete, never short.
    s3::call_reader cut(s3::memory_body(wire.substr(0, wire.size() - 5)));
    BOOST_TEST_REQUIRE(cut.open().has_value());
    const auto e =
        s3::read_all(cut.body(), 1 << 20, kythira::aws_rest_xml::errors::make(400, "", ""));
    BOOST_TEST_REQUIRE(!e.has_value());
    BOOST_TEST(e.error().code == "IncompleteBody");

    // Another format, or a signed call naming nobody.
    BOOST_TEST(!s3::call_reader(s3::memory_body("\x01" + wire.substr(1))).open().has_value());
    c.who.reset();
    BOOST_TEST(!s3::call_reader(s3::memory_body(s3::encode_call(c, ""))).open().has_value());
    BOOST_TEST(s3::serve_call(s3::memory_body("junk"), {}).first == 400U);
}

BOOST_AUTO_TEST_CASE(a_call_answered_before_its_body_still_reads_the_body) {
    s3::authenticated_call c;
    c.method = "PUT";
    c.target = "/b/k";
    c.auth = s3::auth_kind::header;
    c.who = az::principal_context{};
    const std::string body(2 * s3::front_end_api::max_frame_bytes + 5, 'y');
    const auto wire = s3::encode_call(c, body);

    // The source counts what was pulled from it; the executor refuses the
    // call without reading a byte of its body.
    std::size_t pulled = 0;
    std::size_t at = 0;
    s3::body_source raw = [&](std::string& out) -> kythira::aws_rest_xml::result<bool> {
        const auto n = std::min<std::size_t>(4096, wire.size() - at);
        out.append(wire, at, n);
        at += n;
        pulled += n;
        return at < wire.size();
    };
    const s3::call_executor refuse = [](const s3::authenticated_call&, s3::body_source,
                                        const std::function<s3::header_list()>&) {
        s3::s3_response r;
        r.status = 400;
        r.body = "refused";
        return r;
    };
    const auto [status, answer] = s3::serve_call(std::move(raw), refuse);
    BOOST_TEST(status == 200U);
    BOOST_TEST(pulled == wire.size());
    const auto decoded = s3::decode_answer(answer);
    BOOST_TEST_REQUIRE(decoded.has_value());
    BOOST_TEST(decoded->status == 400U);
}

BOOST_AUTO_TEST_CASE(only_gateways_may_hand_calls_to_front_ends) {
    kythira::layers::route_guard guard({"s3", "c", s3::internal_route_rules(), {}, {}});
    const auto* rule = guard.rule_for(std::string(s3::front_end_api::call_path));
    BOOST_REQUIRE(rule != nullptr);
    BOOST_TEST(rule->allowed == (s3::role_set{s3::role::gateway}));
    // The gateway reaches nothing else.
    for (const auto* path : {"/_kythira/s3/metadata/v1/propose", "/_kythira/s3/group/v1/propose",
                             "/_kythira/chunks/v1/00"}) {
        const auto* other = guard.rule_for(path);
        BOOST_REQUIRE(other != nullptr);
        BOOST_TEST(!other->allowed.has(s3::role::gateway));
    }
}

BOOST_AUTO_TEST_CASE(a_stand_alone_gateway_needs_front_end_endpoints) {
    using s3::placement_rule;
    using s3::role;
    BOOST_TEST(
        s3::check_layout({{role::gateway}, false, placement_rule::co_located, false}).has_value());
    BOOST_TEST(
        !s3::check_layout({{role::gateway}, false, placement_rule::co_located, true}).has_value());
}

// ---------------------------------------------------------------------------
// The gateway in front of front ends
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(objects_round_trip_through_a_gateway) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const auto put = c.send("PUT", "/bkt/dir/k.txt", "through the gateway",
                            {{"Content-Type", "text/plain"}, {"x-amz-meta-who", "gw"}});
    BOOST_TEST_REQUIRE(put.status == 200U, put.body);
    const auto got = c.send("GET", "/bkt/dir/k.txt");
    BOOST_TEST(got.status == 200U);
    BOOST_TEST(got.body == "through the gateway");
    BOOST_TEST(got.header("x-amz-meta-who") == "gw");
    BOOST_TEST(!got.header("x-amz-request-id").empty());
    const auto head = c.send("HEAD", "/bkt/dir/k.txt");
    BOOST_TEST(head.status == 200U);
    BOOST_TEST(head.body.empty());
    const auto list = c.send("GET", "/bkt?list-type=2&prefix=dir/");
    BOOST_TEST(list.body.find("<Key>dir/k.txt</Key>") != std::string::npos);
    // The access check ran on the front end, with the call's principal.
    const auto denied =
        c.send(cluster::signed_request("GET", "/bkt/dir/k.txt", {}, {}, {}, test_secret(2)));
    BOOST_TEST(denied.code() == "SignatureDoesNotMatch");
    BOOST_TEST(c.total_calls() == 5);  // the forged one never left the gateway
}

BOOST_AUTO_TEST_CASE(s3_control_tagging_goes_through_a_gateway) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const std::string arn = "/v20180820/tags/arn%3Aaws%3As3%3A%3A%3Abkt";
    const s3::header_list account{{"x-amz-account-id", std::string(k_owner)}};
    const auto tagged = c.send("POST", arn,
                               "<TagResourceRequest><Tags><Tag><Key>team</Key><Value>blue</Value>"
                               "</Tag></Tags></TagResourceRequest>",
                               account);
    BOOST_TEST_REQUIRE(tagged.status == 204U, tagged.body);
    const auto listed = c.send("GET", arn, {}, account);
    BOOST_TEST(listed.status == 200U);
    BOOST_TEST(listed.body.find("<Key>team</Key><Value>blue</Value>") != std::string::npos);
    BOOST_TEST(c.send("GET", "/bkt?tagging").body.find("<Key>team</Key>") != std::string::npos);
    // Refused at the gateway: never handed over.
    const auto calls = c.total_calls();
    BOOST_TEST(c.send("GET", "/v20180820/tags/arn%3Aaws%3As3%3Aus-east-1%3A1%3Aaccesspoint%2Fa", {},
                      account)
                   .code() == "NotImplemented");
    BOOST_TEST(c.total_calls() == calls);
}

BOOST_AUTO_TEST_CASE(a_body_that_fails_its_signature_midway_commits_nothing) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);

    // A payload hash that does not match the body: found at its end, after
    // the bytes went on, so the call is cut before its end frame.
    auto wrong = cluster::signed_request("PUT", "/bkt/k", "the body", {},
                                         sv4::detail::sha256_hex("another body"));
    const auto wrong_answer = c.send(std::move(wrong));
    BOOST_TEST(wrong_answer.code() == "XAmzContentSHA256Mismatch");
    BOOST_TEST(c.send("GET", "/bkt/k").code() == "NoSuchKey");

    // A signed aws-chunked body with a flipped byte in its second chunk:
    // the first chunk reached the front end before the second failed.
    const std::vector<std::string> chunks{std::string(9000, 'a'), std::string(9000, 'b'), "tail"};
    auto streaming = cluster::signed_request(
        "PUT", "/bkt/streamed", {},
        {{"Content-Encoding", "aws-chunked"}, {"x-amz-decoded-content-length", "18004"}},
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD");
    auto body = signed_chunks(seed_of(streaming), chunks);
    auto bad = streaming;
    auto flipped = body;
    flipped[flipped.find(std::string(100, 'b')) + 10] = 'c';
    // One chunk of the wire at a time, as a listener hands it over.
    const auto in_pieces = [](std::string wire) {
        auto at = std::make_shared<std::size_t>(0);
        return s3::body_source(
            [wire = std::move(wire), at](std::string& out) -> kythira::aws_rest_xml::result<bool> {
                const auto n = std::min<std::size_t>(4096, wire.size() - *at);
                out.append(wire, *at, n);
                *at += n;
                return *at < wire.size();
            });
    };
    bad.body = in_pieces(flipped);
    const auto before = piped_channel::piped_bytes.load();
    const auto bad_answer = c.send(std::move(bad));
    BOOST_TEST(bad_answer.code() == "SignatureDoesNotMatch");
    BOOST_TEST(piped_channel::piped_bytes.load() - before > 9000U);
    BOOST_TEST(c.link->stats().body_failures.load() == 2U);
    BOOST_TEST(c.send("GET", "/bkt/streamed").code() == "NoSuchKey");

    // The good body: verified at the gateway, stored decoded.
    streaming.body = in_pieces(body);
    const auto ok = c.send(std::move(streaming));
    BOOST_TEST_REQUIRE(ok.status == 200U, ok.body);
    BOOST_TEST(c.send("GET", "/bkt/streamed").body == chunks[0] + chunks[1] + chunks[2]);
}

BOOST_AUTO_TEST_CASE(bodies_stream_through_the_gateway_both_ways) {
    cluster c;
    c.gateway = [&] {
        s3::gateway_options o;
        o.addressing.domains = {std::string(k_host)};
        o.clock = test_clock;
        o.max_body_bytes = std::uint64_t{64} << 20U;
        return std::make_unique<s3::s3_gateway<az::static_key_authorizer>>(c.gate_auth, o, *c.link);
    }();
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    // 24 MiB in 64 KiB pieces, made as they are pulled: each piece must
    // have gone on to the front end before the gateway pulls the next.
    constexpr std::size_t piece = 64 * 1024;
    constexpr int pieces = 384;
    auto in = cluster::signed_request("PUT", "/bkt/big", {}, {}, "UNSIGNED-PAYLOAD");
    auto pulled = std::make_shared<int>(0);
    auto lagged = std::make_shared<int>(0);
    const auto start = piped_channel::piped_bytes.load();
    in.body = [pulled, lagged, start](std::string& out) -> kythira::aws_rest_xml::result<bool> {
        const auto sent = piped_channel::piped_bytes.load() - start;
        if (*pulled > 0 && sent < static_cast<std::uint64_t>(*pulled) * piece) {
            ++*lagged;
        }
        out.append(piece, static_cast<char>('a' + (*pulled % 26)));
        ++*pulled;
        return *pulled < pieces;
    };
    const auto put = c.send(std::move(in));
    BOOST_TEST_REQUIRE(put.status == 200U, put.body);
    BOOST_TEST(*pulled == pieces);
    BOOST_TEST(*lagged == 0);

    // The answer streams back: a producer of the object's length, not a
    // body held whole at the gateway.
    auto got = c.gateway->serve(cluster::signed_request("GET", "/bkt/big", {}));
    BOOST_TEST(got.status == 200U);
    BOOST_TEST(got.body.empty());
    BOOST_TEST_REQUIRE(static_cast<bool>(got.stream));
    BOOST_TEST(got.stream_length == std::uint64_t{piece} * pieces);
    std::uint64_t n = 0;
    std::size_t largest = 0;
    bool in_order = true;
    const auto err = got.stream([&](std::span<const std::byte> b) {
        largest = std::max(largest, b.size());
        for (std::size_t i = 0; i < b.size(); i += 4096) {
            const auto at = n + i;
            in_order =
                in_order && static_cast<char>(b[i]) == static_cast<char>('a' + (at / piece) % 26);
        }
        n += b.size();
        return true;
    });
    BOOST_TEST(!err.has_value());
    BOOST_TEST(n == std::uint64_t{piece} * pieces);
    BOOST_TEST(in_order);
    BOOST_TEST(largest <= s3::front_end_api::piece_bytes);
}

BOOST_AUTO_TEST_CASE(trailers_found_at_the_gateway_are_checked_at_the_front_end) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const std::string body = "trailing checksum body";
    const auto put = [&](const std::string& crc) {
        std::array<char, 32> size{};
        (void)std::snprintf(size.data(), size.size(), "%zx", body.size());
        const auto wire = std::string(size.data()) + "\r\n" + body +
                          "\r\n0\r\nx-amz-checksum-crc32:" + crc + "\r\n\r\n";
        return c.send(
            cluster::signed_request("PUT", "/bkt/t", wire,
                                    {{"Content-Encoding", "aws-chunked"},
                                     {"x-amz-decoded-content-length", std::to_string(body.size())},
                                     {"x-amz-trailer", "x-amz-checksum-crc32"},
                                     {"x-amz-sdk-checksum-algorithm", "CRC32"}},
                                    "STREAMING-UNSIGNED-PAYLOAD-TRAILER"));
    };
    const auto crc = s3::checksum_of(s3::checksum_algorithm::crc32, body);
    const auto ok = put(crc);
    BOOST_TEST_REQUIRE(ok.status == 200U, ok.body);
    BOOST_TEST(ok.header("x-amz-checksum-crc32") == crc);
    BOOST_TEST(put(s3::checksum_of(s3::checksum_algorithm::crc32, "x")).code() == "BadDigest");
}

BOOST_AUTO_TEST_CASE(unauthenticated_requests_are_served_by_the_front_end) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/web").status == 200U);
    BOOST_TEST(c.send("DELETE", "/web?publicAccessBlock").status == 204U);
    const std::string ownership =
        "<OwnershipControls><Rule><ObjectOwnership>ObjectWriter</ObjectOwnership></Rule>"
        "</OwnershipControls>";
    BOOST_TEST(c.send("PUT", "/web?ownershipControls", ownership).status == 200U);
    BOOST_TEST(c.send("PUT", "/web/index.html", "<p>hi</p>",
                      {{"Content-Type", "text/html"}, {"x-amz-acl", "public-read"}})
                   .status == 200U);
    const std::string website =
        "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument>"
        "</WebsiteConfiguration>";
    const auto put_site =
        c.send("PUT", "/web?website", website, {{"Content-MD5", md5_b64(website)}});
    BOOST_TEST(put_site.status == 200U, put_site.body);

    // A website read: anonymous by definition.
    s3::http_request site;
    site.method = "GET";
    site.host = "web." + std::string(k_site);
    site.target = "/";
    site.headers = {{"Host", site.host}};
    const auto page = c.send(std::move(site));
    BOOST_TEST(page.status == 200U, page.body);
    BOOST_TEST(page.body == "<p>hi</p>");

    // A preflight to a bucket without CORS.
    s3::http_request pre;
    pre.method = "OPTIONS";
    pre.host = std::string(k_host);
    pre.target = "/web/index.html";
    pre.headers = {{"Host", pre.host},
                   {"Origin", "https://example.test"},
                   {"Access-Control-Request-Method", "GET"}};
    const auto pre_answer = c.send(std::move(pre));
    BOOST_TEST(pre_answer.code() == "AccessForbidden");

    // An anonymous API read goes through as an authenticated call with no
    // principal, and the object's ACL decides.
    s3::http_request anon;
    anon.method = "GET";
    anon.host = std::string(k_host);
    anon.target = "/web/index.html";
    anon.headers = {{"Host", anon.host}};
    const auto anon_answer = c.send(std::move(anon));
    BOOST_TEST(anon_answer.body == "<p>hi</p>");
}

BOOST_AUTO_TEST_CASE(a_prefix_rate_bucket_lives_on_one_front_end) {
    cluster c(5);  // five writes a second per prefix
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const auto home = c.home("bkt", "hot/a");
    BOOST_TEST(c.home("bkt", "hot/zzz") == home);  // one prefix, one front end

    // A second gateway sends the prefix to the same front end, so the two
    // gateways' writes share one bucket rather than getting five each.
    auto second_link = c.make_link({}, {});
    auto second = c.make_gateway(*second_link);
    int ok = 0;
    int slow = 0;
    for (int i = 0; i < 10; ++i) {
        auto in = cluster::signed_request("PUT", "/bkt/hot/k" + std::to_string(i), "x");
        auto r = cluster::collect(i % 2 == 0 ? c.gateway->serve(std::move(in))
                                             : second->serve(std::move(in)));
        (r.status == 200U ? ok : slow) += 1;
        if (r.status != 200U) {
            BOOST_TEST(r.code() == "SlowDown");
        }
    }
    BOOST_TEST(ok == 5);
    BOOST_TEST(slow == 5);
    BOOST_TEST(c.fronts.at(home)->calls >= 10);  // the bucket's PUT may land anywhere

    // Prefixes spread over the front ends.
    std::set<std::string> homes;
    for (int i = 0; i < 64; ++i) {
        homes.insert(c.home("bkt", "p" + std::to_string(i) + "/k"));
    }
    BOOST_TEST(homes.size() == 3U);
}

BOOST_AUTO_TEST_CASE(adding_a_front_end_moves_only_the_prefixes_it_takes) {
    std::vector<s3::front_end_endpoint> three{{"a", ""}, {"b", ""}, {"c", ""}};
    auto four = three;
    four.push_back({"d", ""});
    int moved = 0;
    for (int i = 0; i < 400; ++i) {
        const auto key = s3::affinity_key("bkt", "p" + std::to_string(i) + "/k");
        const auto before = three[s3::affinity_order(key, three).front()].id;
        const auto after = four[s3::affinity_order(key, four).front()].id;
        if (before != after) {
            BOOST_TEST(after == "d");
            ++moved;
        }
    }
    BOOST_TEST(moved > 50);
    BOOST_TEST(moved < 160);
}

BOOST_AUTO_TEST_CASE(a_call_moves_on_only_while_it_cannot_have_run) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const auto order = s3::affinity_order(s3::affinity_key("bkt", "f/k"), c.endpoints);
    const auto first = c.endpoints[order[0]].id;
    const auto second = c.endpoints[order[1]].id;

    // Not reached, or not executed: the next front end takes it.
    c.faults[first] = fault::unreachable;
    BOOST_TEST(c.send("PUT", "/bkt/f/k", "one").status == 200U);
    c.faults[first] = fault::not_executed;
    c.sent_to.clear();
    BOOST_TEST(c.send("PUT", "/bkt/f/k", "two").status == 200U);
    BOOST_TEST(c.sent_to == (std::vector<std::string>{first, second}));
    BOOST_TEST(c.link->stats().failovers.load() == 2U);

    // Sent and unanswered: it may have run, so it is not run again.
    c.faults[first] = fault::lost_after_send;
    c.sent_to.clear();
    const auto lost = c.send("PUT", "/bkt/f/k", "three");
    BOOST_TEST(lost.status == 500U);
    BOOST_TEST(lost.code() == "InternalError");
    BOOST_TEST(c.sent_to == std::vector<std::string>{first});
    c.faults[first] = fault::none;
    BOOST_TEST(c.send("GET", "/bkt/f/k").body == "three");  // it did run

    // Lost partway through the body: no other front end takes it, and the
    // one that had it saw a body end early and committed nothing.
    c.faults[first] = fault::lost_mid_body;
    c.sent_to.clear();
    const auto cut = c.send("PUT", "/bkt/f/k", std::string(100000, 'q'));
    BOOST_TEST(cut.code() == "InternalError");
    BOOST_TEST(c.sent_to == std::vector<std::string>{first});
    c.faults[first] = fault::none;
    BOOST_TEST(c.send("GET", "/bkt/f/k").body == "three");

    // Lost partway through the answer: the client's read fails midway,
    // after its headers, as on S3.
    BOOST_TEST(c.send("PUT", "/bkt/f/k", std::string(100000, 'r')).status == 200U);
    c.faults[first] = fault::lost_mid_answer;
    auto partial = c.gateway->serve(cluster::signed_request("GET", "/bkt/f/k", {}));
    BOOST_TEST(partial.status == 200U);
    BOOST_TEST_REQUIRE(static_cast<bool>(partial.stream));
    std::uint64_t got = 0;
    const auto failed = partial.stream([&](std::span<const std::byte> b) {
        got += b.size();
        return true;
    });
    BOOST_TEST(failed.has_value());
    BOOST_TEST(got < 100000U);

    // A refused call is the cluster's set-up, answered without retrying.
    c.faults[first] = fault::refused;
    BOOST_TEST(c.send("GET", "/bkt/f/k").status == 500U);

    // Nobody takes it.
    for (auto& [id, f] : c.faults) {
        f = fault::not_executed;
    }
    for (const auto& e : c.endpoints) {
        c.faults[e.id] = fault::unreachable;
    }
    const auto none = c.send("GET", "/bkt/f/k");
    BOOST_TEST(none.status == 503U);
    BOOST_TEST(none.code() == "ServiceUnavailable");
}

BOOST_AUTO_TEST_CASE(a_gateway_with_a_front_end_serves_its_own_prefixes_in_process) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    int local_calls = 0;
    auto* own = c.fronts.at("fe2").get();
    auto link = c.make_link("fe2", [&](const s3::authenticated_call& call, s3::body_source b,
                                       std::function<s3::header_list()> t) {
        ++local_calls;
        return own->svc->execute(call, std::move(b), std::move(t));
    });
    auto gateway = c.make_gateway(*link);
    std::string mine;
    std::string theirs;
    for (int i = 0; mine.empty() || theirs.empty(); ++i) {
        const auto key = "p" + std::to_string(i) + "/k";
        (c.home("bkt", key) == "fe2" ? mine : theirs) = key;
    }
    const auto before = own->calls;
    auto put = [&](const std::string& key) {
        return cluster::collect(gateway->serve(cluster::signed_request("PUT", "/bkt/" + key, "v")))
            .status;
    };
    BOOST_TEST(put(mine) == 200U);
    BOOST_TEST(local_calls == 1);
    BOOST_TEST(own->calls == before);  // no hop through its own route
    BOOST_TEST(put(theirs) == 200U);
    BOOST_TEST(local_calls == 1);
    BOOST_TEST(link->stats().local.load() == 1U);
    BOOST_TEST(link->stats().forwarded.load() == 1U);
}

BOOST_AUTO_TEST_CASE(a_body_over_the_gateway_limit_is_refused_there) {
    cluster c;
    BOOST_TEST(c.send("PUT", "/bkt").status == 200U);
    const auto before = c.total_calls();
    // Declared too long: refused before any front end hears of it.
    const auto declared = c.send("PUT", "/bkt/big", std::string(10, 'z'),
                                 {{"Content-Length", std::to_string((1 << 20) + 1)}});
    BOOST_TEST(declared.code() == "EntityTooLarge");
    BOOST_TEST(c.total_calls() == before);
    // Undeclared: cut once it runs past the limit, committing nothing.
    const auto big = c.send("PUT", "/bkt/big", std::string((1 << 20) + 1, 'z'));
    BOOST_TEST(big.code() == "EntityTooLarge");
    BOOST_TEST(c.send("GET", "/bkt/big").code() == "NoSuchKey");
}
