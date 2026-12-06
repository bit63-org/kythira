// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The topic state over a multi_raft host (`.kiro/specs/sns-compatible-
// notifications/` task 9), driven with fake hosts of multi_raft's shape:
// the handlers and a delivery worker end to end on the leader; a follower
// forwarding to the leader and reading its own write once its replica has
// applied it; the ways a forward fails; reads of a replica that has not
// caught up; the forwarding endpoint's own proposals; and the forwarding
// wire, its HMAC and the segment request.

#define BOOST_TEST_MODULE sns_raft_store_test
#include <boost/test/unit_test.hpp>

#include <kythira/sns/sns_delivery.hpp>
#include <kythira/sns/sns_forward.hpp>
#include <kythira/sns/sns_raft_store.hpp>
#include <kythira/sns/sns_service.hpp>

#include <raft/record_segment_store.hpp>
#include <raft/shard_exceptions.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace sns = kythira::sns;
namespace fwd = kythira::sns::forward;

namespace {

constexpr std::string_view k_account = "111122223333";

struct temp_dir {
    std::string _path;
    temp_dir() {
        std::string pattern =
            (std::filesystem::temp_directory_path() / "sns_raft_store_test.XXXXXX").string();
        BOOST_REQUIRE(mkdtemp(pattern.data()) != nullptr);
        _path = pattern;
    }
    temp_dir(const temp_dir&) = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        std::filesystem::remove_all(_path, ec);
    }
};

/// A settled future, as multi_raft's are once `.get()` returns.
struct settled {
    std::vector<std::byte> _value;
    std::exception_ptr _error;

    auto get() -> std::vector<std::byte> {
        if (_error) {
            std::rethrow_exception(_error);
        }
        return std::move(_value);
    }
};

struct fake_descriptor {
    std::uint64_t _group_id = 7;
};

/// One node's replica behind multi_raft's calls. `leader` is shared by the
/// hosts of one fake cluster.
struct fake_host {
    using node_id_type = std::string;
    using group_id_type = std::uint64_t;
    using state_machine_type = sns::topic_state_machine<std::uint64_t>;

    using descriptor = fake_descriptor;
    struct group {
        fake_host* _host;
        [[nodiscard]] auto is_leader() const -> bool { return _host->is_leader(); }
    };

    std::string _self;
    std::shared_ptr<std::optional<std::string>> _leader;
    temp_dir _dir;
    std::unique_ptr<kythira::record_segment_store> _store = [this] {
        kythira::record_segment_store_options o;
        o._data_dir = _dir._path;
        o._barriers_enabled = false;
        return std::make_unique<kythira::record_segment_store>(o);
    }();
    std::mutex _mutex;
    state_machine_type _sm{_store.get()};
    std::uint64_t _index = 0;
    bool _current = true;
    bool _routed = true;
    group _group{this};
    std::vector<std::vector<std::byte>> _submitted;

    fake_host(std::string self, std::shared_ptr<std::optional<std::string>> leader)
        : _self(std::move(self)), _leader(std::move(leader)) {}

    [[nodiscard]] auto is_leader() const -> bool { return *_leader == _self; }
    [[nodiscard]] auto node_id() const -> const std::string& { return _self; }
    [[nodiscard]] auto resolve(const std::string& /*key*/) const -> std::optional<descriptor> {
        return _routed ? std::optional<descriptor>(descriptor{}) : std::nullopt;
    }
    auto group_node(group_id_type /*g*/) -> group* { return &_group; }

    template<typename F> auto with_group_state_machine(group_id_type /*g*/, F&& f) {
        const std::scoped_lock lock(_mutex);
        return std::optional(f(_sm, descriptor{}));
    }
    template<typename F>
    auto with_current_group_state_machine(group_id_type /*g*/, F&& f)
        -> std::optional<decltype(f(_sm, descriptor{}))> {
        const std::scoped_lock lock(_mutex);
        if (!_current) {
            return std::nullopt;
        }
        return f(_sm, descriptor{});
    }

    /// Applies one entry to this replica, as replication would.
    auto apply(const std::vector<std::byte>& entry) -> std::vector<std::byte> {
        const std::scoped_lock lock(_mutex);
        return _sm.apply(entry, ++_index);
    }

    auto submit_command(const std::string& /*key*/, const std::vector<std::byte>& entry,
                        std::chrono::milliseconds /*timeout*/) -> settled {
        if (!_routed) {
            return {._value = {},
                    ._error = std::make_exception_ptr(std::runtime_error("unrouted key"))};
        }
        _submitted.push_back(entry);
        if (!is_leader()) {
            return {
                ._value = {},
                ._error = std::make_exception_ptr(
                    kythira::shard_not_leader_exception<group_id_type, node_id_type>(7, *_leader))};
        }
        return {._value = apply(entry), ._error = nullptr};
    }
};

using store_t = sns::raft_topic_store<fake_host>;

/// A leader and a follower. The follower's forwarder hands the command to
/// the leader's `propose_here`; the follower's replica catches up when the
/// test says (`replicate`), or at once with `_auto_replicate`.
struct cluster {
    std::shared_ptr<std::optional<std::string>> leader =
        std::make_shared<std::optional<std::string>>("n1");
    fake_host a{"n1", leader};
    fake_host b{"n2", leader};
    std::size_t replicated = 0;
    bool auto_replicate = true;
    std::size_t forwards = 0;
    std::function<void()> on_forward{};

    store_t sa{a, {}};
    store_t sb{b,
               [this](const std::string& to,
                      const std::vector<std::byte>& command) -> std::optional<fwd::committed> {
                   ++forwards;
                   BOOST_TEST(to == "n1");
                   auto out = sa.propose_here(command);
                   if (on_forward) {
                       on_forward();
                   }
                   if (auto_replicate) {
                       replicate();
                   }
                   return out;
               },
               std::chrono::milliseconds(2000)};

    /// Applies to the follower what the leader has applied since.
    void replicate() {
        while (replicated < a._submitted.size()) {
            b.apply(a._submitted[replicated++]);
        }
    }
};

auto create(std::string name) -> sns::create_topic_command {
    sns::create_topic_command c;
    c._account = std::string(k_account);
    c._name = std::move(name);
    c._partitions = 1;
    c._delivery_buckets = 1;
    c._now_ms = 1000;
    return c;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(raft_store)

BOOST_AUTO_TEST_CASE(the_leader_commits_and_reads_its_own_replica) {
    cluster c;
    const auto r = c.sa.submit(create("orders"));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((r->_status == sns::apply_status::ok));
    BOOST_TEST(c.forwards == 0U);
    BOOST_TEST(c.sa.leads());
    BOOST_TEST(!c.sb.leads());
    BOOST_TEST(c.sa.find_topic(k_account, "orders")->_id == r->_id);
    BOOST_TEST(c.sa.list_topics(k_account, "", 10).size() == 1U);
    BOOST_TEST(c.sa.topic_ids().size() == 1U);
    BOOST_TEST(c.sa.applied_index() == 1U);
}

BOOST_AUTO_TEST_CASE(a_follower_forwards_and_reads_its_write_once_applied) {
    cluster c;
    c.auto_replicate = false;
    // The follower's replica catches up a little after the leader answers.
    std::thread late;
    c.on_forward = [&] {
        late = std::thread([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            c.replicate();
        });
    };
    const auto r = c.sb.submit(create("orders"));
    late.join();
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((r->_status == sns::apply_status::ok));
    BOOST_TEST(c.forwards == 1U);
    BOOST_TEST(c.sb.forwarded_count() == 1U);
    // Answered only once the follower had applied it: it reads it back.
    BOOST_TEST(c.sb.applied_index() >= 1U);
    BOOST_TEST(c.sb.find_topic(k_account, "orders").has_value());
}

BOOST_AUTO_TEST_CASE(the_api_and_a_delivery_worker_run_on_a_follower) {
    cluster c;
    struct allow_all {
        kythira::aws_auth::principal_context who;
        allow_all() {
            who.account = std::string(k_account);
            who.arn = "arn:aws:iam::111122223333:user/alice";
        }
        auto authenticate(const kythira::sigv4::request&, const kythira::sigv4::service_rules&)
            -> kythira::aws_auth::authn_result {
            return who;
        }
        auto authorize(const kythira::aws_auth::principal_context&,
                       const kythira::aws_auth::authz_request&)
            -> kythira::aws_auth::authz_decision {
            kythira::aws_auth::authz_decision d;
            d.allowed = true;
            return d;
        }
    } auth;
    sns::front_end<allow_all> fe{sns::front_end_config{}, auth};
    sns::sns_service service{c.sb, sns::service_config{}};
    service.attach(fe);
    const auto call = [&](std::string body) {
        sns::front_end_request req;
        req._method = "POST";
        req._path = "/";
        req._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        req._body = "Version=2010-03-31&" + std::move(body);
        return fe.handle(req);
    };
    const std::string arn = "arn:aws:sns:us-east-1:111122223333:orders";
    BOOST_TEST(call("Action=CreateTopic&Name=orders")._status == 200U);
    auto r = call("Action=Subscribe&TopicArn=" + arn +
                  "&Protocol=sqs&Endpoint=arn:aws:sqs:us-east-1:111122223333:q");
    BOOST_TEST(r._status == 200U);
    BOOST_TEST(r._body.find(arn + ":") != std::string::npos);
    BOOST_TEST(call("Action=Publish&TopicArn=" + arn + "&Message=hello")._status == 200U);

    // A worker on the follower reads its replica and commits through the
    // leader: lease, delivery and cursor all forwarded.
    std::vector<std::string> bodies;
    sns::delivery_targets targets;
    targets._kythira_sqs = [&](const sns::sqs_delivery& d) {
        bodies.push_back(d._body);
        return sns::delivery_result::ok();
    };
    sns::delivery_config dc;
    dc._owner = "n2";
    sns::delivery_worker worker(c.sb, targets, dc);
    const auto s = worker.run_once();
    BOOST_TEST(s._leases_acquired == 1U);
    BOOST_TEST(s._delivered == 1U);
    BOOST_REQUIRE(bodies.size() == 1U);
    BOOST_TEST(bodies[0].find("\"Message\" : \"hello\"") != std::string::npos);
    // The cursor moved on the leader too: a second pass there delivers
    // nothing more.
    BOOST_TEST(c.sa.cursor(1, 0) == c.sb.cursor(1, 0));
    BOOST_TEST(worker.run_once()._delivered == 0U);
}

BOOST_AUTO_TEST_CASE(a_forward_that_cannot_happen_is_not_committed) {
    cluster c;
    // No leader known.
    c.leader->reset();
    BOOST_TEST(!c.sb.submit(create("a")).has_value());
    BOOST_TEST(c.forwards == 0U);
    // The hint names this node (it lost leadership mid-flight).
    *c.leader = "n1";
    store_t self_hint{c.a, {}};
    *c.leader = "n2";
    BOOST_TEST(!self_hint.submit(create("a")).has_value());
    // No forwarder.
    *c.leader = "n1";
    store_t lone{c.b, {}};
    BOOST_TEST(!lone.submit(create("a")).has_value());
    // The leader does not answer.
    store_t failing{c.b, [](const std::string&, const std::vector<std::byte>&) {
                        return std::optional<fwd::committed>{};
                    }};
    BOOST_TEST(!failing.submit(create("a")).has_value());
    BOOST_TEST(failing.forward_failures() == 1U);
    // No route at all.
    c.a._routed = false;
    BOOST_TEST(!c.sa.submit(create("a")).has_value());
    BOOST_TEST(!c.sa.leads());
    BOOST_TEST(c.sa.topic_ids().empty());
}

BOOST_AUTO_TEST_CASE(propose_here_never_forwards) {
    cluster c;
    BOOST_TEST(c.sa.propose_here(sns::encode_command(create("a"))).has_value());
    const auto out = c.sb.propose_here(sns::encode_command(create("b")));
    BOOST_TEST(!out.has_value());
    BOOST_TEST(c.forwards == 0U);
    const auto ok = c.sa.propose_here(sns::encode_command(create("c")));
    BOOST_REQUIRE(ok.has_value());
    BOOST_TEST(ok->_applied_index == 2U);
    BOOST_TEST((sns::decode_result(ok->_result)._status == sns::apply_status::ok));
}

BOOST_AUTO_TEST_CASE(a_replica_that_has_not_caught_up_reads_as_empty) {
    cluster c;
    BOOST_REQUIRE(c.sa.submit(create("orders")).has_value());
    c.replicate();
    BOOST_TEST(c.sb.find_topic(k_account, "orders").has_value());
    c.b._current = false;
    BOOST_TEST(!c.sb.find_topic(k_account, "orders").has_value());
    BOOST_TEST(c.sb.topic_ids().empty());
    BOOST_TEST(c.sb.first_seq_at(1, 0, 0) == 1U);
    // Its applied index still answers, for the forward wait.
    BOOST_TEST(c.sb.applied_index() == 1U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(wire)

BOOST_AUTO_TEST_CASE(a_committed_answer_round_trips) {
    fwd::committed c{._applied_index = 0x0102030405060708ULL,
                     ._result = {std::byte{1}, std::byte{0}, std::byte{255}}};
    const auto body = fwd::encode_committed(c);
    BOOST_TEST(body.size() == 11U);
    BOOST_TEST(static_cast<unsigned char>(body[0]) == 1U);
    const auto back = fwd::decode_committed(body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->_applied_index == c._applied_index);
    BOOST_TEST((back->_result == c._result));
    BOOST_TEST(!fwd::decode_committed("short").has_value());
    BOOST_TEST(fwd::decode_committed(std::string(8, '\0'))->_result.empty());
}

BOOST_AUTO_TEST_CASE(a_segment_request_round_trips_and_bad_ones_are_refused) {
    const fwd::segment_request r{._stream = "t/1/0", ._first_seq = 42, ._length = 4096};
    const auto body = fwd::encode_segment_request(r);
    const auto back = fwd::decode_segment_request(body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->_stream == "t/1/0");
    BOOST_TEST(back->_first_seq == 42U);
    BOOST_TEST(back->_length == 4096U);
    BOOST_TEST(!fwd::decode_segment_request(body + "x").has_value());
    BOOST_TEST(!fwd::decode_segment_request(body.substr(0, body.size() - 1)).has_value());
    BOOST_TEST(!fwd::decode_segment_request(std::string("\0\0\0\0", 4)).has_value());
    BOOST_TEST(!fwd::decode_segment_request("").has_value());
}

BOOST_AUTO_TEST_CASE(the_hmac_binds_the_body_secret_and_time) {
    const auto now = std::chrono::system_clock::now();
    const std::string secret = "forwarding-secret-0123456789";
    const auto header = fwd::sign(secret, "body", now);
    BOOST_TEST(fwd::verify(secret, header, "body", now));
    BOOST_TEST(fwd::verify(secret, header, "body", now + std::chrono::seconds(59)));
    BOOST_TEST(!fwd::verify(secret, header, "body", now + std::chrono::seconds(61)));
    BOOST_TEST(!fwd::verify(secret, header, "other", now));
    BOOST_TEST(!fwd::verify("another-secret-0123456789", header, "body", now));
    BOOST_TEST(!fwd::verify("", header, "body", now));
    BOOST_TEST(!fwd::verify(secret, "nonsense", "body", now));
    BOOST_TEST(!fwd::verify(secret, ":abc", "body", now));
}

BOOST_AUTO_TEST_SUITE_END()
