// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// @file redis_migration_catalog_store_unit_test.cpp
/// @brief Migration job records in the catalog's migration section
///        (.kiro/specs/redis-migration-tooling/ task 2 follow-up,
///        Requirement 11.3): per-job versions on a catalog whose own
///        version moves with every change, writes that lose to unrelated
///        changes retried, the memory store before the catalog exists,
///        pruning of finished jobs, and a job handed between two front
///        ends that share the catalog.

#define BOOST_TEST_MODULE redis_migration_catalog_store_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_migration_catalog_store.hpp>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <variant>
#include <vector>

using namespace kythira;

namespace {

/// A catalog leader in memory, with a per-node cache that can lag it.
struct fake_catalog {
    std::mutex _mu;
    redis_catalog::state _leader;
    bool _exists = true;
    int _writes = 0;
    /// Applied (on the leader) before the next write: a change some other
    /// node made, which the writer did not see.
    std::vector<redis_catalog::batch> _sneak;

    auto apply(const redis_catalog::batch& b) -> redis_catalog::apply_result {
        std::lock_guard lock(_mu);
        for (const auto& s : _sneak) {
            (void)_leader.apply(s);
        }
        _sneak.clear();
        ++_writes;
        return _leader.apply(b);
    }
};

/// One node's view: a cached copy, refreshed on each read unless `_lag`
/// (then only by a refresh or this node's own write).
struct fake_node {
    std::shared_ptr<fake_catalog> _cat;
    std::optional<redis_catalog::state> _cache;
    std::uint64_t _now = 1000;
    bool _lag = false;

    auto hooks() -> redis_migration_catalog_store::hooks {
        redis_migration_catalog_store::hooks h;
        h._read = [this]() -> std::optional<redis_catalog::state> {
            std::lock_guard lock(_cat->_mu);
            if (!_cat->_exists) {
                return std::nullopt;
            }
            if (!_cache || !_lag) {
                _cache = _cat->_leader;
            }
            return _cache;
        };
        h._refresh = [this](std::uint64_t) {
            std::lock_guard lock(_cat->_mu);
            _cache = _cat->_leader;
        };
        h._write = [this](const redis_catalog::batch& b)
            -> std::variant<redis_catalog::write_outcome, std::string> {
            if (!_cat->_exists) {
                return std::string("ERR this cluster has no catalog yet");
            }
            auto r = _cat->apply(b);
            if (r._status == redis_catalog::apply_status::changed) {
                std::lock_guard lock(_cat->_mu);
                _cache = _cat->_leader;
            }
            return redis_catalog::write_outcome{r, {}};
        };
        h._now_ms = [this] { return _now; };
        return h;
    }
};

auto make_job(const std::string& id) -> redis_migration_job {
    redis_migration_job j;
    j._id = id;
    j._kind = redis_migration_kind::copy_in;
    j._source = "redis.example:6379";
    j._destination = "this cluster";
    j._operator = "default";
    return j;
}

auto setting(const std::string& name, const std::string& value) -> redis_catalog::batch {
    redis_catalog::batch b;
    b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::setting, name, value});
    return b;
}

}  // namespace

BOOST_AUTO_TEST_CASE(entry_round_trips_and_refuses_other_formats) {
    auto job = make_job("copy-1");
    job._counts["keys-written"] = 7;
    const auto bytes = redis_migration_catalog_encode(42, job);
    auto entry = redis_migration_catalog_decode(bytes);
    BOOST_REQUIRE(entry);
    BOOST_CHECK_EQUAL(entry->_written_at, 42U);
    BOOST_CHECK((decode_redis_migration_job(entry->_record) == job));

    auto newer = bytes;
    newer[0] = '\2';
    BOOST_CHECK(!redis_migration_catalog_decode(newer));
    BOOST_CHECK(!redis_migration_catalog_decode(bytes + "x"));
    BOOST_CHECK(!redis_migration_catalog_decode(""));
}

BOOST_AUTO_TEST_CASE(create_get_and_compare_per_job_versions) {
    auto cat = std::make_shared<fake_catalog>();
    fake_node node{cat};
    redis_migration_catalog_store store(node.hooks());

    BOOST_REQUIRE(redis_migration_create(store, make_job("a"), 1000));
    BOOST_CHECK(!redis_migration_create(store, make_job("a"), 1000));  // taken
    auto read = store.get("a");
    BOOST_REQUIRE(read);
    BOOST_CHECK_EQUAL(read->_version, cat->_leader._version);
    BOOST_CHECK((read->_job._state == redis_migration_state::pending));

    // Another job and a setting move the catalog's version, not job a's.
    BOOST_REQUIRE(redis_migration_create(store, make_job("b"), 1000));
    (void)cat->apply(setting("maxmemory", "1gb"));
    auto again = store.get("a");
    BOOST_REQUIRE(again);
    BOOST_CHECK_EQUAL(again->_version, read->_version);

    auto job = read->_job;
    job._position = 10;
    BOOST_CHECK(store.put(job, read->_version));
    // The old version no longer matches.
    job._position = 20;
    BOOST_CHECK(!store.put(job, read->_version));
    BOOST_CHECK_EQUAL(store.get("a")->_job._position, 10U);
    BOOST_CHECK_EQUAL(store.list().size(), 2U);
}

BOOST_AUTO_TEST_CASE(a_write_that_lost_to_another_change_is_retried) {
    auto cat = std::make_shared<fake_catalog>();
    fake_node node{cat};
    node._lag = true;
    redis_migration_catalog_store store(node.hooks());
    BOOST_REQUIRE(redis_migration_create(store, make_job("a"), 1000));
    auto read = store.get("a");
    BOOST_REQUIRE(read);

    // Someone else changes the catalog between this node's read and its
    // write: the batch conflicts, the store refreshes and writes again.
    cat->_sneak.push_back(setting("x", "1"));
    cat->_writes = 0;
    auto job = read->_job;
    job._position = 5;
    BOOST_CHECK(store.put(job, read->_version));
    BOOST_CHECK_EQUAL(cat->_writes, 2);
    BOOST_CHECK_EQUAL(store.get("a")->_job._position, 5U);

    // ...but a change to the job itself makes the put answer false.
    auto current = store.get("a");
    BOOST_REQUIRE(current);
    auto other = current->_job;
    other._pause_requested = true;
    redis_catalog::batch b;
    b._ops.emplace_back(
        redis_catalog::put_op{redis_catalog::section::migration, "a",
                              redis_migration_catalog_encode(cat->_leader._version + 1, other)});
    cat->_sneak.push_back(b);
    job = current->_job;
    job._position = 6;
    BOOST_CHECK(!store.put(job, current->_version));
    BOOST_CHECK(store.get("a")->_job._pause_requested);
    BOOST_CHECK_EQUAL(store.get("a")->_job._position, 5U);
}

BOOST_AUTO_TEST_CASE(memory_before_the_catalog_and_after_it_for_old_jobs) {
    auto cat = std::make_shared<fake_catalog>();
    cat->_exists = false;
    fake_node node{cat};
    redis_migration_catalog_store store(node.hooks());
    BOOST_REQUIRE(redis_migration_create(store, make_job("early"), 1000));
    BOOST_CHECK(store.get("early"));

    // The catalog appears: the early job stays in memory, new ones go to
    // the catalog, and both are listed.
    cat->_exists = true;
    BOOST_REQUIRE(redis_migration_create(store, make_job("late"), 1000));
    BOOST_CHECK(!cat->_leader.get(redis_catalog::section::migration, "early"));
    BOOST_CHECK(cat->_leader.get(redis_catalog::section::migration, "late"));
    auto early = store.get("early");
    BOOST_REQUIRE(early);
    auto job = early->_job;
    job._position = 3;
    BOOST_CHECK(store.put(job, early->_version));
    BOOST_CHECK(!cat->_leader.get(redis_catalog::section::migration, "early"));
    BOOST_CHECK_EQUAL(store.list().size(), 2U);
}

// Regression: a gateway whose catalog copy could not be refreshed listed
// no job at all, so after a member's holder was killed no gateway claimed
// it and MEMBERS answered an empty list (cluster_member_chaos_test,
// "import 0-5460: no takeover").
BOOST_AUTO_TEST_CASE(a_catalog_read_before_and_unreachable_now_is_an_error_not_no_jobs) {
    auto cat = std::make_shared<fake_catalog>();
    fake_node node{cat};
    redis_migration_catalog_store store(node.hooks());
    BOOST_REQUIRE(redis_migration_create(store, make_job("member"), 1000));
    BOOST_REQUIRE_EQUAL(store.list().size(), 1U);
    auto read = store.get("member");
    BOOST_REQUIRE(read);

    cat->_exists = false;  // unreachable from this node now
    BOOST_CHECK_THROW((void)store.list(), std::runtime_error);
    BOOST_CHECK_THROW((void)store.get("member"), std::runtime_error);
    auto job = read->_job;
    job._position = 1;
    BOOST_CHECK_THROW((void)store.put(job, read->_version), std::runtime_error);

    cat->_exists = true;  // back: the job is there, unchanged
    BOOST_REQUIRE_EQUAL(store.list().size(), 1U);
    BOOST_CHECK_EQUAL(store.get("member")->_job._position, 0U);
}

// A job created while the node could not read a catalog the cluster has
// went to this node's memory and stayed there: its puts always succeeded,
// no other node ever saw it, so a member joined that way had no takeover
// when its gateway died and the other gateways served its slots.
BOOST_AUTO_TEST_CASE(a_new_job_waits_for_a_catalog_the_cluster_has) {
    auto cat = std::make_shared<fake_catalog>();
    cat->_exists = false;  // there, but out of this node's reach
    fake_node node{cat};
    bool absent = false;
    auto h = node.hooks();
    h._absent = [&absent] { return absent; };
    redis_migration_catalog_store store(std::move(h));
    BOOST_CHECK_THROW((void)redis_migration_create(store, make_job("member"), 1000),
                      std::runtime_error);
    BOOST_CHECK(store.list().empty());

    cat->_exists = true;  // reachable: the job goes where every node reads it
    BOOST_REQUIRE(redis_migration_create(store, make_job("member"), 1000));
    BOOST_CHECK(cat->_leader.get(redis_catalog::section::migration, "member"));
    fake_node other{cat};
    redis_migration_catalog_store elsewhere(other.hooks());
    BOOST_CHECK_EQUAL(elsewhere.list().size(), 1U);
}

BOOST_AUTO_TEST_CASE(a_cluster_with_no_catalog_keeps_new_jobs_in_memory) {
    auto cat = std::make_shared<fake_catalog>();
    cat->_exists = false;
    fake_node node{cat};
    auto h = node.hooks();
    h._absent = [] { return true; };
    redis_migration_catalog_store store(std::move(h));
    BOOST_REQUIRE(redis_migration_create(store, make_job("copy"), 1000));
    BOOST_CHECK(store.get("copy"));
}

BOOST_AUTO_TEST_CASE(an_entry_this_build_cannot_read_is_never_overwritten) {
    auto cat = std::make_shared<fake_catalog>();
    redis_catalog::batch b;
    b._ops.emplace_back(
        redis_catalog::put_op{redis_catalog::section::migration, "future", "\x09whatever"});
    (void)cat->apply(b);
    fake_node node{cat};
    redis_migration_catalog_store store(node.hooks());
    BOOST_CHECK(store.list().empty());
    BOOST_CHECK_THROW((void)store.get("future"), redis_migration_decode_error);
    BOOST_CHECK(!redis_migration_create(store, make_job("future"), 1000));
}

BOOST_AUTO_TEST_CASE(creating_a_job_prunes_old_and_surplus_finished_jobs) {
    std::vector<std::pair<std::string, std::string>> jobs;
    const std::uint64_t now = 10ULL * k_redis_migration_keep_ms;
    auto add = [&](const std::string& id, redis_migration_state st, std::uint64_t updated) {
        auto j = make_job(id);
        j._state = st;
        j._updated_ms = updated;
        jobs.emplace_back(id, redis_migration_catalog_encode(1, j));
    };
    add("old-done", redis_migration_state::done, now - k_redis_migration_keep_ms - 1);
    add("old-running", redis_migration_state::running, 0);
    add("old-paused", redis_migration_state::paused, 0);
    add("recent-failed", redis_migration_state::failed, now - 5);
    for (int i = 0; i < 4; ++i) {
        add("c" + std::to_string(i), redis_migration_state::cancelled,
            now - 100 + static_cast<std::uint64_t>(i));
    }
    jobs.emplace_back("unreadable", "\x09");

    auto pruned = redis_migration_prune(jobs, now);
    BOOST_REQUIRE_EQUAL(pruned.size(), 1U);
    BOOST_CHECK_EQUAL(pruned[0], "old-done");

    // Keep only three finished: the oldest of the recent ones go.
    pruned = redis_migration_prune(jobs, now, k_redis_migration_keep_ms, 3);
    std::set<std::string> got(pruned.begin(), pruned.end());
    BOOST_CHECK((got == std::set<std::string>{"old-done", "c0", "c1"}));

    // Through the store: a create carries the deletes in its batch.
    auto cat = std::make_shared<fake_catalog>();
    redis_catalog::batch b;
    for (const auto& [id, value] : jobs) {
        b._ops.emplace_back(redis_catalog::put_op{redis_catalog::section::migration, id, value});
    }
    (void)cat->apply(b);
    fake_node node{cat};
    node._now = now;
    redis_migration_catalog_store store(node.hooks());
    BOOST_REQUIRE(redis_migration_create(store, make_job("new"), now));
    BOOST_CHECK(!cat->_leader.get(redis_catalog::section::migration, "old-done"));
    BOOST_CHECK(cat->_leader.get(redis_catalog::section::migration, "old-running"));
    BOOST_CHECK(cat->_leader.get(redis_catalog::section::migration, "unreadable"));
    BOOST_CHECK(cat->_leader.get(redis_catalog::section::migration, "new"));
}

BOOST_AUTO_TEST_CASE(a_job_moves_between_front_ends_under_fenced_leases) {
    auto cat = std::make_shared<fake_catalog>();
    fake_node one{cat};
    fake_node two{cat};
    redis_migration_catalog_store a(one.hooks());
    redis_migration_catalog_store b(two.hooks());

    BOOST_REQUIRE(redis_migration_create(a, make_job("job"), 1000));
    auto first = redis_migration_claim(a, "job", "gateway-1", 1000, 30000);
    BOOST_REQUIRE(first);
    // The other front end sees it, held.
    auto seen = b.get("job");
    BOOST_REQUIRE(seen);
    BOOST_CHECK_EQUAL(seen->_job._lease._owner, "gateway-1");
    BOOST_CHECK(!redis_migration_claim(b, "job", "gateway-2", 2000, 30000));

    (void)redis_migration_record(a, "job", first->_lease._epoch, 2000, 30000,
                                 [](redis_migration_job& j) { j._position = 100; });
    // The lease runs out (front end one died): two takes over from the
    // checkpoint, and one's late write is refused.
    auto second = redis_migration_claim(b, "job", "gateway-2", 40000, 30000);
    BOOST_REQUIRE(second);
    BOOST_CHECK_EQUAL(second->_position, 100U);
    BOOST_CHECK_EQUAL(second->_lease._epoch, first->_lease._epoch + 1);
    BOOST_CHECK_THROW(redis_migration_record(a, "job", first->_lease._epoch, 40001, 30000,
                                             [](redis_migration_job& j) { j._position = 1; }),
                      redis_migration_lease_lost);
    // A pause asked on front end one reaches the worker on two.
    const auto asked =
        redis_migration_apply_control(a, "job", redis_migration_control::pause, 40002);
    BOOST_CHECK(asked._error.empty());
    BOOST_CHECK(!asked._moved);
    const auto signal = redis_migration_record(b, "job", second->_lease._epoch, 40003, 30000,
                                               [](redis_migration_job& j) { j._position = 200; });
    BOOST_CHECK((signal == redis_migration_signal::pause));
    auto paused = a.get("job");
    BOOST_REQUIRE(paused);
    BOOST_CHECK((paused->_job._state == redis_migration_state::paused));
    BOOST_CHECK_EQUAL(paused->_job._position, 200U);
}

BOOST_AUTO_TEST_CASE(a_catalog_without_a_leader_is_an_error_not_a_lost_write) {
    auto cat = std::make_shared<fake_catalog>();
    fake_node node{cat};
    auto h = node.hooks();
    h._write =
        [](const redis_catalog::batch&) -> std::variant<redis_catalog::write_outcome, std::string> {
        return std::string("ERR the catalog has no leader yet, retry");
    };
    redis_migration_catalog_store store(std::move(h));
    BOOST_CHECK_THROW((void)redis_migration_create(store, make_job("a"), 1000), std::runtime_error);
}
