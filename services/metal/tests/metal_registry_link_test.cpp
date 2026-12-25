// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 14: the admin API apart from the data layer
// (.kiro/specs/metal-host-lifecycle/ Requirement 15.3). The registry link
// a data member serves its front ends over the uplink, and the remote
// registry a front end apart reads and proposes through: proposals and
// their results round trip, client tokens still answer a retry with the
// first result, a read sends only what changed since the copy it holds,
// and nothing the link is sent can do more than refuse.

#define BOOST_TEST_MODULE metal_registry_link_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/registry_link.hpp>

#include <cstdint>
#include <optional>
#include <random>
#include <string>

namespace m = kythira::metal;

namespace {

/// A data member's registry and a front end's remote copy of it over a
/// "wire" that counts the bytes it carries, or is down.
struct world {
    m::local_registry data;
    bool up = true;
    std::size_t read_bytes = 0;
    std::int64_t now = 1'000'000;
    m::remote_registry front_end{
        [this](std::string_view method, std::string_view path,
               std::string body) -> std::optional<std::pair<unsigned, std::string>> {
            if (!up) {
                return std::nullopt;
            }
            const auto r = m::serve_registry_link(data, method, path, body);
            BOOST_TEST_REQUIRE(r.has_value());
            if (path == m::registry_read_path) {
                read_bytes += r->body.size();
            }
            return std::pair{r->status, r->body};
        }};

    auto command(m::registry_operation op, std::string token = {}) -> m::registry_command {
        return {.now_ms = ++now,
                .client_token = std::move(token),
                .actor = "operator",
                .op = std::move(op)};
    }

    auto host_command(const std::string& serial) -> m::register_host_command {
        m::register_host_command c;
        c.identity.macs = {"02:00:00:00:0c:0" + serial};
        c.identity.serial = "SIM-" + serial;
        c.power.driver = m::power_driver::simulated;
        c.boot_node = "bn-1";
        return c;
    }

    auto hosts_seen() -> std::size_t {
        std::size_t n = 0;
        BOOST_TEST_REQUIRE(
            front_end.read([&](const m::registry_state_machine<>& sm) { n = sm.hosts().size(); }));
        return n;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_front_end_apart_proposes_and_reads_its_own_writes) {
    world w;
    BOOST_TEST(w.front_end.held_index() == 0U);
    auto r = w.front_end.propose(w.command(m::put_boot_node_command{
        .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "boot.lan"}));
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->ok(), r->detail);

    r = w.front_end.propose(w.command(w.host_command("1"), "token-1"));
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST_REQUIRE(r->ok(), r->detail);
    const auto id = r->id;
    BOOST_TEST(w.hosts_seen() == 1U);
    BOOST_TEST(w.front_end.held_index() > 0U);

    // The same token answers the first result; a refusal comes back whole.
    const auto again = w.front_end.propose(w.command(w.host_command("1"), "token-1"));
    BOOST_TEST_REQUIRE(again.has_value());
    BOOST_TEST(again->id == id);
    const auto twice = w.front_end.propose(w.command(w.host_command("1")));
    BOOST_TEST_REQUIRE(twice.has_value());
    BOOST_TEST(!twice->ok());
    BOOST_TEST(!twice->detail.empty());
    BOOST_TEST(w.hosts_seen() == 1U);
}

BOOST_AUTO_TEST_CASE(a_read_sends_the_registry_only_when_it_changed) {
    world w;
    BOOST_TEST_REQUIRE(
        w.front_end
            .propose(w.command(m::put_boot_node_command{
                .id = "bn-1", .certificate_fingerprint = m::bytes(32, 1), .address = "boot.lan"}))
            .has_value());
    BOOST_TEST(w.hosts_seen() == 0U);
    const auto first = w.read_bytes;
    BOOST_TEST(first > 8U);
    const auto held = w.front_end.held_index();

    // Nothing applied since: the data member answers 204 and no bytes.
    BOOST_TEST(w.hosts_seen() == 0U);
    BOOST_TEST(w.read_bytes == first);
    BOOST_TEST(w.front_end.held_index() == held);

    // A change written beside data shows on the next read apart.
    BOOST_TEST_REQUIRE(w.data.propose(w.command(w.host_command("2"))).has_value());
    BOOST_TEST(w.hosts_seen() == 1U);
    BOOST_TEST(w.read_bytes > first);
    BOOST_TEST(w.front_end.held_index() > held);

    // No data member: no read and no proposal, rather than a stale copy.
    w.up = false;
    BOOST_TEST(!w.front_end.read([](const m::registry_state_machine<>&) {}));
    BOOST_TEST(!w.front_end.propose(w.command(w.host_command("3"))).has_value());
    w.up = true;
    BOOST_TEST(w.hosts_seen() == 1U);
}

BOOST_AUTO_TEST_CASE(the_link_refuses_what_it_cannot_serve) {
    m::local_registry data;
    const auto status = [&](std::string_view method, std::string_view path, std::string body) {
        const auto r = m::serve_registry_link(data, method, path, body);
        return r ? r->status : 0U;
    };
    BOOST_TEST(status("POST", m::registry_propose_path, "not a command") == 400U);
    BOOST_TEST(status("GET", m::registry_propose_path, "") == 405U);
    BOOST_TEST(status("GET", m::registry_read_path, "") == 405U);
    BOOST_TEST(status("POST", m::registry_read_path, "short") == 400U);
    BOOST_TEST(status("POST", "/kythira-metal/v1/registry/write", "") == 404U);
    BOOST_TEST(status("POST", "/kythira-metal/v1/boot/snapshot", "") == 0U);
    BOOST_TEST(status("POST", m::registry_read_path, "") == 200U);

    // Bytes that do not restore are no read at all on the front end.
    m::remote_registry garbled([](std::string_view, std::string_view,
                                  std::string) -> std::optional<std::pair<unsigned, std::string>> {
        return std::pair{200U, std::string(8, '\0') + "not a snapshot"};
    });
    BOOST_TEST(!garbled.read([](const m::registry_state_machine<>&) {}));
    BOOST_TEST(garbled.held_index() == 0U);
    BOOST_TEST(!garbled.propose({.now_ms = 1, .actor = "operator", .op = {}}).has_value());
}

// Seeded mutations of real proposals and read bodies: each answer is a
// status the link documents, and the registry stays readable.
BOOST_AUTO_TEST_CASE(seeded_mutations_through_the_link_only_refuse) {
    world w;
    const auto seed = std::random_device{}();
    BOOST_TEST_MESSAGE("seed " << seed);
    std::mt19937 rng(seed);
    std::vector<std::string> corpus;
    for (int i = 0; i < 4; ++i) {
        const auto bytes = m::encode_command(w.command(w.host_command(std::to_string(i))));
        corpus.push_back(m::registry_link_detail::as_text(bytes));
    }
    corpus.emplace_back(8, '\x01');
    for (int i = 0; i < 2000; ++i) {
        auto body = corpus[rng() % corpus.size()];
        const auto flips = 1 + (rng() % 4);
        for (std::uint32_t f = 0; f < flips && !body.empty(); ++f) {
            switch (rng() % 3) {
                case 0:
                    body[rng() % body.size()] = static_cast<char>(rng());
                    break;
                case 1:
                    body.resize(rng() % body.size());
                    break;
                default:
                    body.insert(body.begin() + static_cast<std::ptrdiff_t>(rng() % body.size()),
                                static_cast<char>(rng()));
            }
        }
        const auto path = (rng() % 2) == 0 ? m::registry_propose_path : m::registry_read_path;
        const auto r = m::serve_registry_link(w.data, "POST", path, body);
        BOOST_TEST_REQUIRE(r.has_value());
        BOOST_TEST((r->status == 200U || r->status == 204U || r->status == 400U), r->status);
    }
    BOOST_TEST(w.data.read([](const m::registry_state_machine<>&) {}));
}
