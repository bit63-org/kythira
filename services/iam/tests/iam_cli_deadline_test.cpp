// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira-iam keeps its per-request deadline (--timeout-secs) on every step
// (include/raft/beast_deadline.hpp).
//
// A synchronous Beast connect, handshake, write or read ignores
// `tcp_stream::expires_after()`, so the admin CLI pointed at a node that
// had moved waited out the kernel's SYN retries, about 127 s, and pointed
// at a node that accepted but never answered it hung for good, whatever
// --wait-secs said. The HSM chaos job showed the symptom first in another
// client (hsm_peer_deadline_test has the history).
//
// The two silent listeners of tests/silent_listener.hpp stand in for those
// nodes; the CLI runs as a process, as an operator runs it, and must give
// up with an error within --timeout-secs plus slack.

#define BOOST_TEST_MODULE iam_cli_deadline_test
#include <boost/test/unit_test.hpp>

#include "iam_node_test_support.hpp"
#include "silent_listener.hpp"

#include <chrono>
#include <string>

namespace {

using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
using kythira::testing::silent_listener;

/// The CLI's per-request timeout, and how long a run may take with it:
/// that plus process start-up and slack for a loaded runner, far below the
/// minutes a blocking call waited.
constexpr int k_timeout_secs = 1;
constexpr auto k_bound = 8s;

struct pki_dir {
    std::filesystem::path dir;
    kythira::iam::testing::test_pki_paths pki;

    pki_dir() {
        dir = std::filesystem::temp_directory_path() /
              ("iam_cli_deadline_" + std::to_string(::getpid()));
        std::filesystem::create_directories(dir);
        kythira::iam::testing::test_pki_options o;
        o.dir = dir;
        pki = kythira::iam::testing::write_test_pki(o);
    }
    ~pki_dir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    pki_dir(const pki_dir&) = delete;
    auto operator=(const pki_dir&) -> pki_dir& = delete;
    pki_dir(pki_dir&&) = delete;
    auto operator=(pki_dir&&) -> pki_dir& = delete;
};

/// `kythira-iam list-accounts` against `l`: it must fail within the bound.
void expect_cli_gives_up(const pki_dir& p, const silent_listener& l) {
    const auto start = clock_type::now();
    const auto [rc, out] = iam_node_testing::run_capture(
        {KYTHIRA_IAM_PATH, "--endpoint", "https://" + l.host_port(), "--cert",
         p.pki.admin_cert.string(), "--key", p.pki.admin_key.string(), "--ca", p.pki.ca.string(),
         "--wait-secs", "0", "--timeout-secs", std::to_string(k_timeout_secs), "list-accounts"},
        60s);
    const auto took =
        std::chrono::duration_cast<std::chrono::milliseconds>(clock_type::now() - start);
    BOOST_TEST_INFO("took " << took.count() << " ms; output: " << out);
    BOOST_TEST(rc != 0);
    BOOST_TEST(rc != -1);  // -1: run_capture had to kill it
    BOOST_TEST(out.find("cannot reach") != std::string::npos);
    BOOST_TEST(took < k_bound);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_dial_nothing_answers_ends_at_the_timeout) {
    const pki_dir p;
    const silent_listener l(true);
    expect_cli_gives_up(p, l);
}

BOOST_AUTO_TEST_CASE(a_node_that_never_answers_ends_at_the_timeout) {
    const pki_dir p;
    const silent_listener l(false);
    expect_cli_gives_up(p, l);
}

BOOST_AUTO_TEST_CASE(a_timeout_below_one_second_is_refused) {
    const pki_dir p;
    const auto [rc, out] = iam_node_testing::run_capture(
        {KYTHIRA_IAM_PATH, "--endpoint", "https://127.0.0.1:1", "--cert", p.pki.admin_cert.string(),
         "--key", p.pki.admin_key.string(), "--ca", p.pki.ca.string(), "--timeout-secs", "0",
         "list-accounts"},
        20s);
    BOOST_TEST_INFO("output: " << out);
    BOOST_TEST(rc != 0);
    BOOST_TEST(out.find("--timeout-secs") != std::string::npos);
}
