#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Fixture tests for scripts/check_duplicate_raft_bundles.py.

Each test writes a miniature tree (a canonical header under tests/support/
and one test file) into a temporary directory and runs the checker on it,
so the cases document what the checker treats as the same bundle.

Run: python3 scripts/tests/test_check_duplicate_raft_bundles.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER = HERE.parent / "check_duplicate_raft_bundles.py"

CANONICAL = textwrap.dedent(
    """\
    #pragma once
    namespace kythira::test_bundles {
    struct sim_kv {
        using node_id_type = std::uint64_t;
        using network_client_type = kythira::testing::fabric_client;
        using state_machine_type = kythira::test_key_value_state_machine<node_id_type>;
        using append_entries_request_type = kythira::append_entries_request<node_id_type>;
    };
    struct sim_kv_learner : sim_kv {
        using quorum_manager_type = kythira::no_op_quorum_manager<node_id_type>;
    };
    }  // namespace kythira::test_bundles
    """
)

SIM_KV_BODY = """\
    using node_id_type = std::uint64_t;
    using network_client_type = kythira::testing::fabric_client;
    using state_machine_type = kythira::test_key_value_state_machine<node_id_type>;
    using append_entries_request_type = kythira::append_entries_request<node_id_type>;
"""


def run(test_source: str) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "tests" / "support").mkdir(parents=True)
        (root / "tests" / "support" / "raft_bundles.hpp").write_text(CANONICAL)
        (root / "tests" / "some_test.cpp").write_text(textwrap.dedent(test_source))
        proc = subprocess.run(
            [sys.executable, str(CHECKER), "--root", str(root), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout


class DuplicateBundleTests(unittest.TestCase):
    def assert_duplicate_of(self, source: str, canonical: str) -> None:
        rc, out = run(source)
        self.assertEqual(rc, 1, out)
        self.assertIn("file=tests/some_test.cpp", out)
        self.assertIn(f"kythira::test_bundles::{canonical};", out)

    def assert_clean(self, source: str) -> None:
        rc, out = run(source)
        self.assertEqual(rc, 0, out)
        self.assertIn("0 duplicate(s)", out)

    def test_word_for_word_copy_is_reported(self) -> None:
        self.assert_duplicate_of("struct test_types {\n" + SIM_KV_BODY + "};\n", "sim_kv")

    def test_comments_whitespace_and_using_declarations_do_not_hide_a_copy(self) -> None:
        self.assert_duplicate_of(
            """\
            using kythira::testing::fabric_client;
            struct test_types {
                // the node ids
                using node_id_type   =   std::uint64_t;
                using network_client_type = fabric_client;
                using state_machine_type =
                    kythira::test_key_value_state_machine< node_id_type >;
                using append_entries_request_type = kythira::append_entries_request<node_id_type>;
            };
            """,
            "sim_kv",
        )

    def test_file_aliases_are_resolved(self) -> None:
        self.assert_duplicate_of(
            """\
            using sm = kythira::test_key_value_state_machine<node_id_type>;
            struct test_types {
                using node_id_type = std::uint64_t;
                using network_client_type = kythira::testing::fabric_client;
                using state_machine_type = sm;
                using append_entries_request_type = kythira::append_entries_request<node_id_type>;
            };
            """,
            "sim_kv",
        )

    def test_a_derived_canonical_bundle_compares_as_its_full_member_list(self) -> None:
        self.assert_duplicate_of(
            "struct test_types {\n"
            + SIM_KV_BODY
            + "    using quorum_manager_type = kythira::no_op_quorum_manager<node_id_type>;\n};\n",
            "sim_kv_learner",
        )

    def test_a_different_member_is_not_reported(self) -> None:
        self.assert_clean(
            """\
            struct test_types {
                using node_id_type = std::uint64_t;
                using network_client_type = kythira::testing::fabric_client;
                using state_machine_type = my_state_machine;
                using append_entries_request_type = kythira::append_entries_request<node_id_type>;
            };
            """
        )

    def test_an_extra_member_is_not_reported(self) -> None:
        self.assert_clean(
            "struct test_types {\n"
            + SIM_KV_BODY
            + "    using peer_discovery_type = preset_peer_discovery;\n};\n"
        )

    def test_the_allow_marker_skips_a_bundle(self) -> None:
        self.assert_clean(
            "// raft-bundle-check: allow compiled with FIU_ENABLE\nstruct test_types {\n"
            + SIM_KV_BODY
            + "};\n"
        )

    def test_a_bundle_with_a_preprocessor_choice_is_skipped(self) -> None:
        self.assert_clean(
            """\
            struct test_types {
                using node_id_type = std::uint64_t;
                using network_client_type = kythira::testing::fabric_client;
            #ifdef OTHER_MACHINE
                using state_machine_type = other_machine;
            #else
                using state_machine_type = kythira::test_key_value_state_machine<node_id_type>;
            #endif
                using append_entries_request_type = kythira::append_entries_request<node_id_type>;
            };
            """
        )

    def test_an_alias_to_the_canonical_bundle_is_not_a_copy(self) -> None:
        self.assert_clean("using test_types = kythira::test_bundles::sim_kv;\n")


if __name__ == "__main__":
    unittest.main()
