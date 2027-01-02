#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Tests for scripts/cancel_stale_runs.py's decision logic (no network).

Run: python3 scripts/tests/test_cancel_stale_runs.py
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cancel_stale_runs import find_stale, run_has_started  # noqa: E402

CI = 1
MOD = 2
PRUNE = ".github/workflows/prune-actions-caches.yml"
REAPER = ".github/workflows/cancel-stale-runs.yml"

_next_id = [100]


def run(event, branch, sha, created, wf=CI, status="queued", path=".github/workflows/ci.yml",
        conclusion=None, rid=None):
    _next_id[0] += 1
    return {"id": rid or _next_id[0], "name": f"wf{wf}", "event": event, "head_branch": branch,
            "head_sha": sha * 5, "created_at": created, "workflow_id": wf, "status": status,
            "path": path, "conclusion": conclusion}


def pr(number, head, sha, base="main"):
    return {"number": number, "head": {"ref": head, "sha": sha * 5}, "base": {"ref": base}}


def kinds(decisions):
    return {d.run_id: d.kind for d in decisions}


KEEP = {PRUNE, REAPER}


class FindStale(unittest.TestCase):
    def test_current_pr_run_on_main_base_is_kept(self):
        r = run("pull_request", "a", "aaaaaaaa", "T1")
        self.assertEqual(find_stale([r], [pr(1, "a", "aaaaaaaa")], "main", KEEP), [])

    def test_closed_pr_run_is_cancelled(self):
        r = run("pull_request", "gone", "aaaaaaaa", "T1")
        self.assertEqual(kinds(find_stale([r], [], "main", KEEP)), {r["id"]: "closed"})

    def test_old_head_is_superseded(self):
        r = run("pull_request", "a", "aaaaaaaa", "T1")
        self.assertEqual(kinds(find_stale([r], [pr(1, "a", "bbbbbbbb")], "main", KEEP)),
                         {r["id"]: "superseded"})

    def test_stacked_pr_is_blocked(self):
        r = run("pull_request", "child", "cccccccc", "T1")
        prs = [pr(2, "child", "cccccccc", base="parent")]
        self.assertEqual(kinds(find_stale([r], prs, "main", KEEP)), {r["id"]: "blocked"})

    def test_branch_with_one_pr_on_main_is_not_blocked(self):
        r = run("pull_request", "x", "cccccccc", "T1")
        prs = [pr(2, "x", "cccccccc", base="parent"), pr(3, "x", "cccccccc")]
        self.assertEqual(find_stale([r], prs, "main", KEEP), [])

    def test_dispatch_on_same_commit_makes_pr_run_a_duplicate(self):
        p = run("pull_request", "a", "aaaaaaaa", "T1", wf=MOD)
        d = run("workflow_dispatch", "a", "aaaaaaaa", "T2", wf=MOD)
        other = run("pull_request", "a", "aaaaaaaa", "T1", wf=CI)
        got = kinds(find_stale([p, d, other], [pr(1, "a", "aaaaaaaa")], "main", KEEP))
        self.assertEqual(got, {p["id"]: "duplicate"})

    def test_successful_finished_dispatch_counts_failed_does_not(self):
        p = run("pull_request", "a", "aaaaaaaa", "T1", wf=MOD)
        ok = run("workflow_dispatch", "a", "aaaaaaaa", "T0", wf=MOD, status="completed",
                 conclusion="success")
        bad = dict(ok, conclusion="failure")
        prs = [pr(1, "a", "aaaaaaaa")]
        self.assertEqual(kinds(find_stale([p], prs, "main", KEEP, recent_dispatches=[ok])),
                         {p["id"]: "duplicate"})
        self.assertEqual(find_stale([p], prs, "main", KEEP, recent_dispatches=[bad]), [])

    def test_older_twin_pr_run_is_a_duplicate(self):
        old = run("pull_request", "a", "aaaaaaaa", "T1")
        new = run("pull_request", "a", "aaaaaaaa", "T2")
        self.assertEqual(kinds(find_stale([new, old], [pr(1, "a", "aaaaaaaa")], "main", KEEP)),
                         {old["id"]: "duplicate"})

    def test_started_main_run_is_never_cancelled(self):
        old = run("push", "main", "11111111", "T1", status="in_progress")
        new = run("push", "main", "22222222", "T2", status="pending")
        mod = run("push", "main", "11111111", "T1", wf=MOD, status="in_progress")
        mod_new = run("push", "main", "22222222", "T2", wf=MOD, status="queued")
        self.assertEqual(find_stale([old, new, mod, mod_new], [], "main", KEEP), [])

    def test_queued_main_run_with_a_started_job_is_never_cancelled(self):
        # 2026-12-31: run 53031264744 reported "queued" (its hosted jobs
        # done, its bit63 jobs waiting) after 1 h 39 min of building, and
        # was cancelled as superseded. A run counts as started by its jobs.
        building = run("push", "main", "11111111", "T1", status="queued")
        waiting = run("push", "main", "22222222", "T2", status="queued")
        newest = run("push", "main", "33333333", "T3", status="pending")
        asked = []

        def started(r):
            asked.append(r["id"])
            return r["id"] == building["id"]

        got = kinds(find_stale([building, waiting, newest], [], "main", KEEP, started=started))
        self.assertEqual(got, {waiting["id"]: "superseded"})
        self.assertNotIn(newest["id"], asked)  # nothing supersedes it

    def test_started_check_is_not_asked_of_pr_or_other_branch_runs(self):
        old = run("push", "release", "11111111", "T1", status="queued")
        new = run("push", "release", "22222222", "T2", status="pending")
        p = run("pull_request", "a", "aaaaaaaa", "T1")
        got = kinds(find_stale([old, new, p], [pr(1, "a", "bbbbbbbb")], "main", KEEP,
                               started=lambda r: self.fail(f"asked about {r['id']}")))
        self.assertEqual(got, {old["id"]: "superseded", p["id"]: "superseded"})

    def test_run_has_started(self):
        ran = {"status": "completed", "conclusion": "success", "started_at": "T",
               "steps": [{"name": "x"}]}
        skipped = {"status": "completed", "conclusion": "skipped", "started_at": "T",
                   "steps": []}
        cancelled_unstarted = {"status": "completed", "conclusion": "cancelled",
                               "started_at": "T", "steps": []}
        queued = {"status": "queued", "conclusion": None, "started_at": "T", "steps": []}
        running = {"status": "in_progress", "conclusion": None, "started_at": "T",
                   "steps": []}
        self.assertFalse(run_has_started([]))
        self.assertFalse(run_has_started([skipped, cancelled_unstarted, queued]))
        self.assertTrue(run_has_started([skipped, queued, ran]))
        self.assertTrue(run_has_started([queued, running]))

    def test_superseded_main_run_that_has_not_started_is_cancelled_per_workflow(self):
        running = run("push", "main", "11111111", "T1", status="in_progress")
        waiting = run("push", "main", "22222222", "T2", status="queued")
        newest = run("push", "main", "33333333", "T3", status="pending")
        mod = run("push", "main", "22222222", "T2", wf=MOD, status="queued")
        got = kinds(find_stale([running, waiting, newest, mod], [], "main", KEEP))
        self.assertEqual(got, {waiting["id"]: "superseded"})

    def test_started_push_run_on_another_branch_is_superseded(self):
        old = run("push", "release", "11111111", "T1", status="in_progress")
        new = run("push", "release", "22222222", "T2", status="pending")
        self.assertEqual(kinds(find_stale([old, new], [], "main", KEEP)),
                         {old["id"]: "superseded"})

    def test_dispatch_schedule_kept_workflows_and_self_are_never_cancelled(self):
        d = run("workflow_dispatch", "gone", "aaaaaaaa", "T1")
        s = run("schedule", "main", "aaaaaaaa", "T1")
        prune = run("pull_request", "gone", "aaaaaaaa", "T1", path=PRUNE)
        me = run("pull_request", "gone", "aaaaaaaa", "T1", path=".github/workflows/x.yml")
        self.assertEqual(find_stale([d, s, prune, me], [], "main", KEEP, own_run_id=me["id"]), [])

    def test_completed_runs_are_ignored(self):
        r = run("pull_request", "gone", "aaaaaaaa", "T1", status="completed")
        self.assertEqual(find_stale([r], [], "main", KEEP), [])

    def test_decisions_are_oldest_first(self):
        b = run("pull_request", "gone", "aaaaaaaa", "T2")
        a = run("pull_request", "gone", "aaaaaaaa", "T1", wf=MOD)
        self.assertEqual([d.run_id for d in find_stale([b, a], [], "main", KEEP)],
                         [a["id"], b["id"]])


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/cancel-stale-runs.yml"


class WorkflowTest(unittest.TestCase):
    """The workflow runs the default branch's canceller, not the PR's.

    A pull_request run checks out the PR merged into its base; for a
    stacked PR that base is another PR's branch, whose canceller can be
    older than main's. On 2027-01-01 such a run cancelled a started main
    run with rules main had already replaced.
    """

    def steps(self) -> list[str]:
        text = WORKFLOW.read_text()
        return text.split("\n      - name: ")[1:]

    def test_cancel_step_runs_the_default_branch_checkout(self):
        steps = self.steps()
        checkout = [s for s in steps
                    if "ref: ${{ github.event.repository.default_branch }}" in s]
        self.assertEqual(len(checkout), 1, "one checkout of the default branch")
        self.assertIn("path: default-branch", checkout[0])
        cancel = [s for s in steps if s.startswith("Cancel\n")]
        self.assertEqual(len(cancel), 1)
        self.assertIn("python3 default-branch/scripts/cancel_stale_runs.py", cancel[0])
        self.assertNotIn("python3 scripts/cancel_stale_runs.py", cancel[0])
        self.assertLess(steps.index(checkout[0]), steps.index(cancel[0]))


if __name__ == "__main__":
    unittest.main()
