#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Cancel GitHub Actions runs whose result can no longer change a decision.

A run is stale when a newer run will test the same thing, or when its answer
would arrive before anyone can act on it. This script cancels four kinds:

  closed      a pull_request run whose branch no longer has an open PR.
  superseded  a pull_request run on a head the PR has moved past, or a push
              run on a branch where a newer push run of the same workflow is
              already waiting. Each run tests the whole tree at its commit,
              so the newer run covers everything the older one would have.
              On the default branch, though, only while that workflow has a
              finished result (success or failure) on it from the last
              --main-result-max-age-hours (6): otherwise the oldest running
              main run is left to finish. With the queue hours long, main
              had no finished CI run from 2026-11-28 to 11-30: each merge
              replaced the pending run, and the started one was cancelled
              as superseded before it got its runners.
  duplicate   a pull_request run of a workflow that a workflow_dispatch run
              also covers at the same commit (the dispatch run reports the
              same checks on that SHA), or the older of two pull_request runs
              of one workflow at one commit (a PR closed and reopened as a
              new one from the same branch).
  blocked     a pull_request run on a PR whose base is not the default
              branch: the PR cannot merge until the PR below it lands, and
              the merge procedure rebases it onto the default branch and
              pushes it then, which starts a fresh run anyway.

Never cancelled: workflow_dispatch and schedule runs (real-cloud runs,
measurements, nightly snapshots and audits are started on purpose and have
no newer twin), runs of the workflows named with --keep-workflow (the
cache prune that runs *because* a PR closed, and this script's own
workflow), and the run this script is executing in.

Usage:
  cancel_stale_runs.py --repo OWNER/NAME [--default-branch main]
                       [--keep-workflow PATH ...]
                       [--main-result-max-age-hours 6] [--apply]

Without --apply it only prints what it would cancel. Needs GH_TOKEN (or
GITHUB_TOKEN) with actions:write and pull-requests:read.

The decision logic (find_stale) is a pure function over the API's JSON, so
scripts/tests/test_cancel_stale_runs.py tests it without the network.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

# Statuses of a run that has not finished. GitHub's list endpoint filters
# by one status at a time, and a run whose jobs are partly running still
# reports "queued", so every one of these is fetched.
ACTIVE_STATUSES = ("queued", "in_progress", "pending", "waiting", "requested")

# Only these events are ever cancelled; everything else is left alone.
CANCELLABLE_EVENTS = ("pull_request", "push")


@dataclass(frozen=True)
class Decision:
    run_id: int
    kind: str
    reason: str


def _label(run: dict) -> str:
    return (f"{run.get('name', '?')} #{run['id']} "
            f"({run['event']} {run.get('head_branch')}@{run['head_sha'][:8]})")


def find_stale(runs: list[dict], open_prs: list[dict], default_branch: str,
               keep_workflows: set[str], own_run_id: int | None = None,
               recent_dispatches: list[dict] | None = None,
               main_results: dict[int, str] | None = None,
               now: str | None = None,
               main_result_max_age_hours: float = 6.0) -> list[Decision]:
    """Return the runs to cancel, oldest first.

    runs: active workflow runs as the REST API returns them.
    open_prs: open pull requests (only head.ref, head.sha, base.ref and
      number are read).
    recent_dispatches: finished workflow_dispatch runs that succeeded, so a
      dispatch that already covered a commit still marks the PR run there
      as a duplicate. Active dispatch runs come from `runs`.
    main_results: workflow_id -> ISO time its latest push run on the default
      branch finished with success or failure. A superseded default-branch
      push run is only cancelled when that time is within
      main_result_max_age_hours of `now` (ISO, default: the current time).
    """
    prs_by_head: dict[str, list[dict]] = {}
    for pr in open_prs:
        prs_by_head.setdefault(pr["head"]["ref"], []).append(pr)

    dispatch_cover = {
        (r["workflow_id"], r["head_sha"])
        for r in list(runs) + list(recent_dispatches or [])
        if r["event"] == "workflow_dispatch"
        and (r["status"] != "completed" or r.get("conclusion") == "success")
    }

    def cancellable(run: dict) -> bool:
        return (run["event"] in CANCELLABLE_EVENTS
                and run.get("path") not in keep_workflows
                and run["id"] != own_run_id
                and run["status"] != "completed")

    decisions: list[Decision] = []
    for run in sorted(runs, key=lambda r: (r["created_at"], r["id"])):
        if not cancellable(run):
            continue
        if run["event"] == "pull_request":
            prs = prs_by_head.get(run.get("head_branch") or "", [])
            if not prs:
                decisions.append(Decision(run["id"], "closed",
                                          f"{_label(run)}: no open PR from this branch"))
                continue
            if all(pr["head"]["sha"] != run["head_sha"] for pr in prs):
                heads = ", ".join(f"#{pr['number']} at {pr['head']['sha'][:8]}" for pr in prs)
                decisions.append(Decision(run["id"], "superseded",
                                          f"{_label(run)}: PR moved on ({heads})"))
                continue
            if (run["workflow_id"], run["head_sha"]) in dispatch_cover:
                decisions.append(Decision(run["id"], "duplicate",
                                          f"{_label(run)}: a workflow_dispatch run covers this commit"))
                continue
            newer_twin = any(
                o["id"] != run["id"] and o["event"] == "pull_request"
                and o["workflow_id"] == run["workflow_id"]
                and o["head_sha"] == run["head_sha"]
                and (o["created_at"], o["id"]) > (run["created_at"], run["id"])
                for o in runs)
            if newer_twin:
                decisions.append(Decision(run["id"], "duplicate",
                                          f"{_label(run)}: a newer run of this workflow tests the same commit"))
                continue
            if all(pr["base"]["ref"] != default_branch for pr in prs):
                bases = ", ".join(f"#{pr['number']} onto {pr['base']['ref']}" for pr in prs)
                decisions.append(Decision(run["id"], "blocked",
                                          f"{_label(run)}: stacked ({bases}); reruns when rebased onto {default_branch}"))
                continue
        else:  # push
            if run.get("head_branch") == default_branch and not _recent(
                    (main_results or {}).get(run["workflow_id"]), now,
                    main_result_max_age_hours):
                # No recent finished result on the default branch: let this
                # run finish. GitHub still collapses the newer ones into a
                # single pending run behind it.
                continue
            newer = [o for o in runs
                     if o["event"] == "push" and o["status"] != "completed"
                     and o.get("head_branch") == run.get("head_branch")
                     and o["workflow_id"] == run["workflow_id"]
                     and (o["created_at"], o["id"]) > (run["created_at"], run["id"])]
            if newer:
                n = max(newer, key=lambda o: (o["created_at"], o["id"]))
                decisions.append(Decision(run["id"], "superseded",
                                          f"{_label(run)}: newer push run #{n['id']} at {n['head_sha'][:8]}"))
    return decisions


def _parse(ts: str) -> dt.datetime:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _recent(finished_at: str | None, now: str | None, max_age_hours: float) -> bool:
    if not finished_at:
        return False
    current = _parse(now) if now else dt.datetime.now(dt.timezone.utc)
    return current - _parse(finished_at) <= dt.timedelta(hours=max_age_hours)


class GitHub:
    def __init__(self, repo: str, token: str, api: str = "https://api.github.com"):
        self._repo = repo
        self._token = token
        self._api = api.rstrip("/")

    def _request(self, method: str, path: str) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{self._api}/repos/{self._repo}{path}", method=method,
            headers={"Authorization": f"Bearer {self._token}",
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                return resp.status, json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            return e.code, {}

    def _pages(self, path: str, key: str | None, limit: int = 10) -> list[dict]:
        out: list[dict] = []
        sep = "&" if "?" in path else "?"
        for page in range(1, limit + 1):
            status, body = self._request("GET", f"{path}{sep}per_page=100&page={page}")
            if status != 200:
                raise RuntimeError(f"GET {path} answered {status}")
            items = body[key] if key else body
            out.extend(items)
            if len(items) < 100:
                break
        return out

    def active_runs(self) -> list[dict]:
        seen: dict[int, dict] = {}
        for status in ACTIVE_STATUSES:
            for run in self._pages(f"/actions/runs?status={status}", "workflow_runs"):
                seen[run["id"]] = run
        return list(seen.values())

    def recent_dispatches(self) -> list[dict]:
        return self._pages("/actions/runs?event=workflow_dispatch&status=success",
                           "workflow_runs", limit=1)

    def last_result(self, workflow_id: int, branch: str) -> str | None:
        """When the newest push run on `branch` that passed or failed ended."""
        status, body = self._request(
            "GET", f"/actions/workflows/{workflow_id}/runs?branch={branch}"
                   f"&event=push&status=completed&per_page=50")
        if status != 200:
            raise RuntimeError(f"GET runs of workflow {workflow_id} answered {status}")
        for r in body["workflow_runs"]:
            if r.get("conclusion") in ("success", "failure"):
                return r["updated_at"]
        return None

    def open_prs(self) -> list[dict]:
        return self._pages("/pulls?state=open", None)

    def cancel(self, run_id: int) -> int:
        status, _ = self._request("POST", f"/actions/runs/{run_id}/cancel")
        return status


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--default-branch", default="main")
    p.add_argument("--keep-workflow", action="append", default=[],
                   help="workflow path (.github/workflows/x.yml) never to cancel")
    p.add_argument("--main-result-max-age-hours", type=float, default=6.0,
                   help="cancel a superseded default-branch run only if the "
                        "workflow finished there this recently")
    p.add_argument("--apply", action="store_true", help="cancel; default is a dry run")
    args = p.parse_args(argv)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GH_TOKEN or GITHUB_TOKEN must be set", file=sys.stderr)
        return 2
    gh = GitHub(args.repo, token)
    own = os.environ.get("GITHUB_RUN_ID")

    runs = gh.active_runs()
    main_results = {
        wf: gh.last_result(wf, args.default_branch)
        for wf in {r["workflow_id"] for r in runs
                   if r["event"] == "push" and r.get("head_branch") == args.default_branch}}
    decisions = find_stale(runs, gh.open_prs(), args.default_branch,
                           set(args.keep_workflow), int(own) if own else None,
                           gh.recent_dispatches(), main_results,
                           main_result_max_age_hours=args.main_result_max_age_hours)
    print(f"{len(runs)} active runs, {len(decisions)} stale")
    failed = 0
    for d in decisions:
        if not args.apply:
            print(f"would cancel [{d.kind}] {d.reason}")
            continue
        status = gh.cancel(d.run_id)
        # 409: it finished (or was cancelled) since it was listed.
        if status in (202, 409):
            print(f"cancelled [{d.kind}] {d.reason}" if status == 202
                  else f"already finished [{d.kind}] {d.reason}")
        else:
            failed += 1
            print(f"::warning::cancel of run {d.run_id} answered {status}: {d.reason}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
