# CI build caches

This repository keeps two build caches, and they cache different things. A
third, the clang-tidy result cache, shares their bucket; see
[clang-tidy result cache](#clang-tidy-result-cache).

| | vcpkg binary cache | compiler cache |
|---|---|---|
| What one entry is | one **built port** — Folly, gRPC, OpenSSL … | one **object file** from this project's own source |
| Keyed by | vcpkg's ABI hash: port version, triplet, compiler, features, patches, and every dependency's hash | the preprocessed translation unit and the full compiler invocation |
| A hit saves | the port's whole build, minutes to tens of minutes | one compile, milliseconds to seconds |
| There are | a few hundred | tens of thousands |
| Backend | vcpkg's `x-aws` | sccache's `s3` |

Both live in one OCI Object Storage bucket, reached through OCI's Amazon S3
Compatibility API. The spec is `.kiro/specs/oci-build-cache/`; this document
is the operator's view of it.

There is a third cache that is not in the bucket and stays where it is: the
`vcpkg_installed/` **tree** cache, an `actions/cache` entry holding the whole
installed tree keyed on `hashFiles('vcpkg.json', 'vcpkg-overlays/**')`. It is
the L1 in front of the binary cache's L2 — a hit skips the vcpkg invocation
entirely.

## Layout

```
<bucket>/
  vcpkg/x64-linux/<abi-hash>.zip      lifecycle: delete after 90 days unmodified
  vcpkg/arm64-linux/<abi-hash>.zip
  sccache/<h>/<h>/<h>/<hash>          lifecycle: delete after 30 days unmodified
  clang-tidy/<key>                    lifecycle: delete after 30 days unmodified
```

The triplets are kept apart by prefix for the same reason `runner.arch` is
part of the tree-cache keys: an arm64 job must not be able to restore an
x86_64 build.

There is deliberately **no** per-leg or per-compiler prefix under `sccache/`.
sccache's key already covers the compiler binary and every flag, so entries
from g++-13 and clang++-18, x64 and arm64, Release and coverage cannot
collide, and one prefix keeps the lifecycle rule and the audit simple.

What the key must **not** cover is where the runner checked the tree out.
The action exports `SCCACHE_BASEDIRS=$GITHUB_WORKSPACE`, so sccache strips
the checkout's absolute path from the preprocessed source before hashing
it. Without that, a GitHub-hosted runner (`/home/runner/work/...`) and a
self-hosted one (`/home/runner/_work/...`) building the same commit share
almost nothing: 6 hits in 91 compiles was measured on a bit63 job.

The 30/90 asymmetry is the point of having two rules: a vcpkg archive is
minutes of build per object and there are few of them; an sccache object is
seconds and there are tens of thousands.

## Who may write

**Code on `main`, and pull requests from branches of this repository.**
Concretely: a `push` to `main`, a `schedule` run (which always runs on the
default branch), and a `workflow_dispatch` whose ref *is* `main` write with
the read-write key. A `pull_request` whose head branch is in this repository
(any author, any base) writes with the separate create-only **pr** key, added
on 2026-11-06. Everything else — a fork's pull request, a push to another
branch, and a dispatch aimed at a feature branch — reads.

The pr key can create objects but **cannot overwrite** them. Every cache in
the bucket (sccache, vcpkg, the clang-tidy result cache) is content-addressed,
so a writer only ever needs to add a name that is absent; withholding
overwrite means a pull request can add entries but never replace one `main`
wrote. A refused overwrite (a race with `main` on the same key) is a logged
write error, not a failure. The single exception is `sccache/.sccache_check`, the fixed
probe object sccache rewrites on every server start: refused, sccache would
mark the whole cache read-only for the run, so the pr key may overwrite that
one name. The residual risk, a PR adding an entry under a
key `main` has not computed yet, is accepted because only people who can push
branches here can open such a PR. `pull_request_target` is never used for
this: it would hand the key to a fork's code.

The ref is pinned in every writer pattern, which is what makes the two added
events safe: a dispatch names its own ref, so trusting the event alone would
let any branch write.

This is enforced three times:

1. `.github/actions/oci-build-cache/` picks the read-write key for
   `push:main`, `schedule:main` and `workflow_dispatch:main`, the pr key for
   a `pull_request` whose `pull_request.head.repo.full_name` equals
   `GITHUB_REPOSITORY`, and the read-only key for everything else. The match
   on `main` is exact; `main-experiment` gets the read-only key. It also
   exports `OCI_BUILD_CACHE_MODE` (`readwrite` or `read`) for other consumers
   of the same credentials.
2. The read-write key is not a repository secret. It is an environment
   secret of `build-cache-write`, whose deployment branches are `main` only,
   and a job joins that environment only when it runs on `main`. The case
   statement above runs in a workflow file the branch itself controls, so on
   its own it stops honest mistakes, not a branch pusher who edits the
   workflow to hand the read-write key to a feature branch; GitHub refuses
   that job the environment, and with it the key. A job on `main` that runs
   in another environment (the `real-cloud-tests.yml` provider jobs) does not
   receive the key either, and reads with the read-only one.
3. IAM refuses the rest. `kythira-build-cache-ro` holds `OBJECT_READ` and
   `OBJECT_INSPECT` and nothing else, and `kythira-build-cache-pr` adds only
   `OBJECT_CREATE`, so a bug in that case statement is answered with a 403 by
   the service rather than by poisoning a cache other builds trust. The pr
   key is a repository secret, so any branch's workflow can read it; what
   bounds it is that IAM policy, not GitHub.

`OBJECT_DELETE` is granted to **nobody**. Expiry is the lifecycle policy's
job, so a leaked key can at worst add to the cache.

### The trade-off, stated

Since 2026-11-06 this applies to fork pull requests only; a same-repository
pull request banks what it builds with the pr key.

A pull request that changes `vcpkg.json` or an overlay port builds its new
ports from source on **every one of its runs** until it merges, because it may
not write what it built. That is the cost of not letting a pull request poison
what `main` builds with, it is bounded by the tree-cache L1 (which PR runs do
still write), and it is exactly what such a PR does today whenever the Actions
cache has evicted its entry.

## Absence is a no-op

Nothing here is a build dependency. With the bucket deleted, the secrets
removed, or the endpoint unreachable:

- sccache's server fails to start, the leg's Configure step is passed no
  launcher, and the build compiles everything itself.
- vcpkg warns per port and builds those ports from source.
- The job goes green.

A fork's pull request has no secrets at all; the action reports
`enabled=false` and the run proceeds without either cache.

## What it is worth

Measured on this repository, not estimated —
`.kiro/specs/oci-build-cache/tasks.md` Task 1 has the full tables and the run
ids.

| | no cache | warm cache |
|---|---:|---:|
| `gcp-sdk-build` dependency install | 163.4 min | **6.5 min** |
| Other legs' dependency install | 69–99 min | **4–7 min** |
| `Full suite (stdexec)` Build | 170.3 min | **3.0 min** |
| `Full suite (boost)` Build | 80.9 min | **3.6 min** |
| `Build & Test` Builds | 36–60 min | **2.2–4.1 min** |
| sccache hit rate | — | **99.8–100%** |
| Ports built from source | all of them | **zero** |

Two caveats that matter more than the headline:

- **A cold cache costs nothing measurable.** Populating it moved build wall
  clocks by −2% to +6%, at 0.050 s average per cache write. You do not pay to
  fill it; you simply stop paying to rebuild.
- **The comparison is anchored.** `ion-serializer-build` is deliberately left
  without a binary cache, and it took 97.9, 97.8 and 92.2 minutes across the
  three runs the table is drawn from. When every cached leg drops by an order
  of magnitude and the uncached one does not move, the runners were not merely
  having a good day.

Every compile is cacheable: across 3,856 compiles spanning Release,
ThreadSanitizer and coverage builds, on two compilers and two architectures,
sccache reported **zero** non-cacheable calls. The `kythira_test_pch`
precompiled header does not defeat it, and neither does
`-fprofile-instr-generate` — the coverage leg cached 542 of 542 objects and
still passed its coverage floor, so cached instrumentation produces valid
coverage rather than merely fast builds.

## Reading the statistics

Every leg runs `sccache --show-stats` after its build with `if: always()`,
into the job summary. What to look at:

- **Cache hits over cacheable requests.** The threshold is 90% on a second
  consecutive `push` run to `main`. Below that, something is changing the
  compiler invocation between runs.
- **Non-cacheable requests, with sccache's own reason string.** A count equal
  to the number of `kythira_test_pch` users means the precompiled header is
  defeating the cache and the compiler cache is covering nothing that matters.
- **Cache write errors.** Should now be **zero everywhere**, and are worth
  investigating wherever they are not. The action sets
  `SCCACHE_S3_RW_MODE=READ_ONLY` alongside the read-only key, so a job that
  cannot write no longer tries: previously a read-only leg logged one write
  error per cache miss (558 of them on the 2026-09-14 real-cloud run) and
  that noise was written off as expected, which left nothing to read the
  number against. On a writer leg they were always a real problem; now they
  are on every leg.
- **Cache read/write bytes.** These are the egress figures the cost estimate
  in `doc/sccache_dogfood_cost_estimate.md` says to falsify first.

For vcpkg, the "Bootstrap vcpkg and install dependencies" step should show
zero ports built from source on a warm bucket. A port building from source
there means its ABI hash changed — a compiler bump, a new feature, an edited
overlay patch — or that the cache could not be reached, and the log says
which.

## Operating it

All three scripts live in `scripts/oci-build-cache/` and are run by an
operator, never by CI. They need the OCI CLI and `jq`.

```bash
# See what would be created; this is the default and it changes nothing.
scripts/oci-build-cache/provision.sh

# Create it. Prints the two customer secret keys ONCE, with the gh commands
# to set them. They are never written to disk.
scripts/oci-build-cache/provision.sh --apply

# What exists now, what it costs, and whether anything unexpected wears this
# spec's tag. Exit 1 means a leak, or a leak query that could not run.
scripts/oci-build-cache/audit.sh

# Prove the audit can fail before trusting it. Stub mode needs no tenancy.
scripts/oci-build-cache/test-audit.sh
scripts/oci-build-cache/test-audit.sh --live
```

### Seeding the prefix from another one

Occasionally a leg needs objects it cannot produce itself — see the
writer-policy corner in `.kiro/specs/oci-build-cache/design.md`: a leg that
only ever passes on pull requests never writes, because PR runs hold the
read-only key. Objects can be copied between prefixes with the read-write key
alone; **no delete rights are involved**, so this does not weaken the
no-`OBJECT_DELETE` rule.

```bash
export AWS_ACCESS_KEY_ID=...            # the kythira-build-cache-rw key
export AWS_SECRET_ACCESS_KEY=...
export AWS_REGION=us-phoenix-1
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
EP=https://<namespace>.compat.objectstorage.<region>.oraclecloud.com

aws s3 cp s3://kythira-build-cache/<source-prefix>/ \
          s3://kythira-build-cache/sccache/ \
          --recursive --copy-props none --endpoint-url "$EP"
```

**`--copy-props none` is required.** Without it the CLI's multipart-copy path
calls `GetObjectTagging`, which OCI answers with
`NotImplemented: S3 Get Object tagging operation is not supported` — small
objects copy and large ones fail, leaving a partial seed that looks like a
successful one. Verify with a key-set difference rather than a count, since the
prefixes usually overlap:

```bash
aws s3 ls s3://kythira-build-cache/<source-prefix>/ --recursive --endpoint-url "$EP" \
  | awk '{print $4}' | sed 's#^<source-prefix>/##' | sort > /tmp/src.keys
aws s3 ls s3://kythira-build-cache/sccache/ --recursive --endpoint-url "$EP" \
  | awk '{print $4}' | sed 's#^sccache/##' | sort > /tmp/dst.keys
comm -23 /tmp/src.keys /tmp/dst.keys | wc -l     # must be 0
```

### Rotating a key

```bash
scripts/oci-build-cache/provision.sh --rotate rw    # or: ro, pr, both (rw+ro), all
```

It mints and prints the replacement **before** deleting the old key, so a
failure mid-rotation leaves a working credential rather than none. Set the new
values immediately — OCI returns a customer secret exactly once, and there is
no way to read it back:

```bash
gh secret set OCI_BUILD_CACHE_RW_ACCESS_KEY_ID     --env build-cache-write --body '...'
gh secret set OCI_BUILD_CACHE_RW_SECRET_ACCESS_KEY --env build-cache-write --body '...'
```

Rotating the **read-write** key between a push landing and the secret being
updated means `main` builds without a cache for those runs; nothing breaks.

### Repository configuration

| Kind | Name | Meaning |
|---|---|---|
| variable | `OCI_BUILD_CACHE_BUCKET` | bucket name |
| variable | `OCI_BUILD_CACHE_NAMESPACE` | Object Storage namespace, for the endpoint host |
| variable | `OCI_CI_REGION` | already exists; reused |
| environment | `build-cache-write` | deployment branches: `main` only; no reviewers |
| environment secret (`build-cache-write`) | `OCI_BUILD_CACHE_RW_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | `kythira-build-cache-rw`'s customer secret key |
| repository secret | `OCI_BUILD_CACHE_RO_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | `kythira-build-cache-ro`'s customer secret key |
| repository secret | `OCI_BUILD_CACHE_PR_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | `kythira-build-cache-pr`'s customer secret key (create-only) |

The read-write pair must **not** also exist as a repository secret: a
repository secret reaches every branch's jobs, which is exactly what the
environment exists to prevent.

A missing **variable** fails the job at the action, with an `::error::` naming
it. Missing **secrets** are the fork case and disable the caches instead.

## Self-hosted runners and the kythira cache

x86-64 jobs run on `bit63`, the bit63-org actions-runner-controller scale set on
Clark's rack server, and their caches live in the **kythira cache** on
new-reliant: a `redis_gateway_node` cluster with the HTTP front end on (see
[doc/redis-gateway.md](redis-gateway.md), "The disk-backed cache"). The OCI bucket
stays in service for every job that is not on that runner.

| Job | Runner | Cache |
|---|---|---|
| x86-64, push to main | `bit63` | kythira cache, and writes the bucket |
| x86-64, schedule / dispatch / same-repo PR, bit63 has room | `bit63` | kythira cache |
| x86-64, schedule / dispatch / same-repo PR, bit63 busy | `ubuntu-24.04` | OCI bucket (PR: create-only key) |
| x86-64, pull request from a fork | `ubuntu-24.04` | OCI, no secrets (off) |
| x86-64, rootless Podman legs (see below) | `ubuntu-24.04` | OCI bucket |
| arm64 | `ubuntu-24.04-arm` | OCI bucket |
| any job, after the kill switch below | `ubuntu-24.04` | OCI bucket |

**Forks never reach the rack.** The repository is public, and a self-hosted
runner executes whatever a pull request's workflow says. Every x86-64
`runs-on:` is the same expression,

```yaml
runs-on: ${{ (github.event.pull_request.head.repo.fork && 'ubuntu-24.04') || vars.KYTHIRA_X64_RUNNER || 'bit63' }}
```

so a fork's pull request always lands on a GitHub-hosted runner. The
runner picker ([ci_runner_pools.md](ci_runner_pools.md)) puts its own
choice in front of that expression for same-repository pull requests and
background runs, and only ever picks between `bit63` and `ubuntu-24.04`.

**Runner image.** The scale set runs the stock `actions-runner` image,
which lacks most of what GitHub's `ubuntu-24.04` image ships. Every x86-64
job calls `.github/actions/self-hosted-baseline` right after checkout; on a
self-hosted runner it installs Python and pip, jq, gh, the AWS CLI,
shellcheck, g++-13/14 and the usual archive and build tools, skipping any the
image already has, and on GitHub-hosted runners it does nothing. Baking those
into a custom runner image would only make that step faster. The step also
sets `TMPDIR` to `RUNNER_TEMP`: Docker runs in a dind sidecar that shares
only the work volume with the job, and bind mounts resolve on the daemon's
side, so fixtures a test writes to `/tmp` and mounts into a container would
not exist there. When the scale set mounts a memory-backed scratch volume
at `/home/runner/tmp` in both containers, `TMPDIR` points there instead:
the work volume's consumer NVMe takes ~9 ms per fsync under load, too slow
for the cache chunk store's fsync-heavy tests.

Finally it puts an `nproc` first on `PATH` that follows the host's load.
Every pod sees all of the host's CPUs, and the workflows build with
`-j"$(nproc)"`, so up to ten concurrent jobs each ran a full-width build
and the host thrashed. The shim reports the CPUs left idle (usable CPUs,
after any cgroup limit, minus the one-minute load average), clamped
between a floor of the usable CPUs divided by `KYTHIRA_RUNNER_SLOTS`
(default 10, the scale set's maximum) and a ceiling of half of them, so
a lone job runs wide and a full host shares. `nproc --all` and other
arguments still reach the real one. Do not add `ninja -l` on top: the
load average is the host's, so once it passes the CPU count every job's
ninja drops to one compile at a time at once. That was tried, and a cold
g++-13 leg ran out its 3-hour timeout at about one compile at a time.

**Rootless Podman stays on GitHub.** Inside an ARC pod, `newuidmap`
cannot write a user namespace's `uid_map` (`Operation not permitted`), so
rootless Podman cannot start there. The `podman` leg of every
`matrix.runtime` job puts `(matrix.runtime == 'podman' && 'ubuntu-24.04')`
first in its `runs-on:`, and "DynamoDB module on and off", which runs its
Podman scenarios inline after the Docker ones, is pinned to `ubuntu-24.04`.
The `docker` legs use the pod's dind daemon on `bit63`.

**Kill switch.** Set the repository variable `KYTHIRA_X64_RUNNER` to
`ubuntu-24.04` and every x86-64 job goes back to GitHub-hosted runners on
its next run, with the OCI bucket as its cache; delete the variable to
return to `bit63`. No commit is needed either way.

**Backend choice.** `.github/actions/oci-build-cache` tries the kythira
cache first, and only when the job is on a self-hosted runner and
`KYTHIRA_BUILD_CACHE_URL` is set. It probes each listed node in turn with one
authenticated `GET` of `sccache/.sccache_check` and uses the first that
answers 200 or 404. If none does (all unreachable, or 401/403 from a wrong
secret) it warns and falls back to the bucket, so the cache is
still never a build dependency. With the kythira cache selected:

- sccache uses its WebDAV backend (`SCCACHE_WEBDAV_*`), at `<url>/sccache`,
  and behind it the bucket's `sccache/`, through sccache's multi-level
  chain (`SCCACHE_MULTILEVEL_CHAIN=webdav,s3`). Main writes that bucket
  level with the read-write key; every other job reads it with the
  read-only key. Main has to: pull requests overflow to GitHub-hosted
  runners when bit63 is busy, those cannot reach the kythira cache, and
  with main on bit63 nothing else refreshes the bucket's x86-64 entries.
  sccache 0.17 also treated the whole chain as read-only once any level
  was, so with the bucket read-only main wrote nothing to the kythira cache
  either (December 3, 2026: 130 misses, 130 cache write errors). The pin
  is now 0.20.1, where a chain with any writable level is writable. Pull requests only read the kythira
  cache, so until main has filled it they would otherwise compile
  everything from scratch: #943's g++-13 leg got 0 hits in 466 compiles
  and timed out. On main, a hit in the bucket is copied back into the
  kythira cache;
- vcpkg uses its `http` source at `<url>/vcpkg/<triplet>/{sha}.zip`, the
  same key the bucket's x-aws backend writes, with the Basic header masked
  in the log, and then the bucket's `vcpkg/<triplet>/` with the read-only
  key, read only (main: read-write key, readwrite). Only main writes the
  kythira cache; because its keys
  match the bucket's (`vcpkg/<triplet>/<sha>.zip`, `sccache/...`), it can
  be seeded by copying bucket objects as they are. A package whose ABI hash matches
  one GitHub-hosted jobs stored (same compiler and toolchain inputs) is
  restored from the bucket instead of rebuilt. Of the self-hosted jobs,
  only main's write the bucket;
- the clang-tidy result cache uses `<url>/clang-tidy/<key>` with Basic auth
  (`scripts/tidy-cache.py`'s `HttpBackend`), and on a miss the bucket's
  `clang-tidy/` with the read-only key (`ChainBackend`). The keys replace
  the checkout path with `@SRC@`, so results stored by GitHub-hosted runs
  hit here. Without the fallback #943's shards found the PR cache cold
  (0 hits in 116 TUs) and ran into their 90-minute limit. On main, a
  bucket hit is copied into the kythira cache. Each shard's summary is
  followed by a `bucket fallback:` line with the hits, copies and errors.

The writer policy is the bucket's: main gets the read-write user, a
same-repository pull request the pr user, everything else the read-only user.
The gateway's ACL role enforces it. Unlike OCI, the gateway has no
create-only role, so give the pr user `read_only` unless pull requests
should be trusted to overwrite main's entries.

**Pull-request compiler output (`sccache-pr/`).** Because the pr user only
reads, a pull request on `bit63` used to recompile every miss on every
re-run, rebase and push (#1115's clang++-18 x64 leg: 233 misses, about two
hours). Same-repository pull requests now also write their own sccache
objects under `sccache-pr/`, as a separate pr-write user whose ACL line
grants `read_write` on `sccache-pr/` and nothing else. sccache allows
one WebDAV level, so this level uses sccache's `redis` backend against the
same cluster's RESP listener. The chain on such a job is
`webdav,redis,s3`: `sccache/` read-only first (so a hit there is never
copied into `sccache-pr/`), then `sccache-pr/` read-write, then the bucket
read-only, whose hits are backfilled into `sccache-pr/`. Main never reads
`sccache-pr/`, so nothing a pull request writes can reach a main build.
Objects over the gateway's RESP value limit (8 MiB by default) are refused
and stay uncached; the `ignore` write-error policy keeps that harmless.
`sccache-pr/` shares the cluster's disk budget and its least-recently-read
eviction with everything else. This level needs sccache 0.18 or later
(0.20.1 is pinned): 0.17 turned the whole chain read-only because
`sccache/` is, so nothing reached `sccache-pr/` before December 2026. Leave either variable or the secret unset
and pull requests go back to reading only.

ACL line for the pr-write user (gateways that predate `%R~` scopes need a
user of its own, as here):

```
user ci-pr-write <secret-record> read_write sccache-pr/
```

Configuration:

| Kind | Name | Meaning |
|---|---|---|
| variable | `KYTHIRA_X64_RUNNER` | optional; overrides `bit63` (the kill switch) |
| variable | `KYTHIRA_BUILD_CACHE_URL` | base URL of each node's HTTP front end, space-separated, tried in order (every node serves every key) |
| variable | `KYTHIRA_BUILD_CACHE_RW_USER` / `_PR_USER` / `_RO_USER` | ACL user names |
| environment secret (`build-cache-write`) | `KYTHIRA_BUILD_CACHE_RW_PASSWORD` | read-write user's secret, main only |
| repository secret | `KYTHIRA_BUILD_CACHE_PR_PASSWORD` | pr user's secret |
| repository secret | `KYTHIRA_BUILD_CACHE_RO_PASSWORD` | read-only user's secret |
| variable | `KYTHIRA_BUILD_CACHE_PR_WRITE_USER` | optional; ACL user scoped to `sccache-pr/` that pull requests write compiler output with |
| repository secret | `KYTHIRA_BUILD_CACHE_PR_WRITE_PASSWORD` | optional; that user's secret |
| variable | `KYTHIRA_BUILD_CACHE_REDIS_ENDPOINT` | optional; one node's RESP listener, `redis://host:port`, for the `sccache-pr/` level |

Each user's ACL line needs the `sccache/ vcpkg/ clang-tidy/` prefixes,
except the pr-write user, which has `sccache-pr/` only.

## clang-tidy result cache

A third cache shares the bucket, under `clang-tidy/`. It stores one small
JSON object per translation unit that clang-tidy found **clean**, so the six
clang-tidy shards in `ci.yml` analyse only what changed. The spec is
`.kiro/specs/clang-tidy-result-cache/`; the driver is
`scripts/tidy-cache.py`, and the key is `scripts/tidy_cache_key.py`.

**What a hit saves.** On November 7, 2026, a cold run took 1456-3389 s of
clang-tidy per shard (PR run 42351017144). The warm `main` run after it hit
760 of 760 TUs and took 12-22 s per shard (run 42356568825). The whole CI run
went from 62-71 minutes to 21. A change to a header that most TUs include is
still close to a cold run.

**The key** is a SHA-256 over, in order:

- the key format;
- clang-tidy's `--version` and the hash of its binary;
- `clang-tidy --dump-config` for the TU's directory and any extra arguments;
- the compile command, with workspace paths replaced and the launcher,
  `-o`, `-c` and the `-M*` options dropped;
- the TU's path;
- the path and **raw-byte** hash of every file a `-M` scan of the same
  command lists, including system and `vcpkg_installed/` headers.

Raw bytes, not preprocessed text, so removing a `NOLINT` changes the key. If
any part cannot be computed, the TU is analysed and its result is not stored.

**Trust model.** Only clean results are stored. A finding is never cached, so
it reappears on every run until it is fixed. Writers are the same as for
sccache: `main` with the read-write key, and same-repository pull requests
with the create-only PR key. A PR key cannot overwrite an existing object, so
a pull request can add results but cannot replace one. Fork pull requests get
no secrets and run uncached. Every backend error falls back to analysing:
each request has a 10 s timeout and 2 retries, and after 20 consecutive
errors the driver stops using the backend for the rest of the run.

**Modes** (`-DKYTHIRA_TIDY_CACHE=`, default `off`):

| Mode | What it does |
|---|---|
| `off` | the original `run-clang-tidy` target, unchanged |
| `read` | looks results up and never stores |
| `readwrite` | looks up and stores clean results |
| `env` | `read` or `readwrite` from the build-cache action's `OCI_BUILD_CACHE_MODE`; what CI uses |
| `local:<dir>` | a directory backend, for trying it on a workstation |

A requested cache that makes no successful lookup fails the shard (exit 2),
so a broken key or policy shows up as red, not as a green run at the old
speed. Each shard uploads `tidy-cache-stats-shard-<n>` with its hits,
misses, stores, backend errors and per-TU seconds.

**The weekly audit.** `.github/workflows/tidy-audit.yml` runs every Sunday at
06:00 UTC, and on demand. It analyses every TU on `main`'s head with the cache
off. If it finds something that the cached `ci.yml` run on the same commit
passed, its summary says **FALSE CLEAN** and names the TUs. The first run,
42359957647, was clean.

**Refreshing the shard costs.** `configs/tidy-file-costs.txt` drives
`scripts/tidy-shard.py`'s shard balancing. Each audit uploads a refreshed
copy as the `tidy-file-costs` artifact. To update the checked-in file,
download it, rename it to `configs/tidy-file-costs.txt` and commit it.

**Turning it off.** Set the repository variable `TIDY_CACHE_DISABLED` to
`true`. Every shard then runs `off`, uncached and exactly as before, and no
code change is needed. Use it on a false clean until the key is fixed. Expiry
is the `expire-clang-tidy-results` lifecycle rule, 30 days, set by
`scripts/oci-build-cache/provision.sh`.

## Cost

Pre-registered at about **$0.50 per month**, in
`.kiro/specs/oci-build-cache/requirements.md` (Requirement 6.5): ten gigabytes
of standard storage is $0.26, roughly 700,000 requests beyond the free 50,000
is about $0.24, and the estimated 1 to 5 TB per month of runner traffic sits
inside OCI's 10 TB free egress allowance.

Read the citation carefully. That spec attributes those component figures to
`doc/sccache_dogfood_cost_estimate.md`, and **they are not in it** — that
document prices the *Redis-gateway* deployment (compute, block volume, egress;
about $55 per month) and says in as many words that Object Storage "this
deployment does not use". So the $0.50 is a pre-registration made in the spec,
not a figure carried over from a costed document, and it should be treated as
the weaker of the two claims until the first bill arrives. Closing that gap is
Requirement 8.3's cross-reference, owed by Task 11.

`audit.sh` prints the month-to-date figure so the estimate can be checked
before the bill rather than after it. For scale, one full population of the
cache is **397 vcpkg archives (5.06 GB)** and about **4,400 sccache objects
(2.04 GB)**; the lifecycle rules then hold it roughly steady. Over $5 in a month, or over 5 TB of
egress, is a falsified estimate to investigate — not a number to absorb.

## Local use

Nothing in this document is needed to build this project. A developer's
machine uses ccache, which `-DKYTHIRA_COMPILER_LAUNCHER=auto` picks by
default. `DEPENDENCIES.md` has the read-only recipe if you want to pull CI's
objects instead.

## Test optimization level

`KYTHIRA_TEST_OPTIMIZATION` (`default`, `O2`, `O1`;
`cmake/kythira_test_optimization.cmake`) lowers the `-O` level of every
target defined in `tests/` and `services/*/tests/` and nothing else,
keeping `-DNDEBUG`. Tests labelled `performance` or `benchmark` keep the
Release level. `default` changes no flag, and every CI job builds with it.

It was measured on December 12, 2026 and not adopted
(`.kiro/specs/test-optimization-level/design.md`): compiling every test TU
cold, with all three levels on the same runner, -O1 cut the summed CPU by
10.9% on clang++-18 and 30.9% on g++-14, and -O2 by 1.8% and 6.6%, with
peak memory unchanged. The adoption gate was 25% on both compilers.

It stays for local use, where a faster test rebuild may be worth more than
matching CI:

```sh
cmake -B build-o1 -G Ninja -DCMAKE_BUILD_TYPE=Release -DKYTHIRA_TEST_OPTIMIZATION=O1 ...
```

A test that fails only in such a build is still a bug (a race or undefined
behaviour that -O3 happens to hide or expose differently); reproduce a CI
failure in a tree configured as CI is, with the knob left at `default`.
