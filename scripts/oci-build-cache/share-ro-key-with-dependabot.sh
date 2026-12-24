#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Gives Dependabot pull requests the read-only OCI build-cache key.
#
# GitHub withholds the repository's Actions secrets from runs that Dependabot
# triggers and offers them a separate Dependabot secret store instead. Without
# OCI_BUILD_CACHE_RO_* there, the oci-build-cache action turns sccache, the
# vcpkg binary cache and the clang-tidy cache all off ("no OCI build-cache
# credential ... both caches disabled for this run"), and a cold build cannot
# finish inside a GitHub-hosted job: on #1276 the arm64 g++-13 leg compiled
# 432 of 2,372 files in 110 minutes before its 180-minute limit.
#
# OCI shows a customer secret key's secret exactly once, at creation, and
# GitHub never returns a secret's value, so the existing key cannot be copied
# from either place. This script therefore MINTS A NEW read-only key for
# kythira-build-cache-ro and writes it to BOTH stores, so the Actions secret
# and the Dependabot secret always hold the same working key:
#
#   Actions secrets     OCI_BUILD_CACHE_RO_ACCESS_KEY_ID
#   Dependabot secrets  OCI_BUILD_CACHE_RO_SECRET_ACCESS_KEY
#
# The key is read-only by IAM policy (provision.sh step 3), so a Dependabot
# run can read the cache but never write it.
#
# The secret goes from the OCI CLI's output to `gh secret set` on stdin. It is
# never printed, written to disk or passed as a command-line argument.
#
# The old key is KEPT by default, because jobs already running read the cache
# with it. Delete it once those finish with --delete-old (on a later run, or
# right away if nothing is running). OCI allows two customer secret keys per
# user, so this refuses to mint while the user already holds two.
#
# DRY RUN IS THE DEFAULT. Nothing changes without --apply or --delete-old.
#
# Usage:
#   share-ro-key-with-dependabot.sh [--apply] [--delete-old]
#                                   [--repo OWNER/NAME] [--tenancy-id OCID]
#
#   --apply        mint the key and set the four secrets
#   --delete-old   delete every other key of kythira-build-cache-ro. With
#                  --apply this happens after the new key is set; on its
#                  own it deletes all but the newest key
#   --repo         default: bit63-org/kythira
#   --tenancy-id   default: the `tenancy` of the OCI CLI profile in use
#                  ($OCI_CLI_PROFILE, else DEFAULT) in ~/.oci/config
#
# Requires the OCI CLI authenticated as a principal that can manage customer
# secret keys for users in the tenancy, jq, and gh authenticated as a
# repository admin (secrets write). Operator work, run by hand; CI never
# runs it.

set -euo pipefail

REPO="bit63-org/kythira"
RO_USER="kythira-build-cache-ro"
TENANCY_ID=""
APPLY=0
DELETE_OLD=0

usage() { sed -n '/^# Usage:/,/^# Requires/p' "$0" | sed 's/^# \{0,1\}//' | sed '$d'; }

while [ $# -gt 0 ]; do
    case "$1" in
        --apply)       APPLY=1; shift ;;
        --delete-old)  DELETE_OLD=1; shift ;;
        --repo)        REPO="${2:?--repo needs OWNER/NAME}"; shift 2 ;;
        --tenancy-id)  TENANCY_ID="${2:?--tenancy-id needs an OCID}"; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        *)             echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

for tool in oci jq gh; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool is not on PATH" >&2; exit 1; }
done

# gh must be able to write both stores. Reading the Dependabot public key is
# the cheapest call that needs the same permission, and it fails before
# anything is minted rather than after.
if ! gh api "repos/$REPO/dependabot/secrets/public-key" >/dev/null 2>&1 </dev/null; then
    echo "error: gh cannot reach $REPO's Dependabot secrets. Log in as a" >&2
    echo "  repository admin ('gh auth login', scope 'repo')." >&2
    exit 1
fi

if [ -z "$TENANCY_ID" ]; then
    profile="${OCI_CLI_PROFILE:-DEFAULT}"
    config="${OCI_CLI_CONFIG_FILE:-$HOME/.oci/config}"
    if [ -r "$config" ]; then
        TENANCY_ID=$(awk -v p="[$profile]" '
            $0 == p { inside = 1; next }
            /^\[/   { inside = 0 }
            inside && $1 ~ /^tenancy/ { sub(/^[^=]*=[ \t]*/, ""); print; exit }
        ' "$config")
    fi
fi
[ -n "$TENANCY_ID" ] || { echo "error: no tenancy OCID; pass --tenancy-id" >&2; exit 2; }

# stdin closed on every OCI call: an unconfigured CLI prompts instead of
# failing (see provision.sh).
uid=$(oci iam user list --compartment-id "$TENANCY_ID" --name "$RO_USER" \
          --query 'data[0].id' --raw-output 2>/dev/null </dev/null || true)
if [ -z "$uid" ] || [ "$uid" = "null" ]; then
    echo "error: OCI user $RO_USER not found in tenancy $TENANCY_ID" >&2
    echo "  (wrong profile, or provision.sh has not been run)." >&2
    exit 1
fi
echo "Repository: $REPO"
echo "OCI user:   $RO_USER ($uid)"

# Oldest first, so the last line is the newest key.
list_keys() {
    oci iam customer-secret-key list --user-id "$uid" --all </dev/null 2>/dev/null \
        | jq -r '(.data // []) | map(select(."lifecycle-state" == "ACTIVE"))
                 | sort_by(."time-created") | .[] | "\(.id) \(."time-created") \(."display-name")"'
}
keys=$(list_keys)
count=$(printf '%s' "$keys" | grep -c . || true)
echo "Active keys: $count"
[ -n "$keys" ] && printf '%s\n' "$keys" | sed 's/^/  /'
echo

delete_except() {
    local keep="$1" id
    for id in $(list_keys | awk '{print $1}'); do
        [ "$id" = "$keep" ] && continue
        echo "Deleting old key $id"
        oci iam customer-secret-key delete --user-id "$uid" \
            --customer-secret-key-id "$id" --force </dev/null >/dev/null
    done
}

if [ "$APPLY" -eq 0 ]; then
    if [ "$DELETE_OLD" -eq 1 ] && [ "$count" -gt 1 ]; then
        newest=$(printf '%s\n' "$keys" | tail -n1 | awk '{print $1}')
        echo "Keeping the newest key, $newest."
        delete_except "$newest"
        echo "Done."
        exit 0
    fi
    echo "DRY RUN: would mint a key for $RO_USER and set, in $REPO,"
    echo "  Actions and Dependabot secrets OCI_BUILD_CACHE_RO_ACCESS_KEY_ID and"
    echo "  OCI_BUILD_CACHE_RO_SECRET_ACCESS_KEY. Re-run with --apply."
    exit 0
fi

if [ "$count" -ge 2 ]; then
    echo "error: $RO_USER already holds $count keys, and OCI allows two." >&2
    echo "  Run with --delete-old alone to keep only the newest, then again" >&2
    echo "  with --apply." >&2
    exit 1
fi

out=$(oci iam customer-secret-key create --user-id "$uid" \
          --display-name "kythira-build-cache-ro-$(date -u +%Y%m%d)" </dev/null)
key_id=$(printf '%s' "$out" | jq -r '.data.id')
secret=$(printf '%s' "$out" | jq -r '.data.key')
unset out
if [ -z "$key_id" ] || [ "$key_id" = "null" ] || [ -z "$secret" ] || [ "$secret" = "null" ]; then
    echo "error: OCI returned no key; nothing was set." >&2
    exit 1
fi
echo "Minted key $key_id"

set_secret() {
    local app="$1" name="$2" value="$3"
    printf '%s' "$value" | gh secret set "$name" --app "$app" -R "$REPO" >/dev/null
    echo "  set $app secret $name"
}
for app in actions dependabot; do
    set_secret "$app" OCI_BUILD_CACHE_RO_ACCESS_KEY_ID "$key_id"
    set_secret "$app" OCI_BUILD_CACHE_RO_SECRET_ACCESS_KEY "$secret"
done
unset secret

if [ "$DELETE_OLD" -eq 1 ]; then
    delete_except "$key_id"
else
    old=$(list_keys | awk -v k="$key_id" '$1 != k {print $1}')
    if [ -n "$old" ]; then
        echo
        echo "The old key is still active for jobs that are running now. Once they"
        echo "finish, delete it with:"
        echo "  $0 --delete-old --repo $REPO"
    fi
fi
echo
echo "Done. Re-run the failed jobs of the Dependabot pull request."
