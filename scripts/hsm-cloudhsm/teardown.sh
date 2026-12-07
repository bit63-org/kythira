#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Removes everything one CloudHSM interoperability run made
# (.kiro/specs/hsm-independent-layers/ task 8), and reports the HSM-hours
# billed to $GITHUB_STEP_SUMMARY (or stdout).
#
#   teardown.sh           this run's resources (RUN_ID from common.sh)
#   teardown.sh --sweep   every run's leftovers: anything tagged
#                         kythira:suite=hsm-cloudhsm-interop
#
# Resources are found by tag, not only from the state provision.sh wrote,
# so a run that died halfway (or lost its runner) is still cleaned up. The
# order matters: HSMs, then the cluster (billing stops when the HSM is
# gone), its backups, the instance, then the network, which cannot be
# deleted while the cluster's interfaces or the instance still use it.
#
# Exits non-zero if anything billed (an HSM, a cluster, a backup, an
# instance) is still there at the end; leftovers that cost nothing (a
# security group, an empty VPC) are reported but do not fail the step.

source "$(dirname "$0")/common.sh"

SWEEP=0
[[ "${1:-}" == "--sweep" ]] && SWEEP=1

billed_left=()
free_left=()
hours_lines=()

# The tag filter for EC2 describe calls: the suite, and this run unless
# sweeping.
ec2_filter() {
    if ((SWEEP)); then
        echo "Name=tag:kythira:suite,Values=$SUITE_TAG"
    else
        echo "Name=tag:kythira:suite,Values=$SUITE_TAG Name=tag:kythira:run,Values=$RUN_ID"
    fi
}

# is_ours ARN: the CloudHSM resource carries the suite tag (and this run's,
# unless sweeping).
is_ours() {
    local tags
    tags=$(aws cloudhsmv2 list-tags --resource-id "$1" --output json 2> /dev/null) || return 1
    jq -e --arg s "$SUITE_TAG" --arg r "$RUN_ID" --argjson sweep "$SWEEP" '
        (.TagList | map({(.Key): .Value}) | add // {}) as $t
        | $t["kythira:suite"] == $s and ($sweep == 1 or $t["kythira:run"] == $r)' \
        <<< "$tags" > /dev/null
}

our_clusters() {
    local ids
    if ((!SWEEP)) && [[ -n "$(state cluster)" ]]; then
        state cluster
        echo
    fi
    ids=$(aws cloudhsmv2 describe-clusters --query 'Clusters[?State!=`DELETED`].ClusterId' \
        --output text)
    for id in $ids; do
        is_ours "$id" && echo "$id"
    done | sort -u
}

hours_since() {
    local from="$1" now
    now=$(date -u +%s)
    echo $(((now - from + 3599) / 3600))
}

# ── CloudHSM ───────────────────────────────────────────────────────────────
for cluster in $(our_clusters | sort -u); do
    [[ -z "$cluster" ]] && continue
    cstate=$(cluster_state "$cluster" 2> /dev/null || echo GONE)
    [[ "$cstate" == "DELETED" || "$cstate" == "GONE" || "$cstate" == "None" ]] && continue
    log "cluster $cluster ($cstate)"
    had_hsm=0
    [[ -n "$(state hsm)" ]] && had_hsm=1
    for hsm in $(aws cloudhsmv2 describe-clusters --filters "clusterIds=$cluster" \
        --query 'Clusters[0].Hsms[].HsmId' --output text); do
        had_hsm=1
        log "deleting HSM $hsm"
        aws cloudhsmv2 delete-hsm --cluster-id "$cluster" --hsm-id "$hsm" > /dev/null ||
            log "delete-hsm $hsm failed"
    done
    wait_for "the cluster's HSMs to be deleted" 1800 bash -c \
        "[[ \$(aws cloudhsmv2 describe-clusters --filters clusterIds=$cluster --query 'length(Clusters[0].Hsms)' --output text) == 0 ]]" ||
        true
    # Billing runs from create-hsm to now. Without provision.sh's record
    # (a sweep, or a lost state dir), the cluster's creation is the bound.
    # A cluster that never had an HSM bills nothing: create-hsm failed on
    # every zone (run 47892665502 reported 1 hour for such a cluster).
    started="$(state hsm_created_at)"
    if ((!SWEEP && !had_hsm)); then
        hours_lines+=("| $cluster | 0 (no HSM was created) |")
    elif ((SWEEP)) || [[ -z "$started" ]]; then
        created=$(aws cloudhsmv2 describe-clusters --filters "clusterIds=$cluster" \
            --query 'Clusters[0].CreateTimestamp' --output text)
        started=$(date -u -d "$created" +%s 2> /dev/null || date -u +%s)
        hours_lines+=("| $cluster | $(hours_since "$started") (upper bound, from the cluster's creation) |")
    else
        hours_lines+=("| $cluster | $(hours_since "$started") |")
    fi
    log "deleting cluster $cluster"
    aws cloudhsmv2 delete-cluster --cluster-id "$cluster" > /dev/null || log "delete-cluster failed"
    wait_for "the cluster to be DELETED" 1800 bash -c \
        "[[ \$(aws cloudhsmv2 describe-clusters --filters clusterIds=$cluster --query 'Clusters[0].State' --output text) =~ ^(DELETED|None)$ ]]" ||
        billed_left+=("CloudHSM cluster $cluster")
done

# Backups outlive their cluster, so they are looked up on their own: by the
# clusters found above, and by tag for clusters already gone.
for backup in $(aws cloudhsmv2 describe-backups \
    --query 'Backups[?BackupState!=`PENDING_DELETION` && BackupState!=`DELETED`].BackupId' \
    --output text); do
    is_ours "$backup" || continue
    log "deleting backup $backup"
    aws cloudhsmv2 delete-backup --backup-id "$backup" > /dev/null ||
        billed_left+=("CloudHSM backup $backup (delete refused)")
done
if ((!SWEEP)) && [[ -n "$(state cluster)" ]]; then
    # A backup that did not inherit the cluster's tags is invisible to the
    # loop above; find it by cluster id and report it rather than miss it.
    for backup in $(aws cloudhsmv2 describe-backups --filters "clusterIds=$(state cluster)" \
        --query 'Backups[?BackupState!=`PENDING_DELETION` && BackupState!=`DELETED`].BackupId' \
        --output text); do
        log "deleting untagged backup $backup of $(state cluster)"
        aws cloudhsmv2 delete-backup --backup-id "$backup" > /dev/null ||
            billed_left+=("CloudHSM backup $backup (untagged; delete refused)")
    done
fi

# ── EC2 ────────────────────────────────────────────────────────────────────
# shellcheck disable=SC2046
instances=$(aws ec2 describe-instances --filters $(ec2_filter) \
    "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[].InstanceId' --output text)
if [[ -n "$instances" ]]; then
    log "terminating $instances"
    # shellcheck disable=SC2086
    aws ec2 terminate-instances --instance-ids $instances > /dev/null &&
        aws ec2 wait instance-terminated --instance-ids $instances ||
        billed_left+=("instances $instances")
fi

# shellcheck disable=SC2046
for kp in $(aws ec2 describe-key-pairs --filters $(ec2_filter) --query 'KeyPairs[].KeyPairId' \
    --output text); do
    aws ec2 delete-key-pair --key-pair-id "$kp" || free_left+=("key pair $kp")
done

# shellcheck disable=SC2046
for vpc in $(aws ec2 describe-vpcs --filters $(ec2_filter) --query 'Vpcs[].VpcId' --output text); do
    log "network in $vpc"
    # Every non-default group in the VPC: the suite's SSH group is tagged;
    # the cluster's group was made by CloudHSM and may outlive the cluster.
    for sg in $(aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$vpc" \
        --query 'SecurityGroups[?GroupName!=`default`].GroupId' --output text); do
        aws ec2 delete-security-group --group-id "$sg" 2> /dev/null ||
            free_left+=("security group $sg in $vpc")
    done
    for subnet in $(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" \
        --query 'Subnets[].SubnetId' --output text); do
        aws ec2 delete-subnet --subnet-id "$subnet" || free_left+=("subnet $subnet")
    done
    for rt in $(aws ec2 describe-route-tables --filters "Name=vpc-id,Values=$vpc" \
        --query 'RouteTables[?!(Associations[?Main])].RouteTableId' --output text); do
        aws ec2 delete-route-table --route-table-id "$rt" || free_left+=("route table $rt")
    done
    for igw in $(aws ec2 describe-internet-gateways \
        --filters "Name=attachment.vpc-id,Values=$vpc" \
        --query 'InternetGateways[].InternetGatewayId' --output text); do
        aws ec2 detach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc" &&
            aws ec2 delete-internet-gateway --internet-gateway-id "$igw" ||
            free_left+=("internet gateway $igw")
    done
    aws ec2 delete-vpc --vpc-id "$vpc" || free_left+=("VPC $vpc")
done

# ── Report ─────────────────────────────────────────────────────────────────
{
    echo "## CloudHSM interop teardown ($( ((SWEEP)) && echo sweep || echo "run $RUN_ID"))"
    echo
    if ((${#hours_lines[@]})); then
        echo "| Cluster | HSM-hours billed (started hours) |"
        echo "|---|---|"
        printf '%s\n' "${hours_lines[@]}"
    else
        echo "No CloudHSM cluster was found, so no HSM-hours were billed by this teardown's scope."
    fi
    echo
    if ((${#billed_left[@]})); then
        echo "**Still billed, remove by hand:**"
        printf -- '- %s\n' "${billed_left[@]}"
    else
        echo "Every HSM, cluster, backup and instance is deleted."
    fi
    if ((${#free_left[@]})); then
        echo
        echo "Left behind, not billed:"
        printf -- '- %s\n' "${free_left[@]}"
    fi
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

((${#billed_left[@]} == 0))
