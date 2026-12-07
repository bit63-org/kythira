#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Provisions what one CloudHSM interoperability run needs
# (.kiro/specs/hsm-independent-layers/ task 8, Requirement 10.5), all
# tagged with the run (common.sh) so teardown.sh removes every piece:
#
#   1. a VPC with a public subnet in each zone, an internet gateway and a
#      route;
#   2. a CloudHSM cluster in that subnet with ONE HSM (hsm-type from
#      KYTHIRA_CLOUDHSM_HSM_TYPE, default hsm2m.medium; hsm2m clusters also
#      take a mode from KYTHIRA_CLOUDHSM_MODE, default FIPS), initialized
#      with a throwaway CA made here (the cluster's CSR signed by it);
#   3. a key pair and an Ubuntu 24.04 instance in the same subnet, in the
#      cluster's security group (so it reaches the HSM on 2223-2225) and in
#      one that admits SSH from this runner only.
#
# CloudHSM bills per HSM-hour from the moment create-hsm is called, so
# provision.sh records that moment (state hsm_created_at) and teardown.sh
# reports the hours billed. Nothing here runs unless a person dispatched
# the workflow: see .github/workflows/hsm-cloudhsm-interop.yml.
#
# Env: AWS_REGION (or the CLI's default), KYTHIRA_CLOUDHSM_HSM_TYPE,
#      KYTHIRA_CLOUDHSM_MODE (FIPS or NON_FIPS, hsm2m only, default FIPS),
#      KYTHIRA_CLOUDHSM_AZS (zones to try, default every available one),
#      KYTHIRA_CLOUDHSM_INSTANCE_TYPE (default t3.large).

source "$(dirname "$0")/common.sh"

HSM_TYPE="${KYTHIRA_CLOUDHSM_HSM_TYPE:-hsm2m.medium}"
INSTANCE_TYPE="${KYTHIRA_CLOUDHSM_INSTANCE_TYPE:-t3.large}"
# hsm2m clusters must be created with a mode (CreateCluster refuses one
# without it: "Mode is a required argument for this hsm type"); hsm1
# clusters are always FIPS and take no mode. FIPS is the default because
# it is what a production cluster runs, and every mechanism the interop
# test uses (ECDSA P-256, RSA-2048 PKCS #1 v1.5, RSA-OAEP) is allowed in
# it.
MODE="${KYTHIRA_CLOUDHSM_MODE:-FIPS}"
mode_args=()
[[ "$HSM_TYPE" == hsm2m.* ]] && mode_args=(--mode "$MODE")

# ── Network ────────────────────────────────────────────────────────────────
# CloudHSM is not offered in every zone, and an HSM type can be missing
# from a zone that has others (run 47892665502: "CloudHSM is not currently
# available in us-east-1a" for hsm2m.medium). No API lists the zones an
# HSM type is in, so the VPC gets a public subnet in every available zone
# (or in KYTHIRA_CLOUDHSM_AZS, space-separated), the cluster spans them
# all, and create-hsm tries each zone in turn. The instance then goes in
# the subnet of the zone the HSM landed in.
if [[ -n "${KYTHIRA_CLOUDHSM_AZS:-}" ]]; then
    read -r -a azs <<< "$KYTHIRA_CLOUDHSM_AZS"
else
    read -r -a azs <<< "$(aws ec2 describe-availability-zones \
        --filters Name=zone-type,Values=availability-zone \
        --query 'AvailabilityZones[?State==`available`].ZoneName' --output text)"
fi
((${#azs[@]})) || { log "no availability zone to put the cluster in"; exit 1; }
vpc=$(aws ec2 create-vpc --cidr-block 10.77.0.0/16 \
    --tag-specifications "$(ec2_tags vpc)" --query Vpc.VpcId --output text)
state vpc "$vpc"
log "VPC $vpc, subnets in ${azs[*]}"
aws ec2 modify-vpc-attribute --vpc-id "$vpc" --enable-dns-hostnames
igw=$(aws ec2 create-internet-gateway --tag-specifications "$(ec2_tags internet-gateway)" \
    --query InternetGateway.InternetGatewayId --output text)
state igw "$igw"
aws ec2 attach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc"
rt=$(aws ec2 create-route-table --vpc-id "$vpc" --tag-specifications "$(ec2_tags route-table)" \
    --query RouteTable.RouteTableId --output text)
state route_table "$rt"
aws ec2 create-route --route-table-id "$rt" --destination-cidr-block 0.0.0.0/0 \
    --gateway-id "$igw" > /dev/null
declare -A subnet_in
for i in "${!azs[@]}"; do
    sn=$(aws ec2 create-subnet --vpc-id "$vpc" --cidr-block "10.77.$((i + 1)).0/24" \
        --availability-zone "${azs[$i]}" --tag-specifications "$(ec2_tags subnet)" \
        --query Subnet.SubnetId --output text)
    subnet_in[${azs[$i]}]="$sn"
    aws ec2 modify-subnet-attribute --subnet-id "$sn" --map-public-ip-on-launch
    aws ec2 associate-route-table --route-table-id "$rt" --subnet-id "$sn" > /dev/null
done

# ── The cluster and its one HSM ────────────────────────────────────────────
cluster=$(aws cloudhsmv2 create-cluster --hsm-type "$HSM_TYPE" "${mode_args[@]}" \
    --subnet-ids "${subnet_in[@]}" --tag-list $(hsm_tags) --query Cluster.ClusterId --output text)
state cluster "$cluster"
log "cluster $cluster ($HSM_TYPE${mode_args[*]:+, ${mode_args[1]}})"
wait_for "the cluster to be UNINITIALIZED" 1800 \
    bash -c "[[ \$(aws cloudhsmv2 describe-clusters --filters clusterIds=$cluster --query 'Clusters[0].State' --output text) == UNINITIALIZED ]]"

# hsm_created_at is written before each attempt, so teardown's count is an
# upper bound even if this script dies between create-hsm and `state hsm`.
hsm=""
for az in "${azs[@]}"; do
    state hsm_created_at "$(date -u +%s)"
    if hsm=$(aws cloudhsmv2 create-hsm --cluster-id "$cluster" --availability-zone "$az" \
        --query Hsm.HsmId --output text 2> "$STATE_DIR/create-hsm.err"); then
        break
    fi
    hsm=""
    log "no HSM in $az: $(tr '\n' ' ' < "$STATE_DIR/create-hsm.err")"
done
[[ -n "$hsm" ]] || { log "no zone in ${azs[*]} could take a $HSM_TYPE HSM"; exit 1; }
state hsm "$hsm"
state az "$az"
subnet="${subnet_in[$az]}"
state subnet "$subnet"
log "HSM $hsm created in $az; billing from now"
wait_for "the HSM to be ACTIVE" 2700 \
    bash -c "[[ \$(aws cloudhsmv2 describe-clusters --filters clusterIds=$cluster --query 'Clusters[0].Hsms[0].State' --output text) == ACTIVE ]]"
hsm_ip=$(aws cloudhsmv2 describe-clusters --filters "clusterIds=$cluster" \
    --query 'Clusters[0].Hsms[0].EniIp' --output text)
state hsm_ip "$hsm_ip"
cluster_sg=$(aws cloudhsmv2 describe-clusters --filters "clusterIds=$cluster" \
    --query 'Clusters[0].SecurityGroup' --output text)
state cluster_sg "$cluster_sg"

# Initialize: the cluster's CSR signed by a CA that exists for this run.
aws cloudhsmv2 describe-clusters --filters "clusterIds=$cluster" \
    --query 'Clusters[0].Certificates.ClusterCsr' --output text > "$STATE_DIR/cluster.csr"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=kythira-cloudhsm-interop-$RUN_ID" \
    -keyout "$STATE_DIR/customerCA.key" -out "$STATE_DIR/customerCA.crt" 2> /dev/null
openssl x509 -req -days 2 -in "$STATE_DIR/cluster.csr" -CA "$STATE_DIR/customerCA.crt" \
    -CAkey "$STATE_DIR/customerCA.key" -CAcreateserial -out "$STATE_DIR/cluster.crt" 2> /dev/null
aws cloudhsmv2 initialize-cluster --cluster-id "$cluster" \
    --signed-cert "file://$STATE_DIR/cluster.crt" \
    --trust-anchor "file://$STATE_DIR/customerCA.crt" > /dev/null
wait_for "the cluster to be INITIALIZED" 1800 \
    bash -c "[[ \$(aws cloudhsmv2 describe-clusters --filters clusterIds=$cluster --query 'Clusters[0].State' --output text) == INITIALIZED ]]"
log "cluster initialized; HSM at $hsm_ip"

# ── The instance that runs the tests ───────────────────────────────────────
runner_ip=$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')
ssh_sg=$(aws ec2 create-security-group --group-name "kythira-$SUITE_TAG-$RUN_ID" \
    --description "SSH from the CI runner for one CloudHSM interop run" --vpc-id "$vpc" \
    --tag-specifications "$(ec2_tags security-group)" --query GroupId --output text)
state ssh_sg "$ssh_sg"
aws ec2 authorize-security-group-ingress --group-id "$ssh_sg" --protocol tcp --port 22 \
    --cidr "$runner_ip/32" > /dev/null
aws ec2 create-key-pair --key-name "kythira-$SUITE_TAG-$RUN_ID" \
    --tag-specifications "$(ec2_tags key-pair)" --query KeyMaterial --output text \
    > "$STATE_DIR/ssh.key"
chmod 600 "$STATE_DIR/ssh.key"
state key_pair "kythira-$SUITE_TAG-$RUN_ID"
ami=$(aws ssm get-parameter \
    --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
    --query Parameter.Value --output text)
instance=$(aws ec2 run-instances --image-id "$ami" --instance-type "$INSTANCE_TYPE" \
    --subnet-id "$subnet" --security-group-ids "$ssh_sg" "$cluster_sg" \
    --key-name "kythira-$SUITE_TAG-$RUN_ID" \
    --metadata-options HttpTokens=required \
    --instance-initiated-shutdown-behavior terminate \
    --tag-specifications "$(ec2_tags instance)" "$(ec2_tags volume)" \
    --query 'Instances[0].InstanceId' --output text)
state instance "$instance"
aws ec2 wait instance-running --instance-ids "$instance"
public_ip=$(aws ec2 describe-instances --instance-ids "$instance" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
state public_ip "$public_ip"
log "instance $instance at $public_ip"
