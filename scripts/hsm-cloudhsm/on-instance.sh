#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# On the run's instance (run-tests.sh copies it there with the binaries):
# installs AWS CloudHSM Client SDK 5's CLI and PKCS#11 library, points
# them at the HSM, activates the cluster with a fresh admin password,
# creates a crypto user, and runs hsm_cloudhsm_interop_test against
# CloudHSM and the split virtual HSM (whose hsm_node processes run here).
#
# Env: HSM_IP, the HSM's ENI address. KYTHIRA_CLOUDHSM_MODE, the
# cluster's mode (FIPS by default; NON_FIPS lets the test accept a
# signature digest weaker than the key). KYTHIRA_CLOUDHSM_SDK_URL
# overrides where the Client SDK 5 packages come from.

set -euo pipefail

: "${HSM_IP:?set HSM_IP to the HSM address}"
SDK="${KYTHIRA_CLOUDHSM_SDK_URL:-https://s3.amazonaws.com/cloudhsmv2-software/CloudHsmClient/Noble}"
cd "$HOME"

# The binaries' shared libraries came with them (run-tests.sh, lib/);
# the instance needs only curl and openssl, which Ubuntu ships.
for pkg in cloudhsm-cli cloudhsm-pkcs11; do
    curl -fsSL --retry 3 -o "$pkg.deb" "$SDK/${pkg}_latest_u24.04_amd64.deb"
    sudo apt-get install -y -q "./$pkg.deb" > /dev/null
done
sudo cp customerCA.crt /opt/cloudhsm/etc/customerCA.crt
sudo /opt/cloudhsm/bin/configure-cli -a "$HSM_IP"
sudo /opt/cloudhsm/bin/configure-pkcs11 -a "$HSM_IP"
# Client SDK 5 refuses to use a key until it is on at least two HSMs, and
# this run's cluster has one: every read of a new key failed with
# CKR_FUNCTION_FAILED and "Key ... does not meet the availability
# requirements - The key must be available on at least 2 HSMs" in the
# library's log (run 48135999517). AWS documents this switch for
# single-HSM clusters used for development and testing.
sudo /opt/cloudhsm/bin/configure-pkcs11 --disable-key-availability-check
# The PKCS#11 library's own log says why a call failed where the return
# code (CKR_FUNCTION_FAILED) does not; raise it to info and print its tail
# if the test fails. Older SDKs may not take the flag, so it is optional.
sudo /opt/cloudhsm/bin/configure-pkcs11 --log-level info > /dev/null 2>&1 ||
    echo "configure-pkcs11 --log-level info was refused; keeping the default level" >&2

admin_pw=$(openssl rand -hex 16)
cu_pw=$(openssl rand -hex 16)
cli() { /opt/cloudhsm/bin/cloudhsm-cli "$@"; }
cli cluster activate --password "$admin_pw" > /dev/null
CLOUDHSM_ROLE=admin CLOUDHSM_PIN="admin:$admin_pw" \
    cli user create --username kythira --role crypto-user --password "$cu_pw" > /dev/null
umask 077
printf 'kythira:%s' "$cu_pw" > cu.pin

chmod +x hsm_node hsm_cloudhsm_interop_test
export LD_LIBRARY_PATH="$HOME/lib"
KYTHIRA_HSM_CLOUDHSM_MODULE=/opt/cloudhsm/lib/libcloudhsm_pkcs11.so \
KYTHIRA_HSM_CLOUDHSM_TOKEN="${KYTHIRA_HSM_CLOUDHSM_TOKEN:-hsm1}" \
KYTHIRA_HSM_CLOUDHSM_PIN_FILE="$HOME/cu.pin" \
KYTHIRA_HSM_CLOUDHSM_FIPS="$([[ "${KYTHIRA_CLOUDHSM_MODE:-FIPS}" == NON_FIPS ]] && echo 0 || echo 1)" \
KYTHIRA_HSM_NODE_PATH="$HOME/hsm_node" \
KYTHIRA_PKCS11_LIBRARY_PATH="$HOME/libkythira_pkcs11.so" \
    ./hsm_cloudhsm_interop_test --log_level=message --report_level=detailed || {
    rc=$?
    echo "---- CloudHSM PKCS#11 library log (last 200 lines) ----"
    sudo sh -c 'tail -n 200 /opt/cloudhsm/run/cloudhsm-pkcs11.log* 2>/dev/null' ||
        echo "(no log under /opt/cloudhsm/run)"
    exit "$rc"
}
