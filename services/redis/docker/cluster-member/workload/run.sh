#!/bin/sh
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Both writers at once; each prints its RESULT line when /tmp/stop appears
# (and appends what it prints to /tmp/py.log or /tmp/go.log).
/opt/redis-py-venv/bin/python3 /opt/kythira/workload.py &
py=$!
/opt/kythira/workload-go &
go=$!
wait $py
wait $go
# Also to a file: the test reads the writers' files, not the container
# log, which rootless Podman's journald can drop lines from.
echo "WORKLOAD DONE" | tee /tmp/done.log
# Stay up, so the test can still read the logs and exec in.
exec sleep infinity
