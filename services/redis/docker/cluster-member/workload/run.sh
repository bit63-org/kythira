#!/bin/sh
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Both writers at once; each prints its RESULT line when /tmp/stop appears.
/opt/redis-py-venv/bin/python3 /opt/kythira/workload.py &
py=$!
/opt/kythira/workload-go &
go=$!
wait $py
wait $go
echo "WORKLOAD DONE"
# Stay up, so the test can still read the logs and exec in.
exec sleep infinity
