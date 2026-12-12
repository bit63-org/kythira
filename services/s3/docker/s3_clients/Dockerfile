# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The client of the S3 migration-path scenario
# (.kiro/specs/s3-compatible-storage/ task 20): Python with `cryptography`
# for the layer identity certificates, the scenario's load and admin tool
# (s3_path_load.py), and the in-process migration path test's workload it
# reuses, which checks Requirement 16.4 the same way in both. Built by the
# docker-s3-node-image target with the source root as its context.

FROM python:3.12-alpine@sha256:1b668429b3511ab407d8e00648891631b0b1a4d7e15e3ca70f38ab5b91ad4ab4

RUN pip install --no-cache-dir cryptography==51.0.1

COPY services/s3/tests/s3_gateway_node_test.py /usr/local/bin/s3_gateway_node_test.py
COPY services/s3/tests/s3_migration_path_test.py /usr/local/bin/s3_migration_path_test.py
COPY services/s3/tests/docker/s3_path_load.py /usr/local/bin/s3_path_load.py

ENTRYPOINT ["python3"]
