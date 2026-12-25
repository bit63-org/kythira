# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS migration-path scenario's load and admin calls
# (services/sns/tests/docker/): boto3 for SNS and SQS, and the scenario's
# own script, which also runs the HTTP subscriber.

FROM python:3.12-alpine@sha256:1b668429b3511ab407d8e00648891631b0b1a4d7e15e3ca70f38ab5b91ad4ab4

RUN pip install --no-cache-dir boto3==1.43.100

COPY services/sns/tests/docker/sns_path_load.py /usr/local/bin/sns_path_load.py

ENTRYPOINT ["python3"]
