# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The node image with the scenario's test keys baked in, for the
# stateless-layer scaling case (kinesis-independent-layers task 12,
# capacity-compose.yml). A front end the capacity loop starts is created
# through container-api-proxy, which lets a create carry no HostConfig and
# so no bind mount: the keys file it needs has to be in the image. Test
# keys only, which is why this is an image of its own and not the node's.

FROM kythira-kinesis-node:dev

COPY services/kinesis/tests/docker/keys.txt /etc/kinesis/keys
