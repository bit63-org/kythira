- **Operator docs for composite node ids.** `README.md` gains "Node ids in
  the host binaries" (the two kinds, `metadata:<provider>`, and how a
  numeric cluster stays numeric); the AWS, Alibaba, Azure, GCP and OCI
  quorum-manager READMEs, `docker/ca_cluster_node/README.md`,
  `doc/redis-gateway.md` and `doc/elastic_shard_capacity.md` say how a
  node gets its composite id and what changes in a text build. The older
  provider specs carry a dated note pointing their node-id criteria at
  `cloud-composite-node-ids` (tasks 10.1, 10.2).
