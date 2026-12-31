- **The ECS task definitions pin their image by digest instead of
  `:latest`** (`docker/ca_service/ecs-task-definition.json`,
  `docker/ca_cluster_node/ecs-task-definitions/*.json`). A mutable tag let
  anyone with push access to the repository change what the CA runs at its
  next task restart, and could leave the three cluster nodes on different
  builds. The image is now `...@sha256:IMAGE_DIGEST`, a placeholder like
  `ACCOUNT_ID`; `ecs-task-definitions/README.md` shows how to read the digest
  back from ECR and recommends immutable tags.
