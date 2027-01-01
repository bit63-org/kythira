- **Redis and SNS capacity loops scale on text-id builds.** On the
  default build (`KYTHIRA_NODE_ID_KIND=text`) the Docker provider named
  its containers at random and used the name as the machine's id, while
  each member reported under its own `KYTHIRA_NODE_ID`. A layer seeded
  with decimal ids therefore matched no report to a container, and the
  loop never added or removed a member. The provider now uses numeric
  ids on every build: a container is `kythira-<cluster>-<n>`, labelled
  `kythira.node_id=<n>`, with `KYTHIRA_NODE_ID=<n>`. Give members you
  start yourself the same name, labels and id.
