- **A stuck kythira_node in the cluster test now shows every thread's
  stack.** kythira_node takes `KYTHIRA_NODE_ALLOW_PTRACE=1`, which lets
  any debugger of the same user attach despite Yama's ptrace_scope=1;
  kythira_node_cluster_test sets it, and the Build & Test legs install
  gdb. A node ignored SIGTERM in IAM's stop in three tries in a row on
  2026-12-31 and left only wait channels to go on. Test fixtures only:
  never set it on a production node.
