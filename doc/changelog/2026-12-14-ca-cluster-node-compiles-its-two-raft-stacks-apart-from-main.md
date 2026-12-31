- **`ca_cluster_node` compiles its two Raft stacks apart from
  `main.cpp`.** The plain-TCP and mutual-TLS instantiations of
  `run_ca_cluster_node<>` were both compiled in `main.cpp` with the
  option parsing; they are now `run_plain.cpp` and `run_tls.cpp`,
  declared `extern template`, so the two compile in parallel and a
  command-line change recompiles neither. Options and output are
  unchanged (`.kiro/specs/heavy-translation-unit-split/` task 2).
