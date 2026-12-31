- **InstallSnapshot now crosses the libnyoci backend whatever its size.**
  libnyoci has no Block1, so a request that did not fit one datagram was
  refused with an error, and a snapshot chunk over about 1 KiB could not be
  sent at all without OSCORE. The libnyoci client now splits such a request
  into Block1 blocks, one transaction per block, and the libnyoci server
  reassembles them. The refusal remains only with `enable_block_transfer`
  off. A response that is itself block-wise is refused rather than combined
  with Block1; Raft's responses all fit one datagram.
