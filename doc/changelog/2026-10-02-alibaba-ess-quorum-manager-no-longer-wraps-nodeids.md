- **`alibaba_ess_quorum_manager` no longer wraps NodeIds.** The tag scan read
  `"-1"` as 2^64-1 through `std::stoull`, so max+1 became 0 for every later
  provision; it now parses strict decimal and refuses at the ceiling, and a
  refusal after ESS has launched the instance removes it rather than leaving
  it running untagged.
