- **The CBOR decoder no longer reserves memory a body cannot fill.** It
  reserved storage for an `entries` array as soon as the header was read,
  and the header was only checked against one byte per item, so an
  AppendEntries or fetch-entries body could reserve about 48 times its
  own size in log entries before failing. A count is now rejected unless
  the remaining input could hold that many entries at their shortest
  valid encoding (23 bytes).
