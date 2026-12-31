- **A libnyoci OSCORE client no longer sends its Uri-Path in the
  clear.** `nyoci_outbound_set_uri` writes the URI's path as outer
  Uri-Path options, and libnyoci never reads the `NYOCI_MSG_SKIP_PATH`
  flag that was meant to stop it. So each protected request carried its
  path twice: encrypted inside the OSCORE payload, and readable outside
  it. libnyoci servers ignored the outer copy, so libnyoci nodes worked
  with each other, but cantcoap answered 4.04 and libcoap 4.01. The
  client now strips the path from the URI it sets on OSCORE requests.
