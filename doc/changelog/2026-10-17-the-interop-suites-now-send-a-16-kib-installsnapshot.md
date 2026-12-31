- **The interop suites now send a 16 KiB InstallSnapshot** between every
  client and server pair, in the clear, over DTLS-PSK and over OSCORE. The
  peer answers with a digest of every byte and its position, so a lost or
  reordered block fails the case. These cases found the three fixes above.
