- **DynamoDB's Podman client runs no longer lose DNS when a client
  starts.** Under rootless Podman the network bridge took the lowest MAC
  of its ports, so a client container joining or leaving could move it,
  and every other container kept sending DNS queries for the gateway,
  where aardvark-dns listens, to the old MAC until its ARP entry expired.
  The forwarder then failed a client's first request after 20 s of
  "Temporary failure in name resolution" (four DynamoDB module runs since
  December 28). The DynamoDB container scripts now freeze each bridge's
  MAC right after the containers start (`scripts/pin-bridge-mac.sh`).
