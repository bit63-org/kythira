- **EC2 gains delegated cell keys** (fleet-cells task 4, cell key half).
  `ec2_cell_keys.hpp` keeps the regional registry of cell key
  certificates: a root key certifies each cell's key (and the regional
  network key), and a certificate is published only after the root's
  signature is stored and checked. A root-signed revocation list (at
  most 1,024 unexpired entries, pruned as they expire) stops a key at
  once; revoking a cell's signing key halts that cell's signing. A
  rotation planner walks certify, sign, push, switch, wait for every
  server, retire, and moves a one-cell deployment to delegated keys and
  back with servers running. Not used by `ec2_node` yet.
