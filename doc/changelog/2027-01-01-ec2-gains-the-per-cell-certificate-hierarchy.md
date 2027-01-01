- **EC2 gains the per-cell certificate hierarchy** (fleet-cells task 4,
  CA half). `ec2_cell_ca.hpp` has the regional root issue an
  intermediate per cell and purpose (server mTLS, storage role, network
  role, VTEP). Every certificate names its cell in a certificate policy
  and a URI, so a storage role refuses another cell's peers while a VTEP
  accepts every cell's, and a leaf cannot claim a cell its intermediate
  was not made for. Leaves last 7 days (server mTLS), 3 days (roles) or
  24 hours (VTEPs) and renew with a third left; a storage role gets a
  fresh key on the renewal at or after 30 days. Not used by `ec2_node`
  yet.
