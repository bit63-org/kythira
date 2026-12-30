- **Two new build options for antikythera storage hosts.**
  `CONFIG_ANTIKYTHERA_HOST_STORAGE_VM` and
  `CONFIG_ANTIKYTHERA_DIRECT_DRIVES` (both off by default; on in
  `ci_full_defconfig`) say whether a build can accept antikythera hosts
  that run their storage in a host VM, or that hand tenant VMs whole
  NVMe drives. They close antikythera cardless-host-option tasks 6 and
  7 on the kythira side.
- **EC2 refuses or cordons hosts by their storage modes.** The region
  settings `accept-direct-drives` and `accept-host-storage-vm` start
  off, from `EC2_PROFILE`, and change through the new admin calls
  `SetStoragePolicy` and `DescribeStoragePolicy`. Every change is
  audited with its caller and reason. A new host whose
  `hardware_identity` shows a refused mode has its link closed and
  shows `refused: <modes>` in `DescribeServers`. A host already in
  service is cordoned instead: nothing new is placed on it, and its
  instances keep running. A build without the matching option refuses
  to turn a setting on. Nothing is judged until the data layer commits
  its first policy, so existing regions upgrade by cordoning, never
  cutting off. Direct-drive hosts are recognised once the
  antikythera-proto pin moves past the antikythera work that adds them.
  antikythera cardless-host-option task 8.
