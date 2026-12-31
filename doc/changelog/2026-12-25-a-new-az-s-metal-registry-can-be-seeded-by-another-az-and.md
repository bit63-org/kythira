- **A new AZ's metal registry can be seeded by another AZ and then move
  onto its own members.** `KYTHIRA_METAL_VOTERS` names the members that
  vote when the registry is first made, and other data members wait as
  learners. The new admin calls `AddRegistryMember`,
  `RemoveRegistryMember` and `DescribeRegistryMembers` move the data
  layer one member at a time, with the quorum kept throughout
  (metal-host-lifecycle task 14a-1).
