- **EC2 sends security groups to servers and turns enforcement on.** The
  third part of EC2 task 17b: every server hosting an interface of a VPC
  gets a signed `SecurityPolicy` frame with the groups its interfaces
  use, sent after the VPC's config and before its mapping, and
  `MapUpdate` now marks every interface the API made as enforced, so
  antikythera filters its traffic by its groups. Interfaces made before
  security groups stay unfiltered. Nothing changes on a running fleet
  until `ec2_node` publishes network frames (EC2 task 13).
