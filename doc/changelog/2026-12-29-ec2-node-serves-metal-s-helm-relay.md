- **`ec2_node` serves metal's helm relay.** The data layer's admin
  listener now also answers `POST /kythira-ec2/v1/helm` to the client
  identities `EC2_HELM_CLIENTS` lists, so kythira metal's `helm` power
  driver and drive sanitizer (`KYTHIRA_METAL_HELM_RELAY`) reach a real
  deployment: an order is recorded in the server group once per origin,
  signed with the controller key and sent to the host's helm. The admin
  and helm lists stay apart (ec2-compatible-api task 12a-2b).
