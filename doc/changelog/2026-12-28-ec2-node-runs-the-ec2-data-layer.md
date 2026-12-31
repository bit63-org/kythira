- **`ec2_node` runs the EC2 data layer.** With `KYTHIRA_NODE_ID` set,
  the daemon hosts the catalog, account and network data groups on a
  multi-raft host and every member serves the whole API: writes go to
  each group's leader (forwarded with an HMAC under
  `EC2_FORWARD_SECRET`) and answer once the local replica applied them,
  describes read the local replica, and page tokens from one member page
  on another. VPCs, subnets, route tables, interfaces, key pairs and the
  EBS defaults now survive restarts and member loss. Without a node id
  it runs over in-process stores as before (ec2-compatible-api task
  12a-1).
