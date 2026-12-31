- **DynamoDB Streams no longer lose records after a node is killed
  mid-split.** A `dynamodb_gateway_node` killed after a split reached
  its engine but before it saved `layout.json` came back with the
  parent group on its old range and ran the split again. That reset the
  new group to the split point, so it re-applied writes it already held
  and logged no stream record for them, and it moved that node's stream
  names an epoch away from the other replicas'. A split now leaves alone
  a group whose start record the engine already holds (#1446).
