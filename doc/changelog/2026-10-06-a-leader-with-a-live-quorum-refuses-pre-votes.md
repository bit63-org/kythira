- **A leader with a live quorum refuses pre-votes.** `handle_request_pre_vote()`
  granted a pre-vote from a node whose log was current even when the receiver
  was the leader itself, so in a three-node cluster a rejoining follower could
  collect a pre-vote majority and raise its term. A leader now refuses while a
  majority of voters, itself included, answered it within an election timeout
  (etcd's CheckQuorum lease); one that has lost touch with a majority still
  grants, so it can be replaced. Found by the new HTTP isolated-follower test.
