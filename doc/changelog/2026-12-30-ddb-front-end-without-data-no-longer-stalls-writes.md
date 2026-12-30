- **A DynamoDB front end that used to hold data no longer stalls
  writes.** After a data node is moved off and restarted as a front end
  without data, the other nodes can still send it work meant for a
  replica, and its own first catalog lookup can go to itself. It used to
  sit on those calls for 20 seconds while holding a lock its clients
  needed, so writes through it nearly stopped, and so did writes through
  front ends that tried it while looking for a new leader. It now turns
  such calls away at once, and the sender moves on to a real replica.
