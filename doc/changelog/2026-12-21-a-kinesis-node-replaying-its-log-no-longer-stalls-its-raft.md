- **A Kinesis node replaying its log no longer stalls its Raft groups.**
  The stream state machine fsyncs the record segments an append wrote
  before `apply()` returns, and the node applies committed entries under
  its mutex, up to 100 at a time. A node recreated with a backlog paid one
  fsync per entry with the mutex held: on the busy bit63 disk its tick
  waited 30 to 51 s, the groups lost their leaders, and the container
  scenario's channel stream never became ACTIVE. State machines that
  model the new `batched_durability_state_machine` (the stream state
  machine, through `transactional_state_machine`) are now made durable
  once per run of applied entries; the node hands a run's results to
  their waiters only after that, fails them if it fails, and skips the
  automatic snapshot until a sync succeeds.
