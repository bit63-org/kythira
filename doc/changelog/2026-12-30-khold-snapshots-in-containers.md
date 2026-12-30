- **khold snapshots run end to end in containers.** The test controller
  now sends snapshot ops to the nodes, assembles each snapshot's manifest
  in an S3 store and cleans up a deleted snapshot's objects, using a new
  library the EC2 module will run in production. A new container
  scenario takes snapshots while a load writes, and checks that each one
  reads back as a single point in time of what was written; it then
  deletes one and checks the others are still whole (khold task 27f).
