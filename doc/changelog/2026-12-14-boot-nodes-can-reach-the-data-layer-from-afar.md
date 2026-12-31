- **Boot nodes can reach the data layer from afar.** The data layer
  answers a boot node's snapshot and discovery calls, knowing it only by
  its certificate; a boot node keeps a sealed last copy of its snapshot
  to serve hosts in service while the data layer is away, and caches
  images from S3 only once their digest matches (task 5b, first half).
