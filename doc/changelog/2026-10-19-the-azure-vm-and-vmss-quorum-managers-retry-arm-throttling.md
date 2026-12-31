- **The Azure VM and VMSS quorum managers retry ARM throttling.** ARM answers
  a throttled request with 429, and azure-core-cpp's retry policy leaves 429
  out of its default status codes, so one throttled read failed the whole
  call. An Azure-only Real Cloud Tests run on October 19 failed this way on a
  scale-set capacity read. Both managers and the real-cloud test's own ARM
  pipeline now retry 429, honouring Retry-After.
