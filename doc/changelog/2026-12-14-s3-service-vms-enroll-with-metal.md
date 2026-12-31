- **S3 service VMs enroll with metal.** An S3 service VM enrolls through
  its host's TPM (via hull's proxy) with its own attestation key, after
  its host and against the host's measurements plus its own image, and
  gets a 7-day certificate naming the host and the S3 service only,
  which it renews like a host (task 19b).
