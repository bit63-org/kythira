- **Metal can reach S3.** A blob node reports its metal host on its
  internal listener, and a metadata node serves metal's host link on
  `KYTHIRA_S3_METAL_LISTEN` over mutual TLS. A daemon test drains a blob
  node through the link while a writer keeps writing, and every
  acknowledged object reads back (s3-compatible-storage task 24b).
