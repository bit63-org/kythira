- **A fleet's release and audit can reach an image store whose
  certificate comes from the fleet's own CA.** The lab's store is a
  Kythira S3 on reliant with a certificate from the lab's boot CA,
  which the runners' aws CLI does not trust. An `IMAGE_STORE_CA`
  variable (the CA's PEM) in `image-publish-<fleet>` and
  `image-audit-<fleet>` is passed to every store call as `--ca-bundle`,
  and only to those, so calls to AWS keep the system trust store.
  `releases/publish.py` takes `--ca-bundle` for it. Leave the variable
  out for a store with a public certificate.
