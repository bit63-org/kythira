- **A fleet's boot image release can now be signed and published by
  hand from main.** Dispatching the Image release workflow with a fleet
  and a channel reads the fleet's profile from its
  `image-publish-<fleet>` environment, takes the next release number
  from the ledger (`releases/publish.py --next-number`), builds twice
  and compares, then waits for Clark's approval before signing with
  the fleet's KMS keys and boot-checking every UKI, and publishes from
  the fleet's runner with a store key that cannot sign. The lab fleet
  needs its `image-publish-lab` environment, its S3 store and its
  control plane keys before a first run. The pipeline's pull request
  jobs after the two builds no longer skip silently. Image release
  pipeline tasks 7b and 8b, fleet half; see
  [releasing-images.md](../releasing-images.md).
