- **A metal boot node can be told its discovery and wipe images.** The
  boot layer has always chained unknown machines to a discovery image
  and wiping hosts to a wipe image, but the daemon had no setting for
  either, so a real boot node told every such machine to exit. The new
  `KYTHIRA_METAL_DISCOVERY_IMAGE` and `KYTHIRA_METAL_WIPE_IMAGE` name
  them by SHA-256, with an optional S3 location; the wipe image defaults
  to the discovery image, whose init also wipes (metal-host-lifecycle
  task 15a-1).
