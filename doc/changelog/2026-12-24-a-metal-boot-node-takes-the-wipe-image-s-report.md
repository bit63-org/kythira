- **A metal boot node takes the wipe image's report.** `POST /v1/wipe`
  on the boot surface carries the per-drive results and the one-use
  token to the data layer, directly or over the uplink, which takes it
  only for the boot node's own hosts (metal-host-lifecycle task 12b).
