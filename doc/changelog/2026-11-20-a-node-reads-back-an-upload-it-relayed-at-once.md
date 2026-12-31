- **A node reads back an upload it relayed at once** (GitHub issue 942).
  rclone's WebDAV backend sends a `PROPFIND` for each file right after
  its `PUT`. When the `PUT` had gone through a follower, that follower
  had often not yet applied the commit and answered 404. rclone counted
  the upload as failed and sent it again, so 5 or 6 of 24 files went
  twice. The leader now returns its applied index on a relayed `PUT` or
  `DELETE` (`X-Kythira-Applied-Index`), and the relaying node waits until
  it has applied that index before it answers. The wait is usually a few
  milliseconds; `cache_relay_apply_waits` and `cache_relay_apply_wait_ms`
  in `INFO` count it.
