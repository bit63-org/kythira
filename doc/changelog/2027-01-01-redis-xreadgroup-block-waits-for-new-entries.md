- **Redis `XREADGROUP BLOCK` waits for new entries.** A consumer parks at
  its gateway until an entry past the group's last-delivered ID arrives,
  each new entry serves one waiting consumer, and deleting the key or
  destroying the group answers `NOGROUP`, as in Redis 7.4. Waiting
  consumers do not write while they wait, so they never wake each other.
