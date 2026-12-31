- **Metal hands hosts to their services and drains through them.** The
  registry leader joins each host to the services that own it (EC2,
  khold, S3, and both for a storage VM host's service VMs), tells them
  when its state or failure domains change, and drains by asking and
  polling them; a drain that would strand replicas is refused unless
  `DrainHost` says `Force`, and `DeadlineMinutes` sets EC2's
  scheduled-event deadline (task 11, metal's side; the services answer
  through one JSON call over mutual TLS).
