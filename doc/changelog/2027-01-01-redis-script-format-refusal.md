- **Redis scripts get the format refusal for typed values.** A
  `redis.call` of a sorted-set or geo command on a group below format
  level 8 answers the same `KYTHIRA.FORMAT` refusal as the command does
  outside a script, instead of writing a value an older replica of the
  group could not read or snapshot.
