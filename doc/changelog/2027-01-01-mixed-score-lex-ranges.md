- **Lex ranges over a sorted set with several scores answer as Redis
  does.** `ZRANGEBYLEX`, `ZREVRANGEBYLEX`, `ZRANGE ... BYLEX`, `ZLEXCOUNT`
  and `ZREMRANGEBYLEX` assume every member shares one score. Redis leaves
  the answer undefined when they don't; Kythira now walks such a set the
  way Redis walks a set of up to 128 members, instead of returning
  whatever a binary search found. The differential suite found it.
