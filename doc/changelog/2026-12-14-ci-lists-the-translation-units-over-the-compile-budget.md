- **CI lists the translation units over the compile budget.** Each
  Build & Test and Full suite leg now ends its sccache statistics with
  `scripts/report-slow-tus.py`: every compile that missed the cache and
  took longer than 120 s, slowest first, in the job summary, plus one
  warning annotation. It never fails the job (task 6).
