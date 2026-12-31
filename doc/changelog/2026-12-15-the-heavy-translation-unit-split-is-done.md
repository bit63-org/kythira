- **The heavy translation unit split is done.** A cold inventory of
  every compile, repeated on the same hosted runners as on December 11,
  puts the `heavy_tu` pool's summed compile, the floor of a cold
  build's serial tail, at 268 min on clang++-18 (was 292) and 246 min on
  g++-14 (was 289), with 23 more files in the tree. Report in
  `.kiro/specs/heavy-translation-unit-split/inventory-2026-12-15.md`
  (task 8).
