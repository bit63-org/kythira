- **The Redis gateway answers `LCS` and `SUBSTR`.** `LCS` finds the
  longest common subsequence of two strings, with `LEN`, `IDX`,
  `MINMATCHLEN` and `WITHMATCHLEN`, and its answers, the `IDX` ranges
  included, match Redis 7.4's in 3,000 recorded cases; the two keys may
  sit on different groups. `SUBSTR` is `GETRANGE` under its old name.
  Both work in `MULTI` and scripts, at any format level.
