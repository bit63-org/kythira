- **Moving a volume between hold and khold no longer destroys its key.**
  When a migration ended by deleting a khold end while the volume went
  on serving from hold (a move to hold cut over, or a move to khold
  stopped), khold's controller saw the lineage's last khold volume go
  and erased the lineage: it destroyed the key the hold volume still
  encrypts with, and refused that lineage from then on. A migration's
  own delete of its khold end now keeps the lineage when the other end
  is hold. antikythera's hold volume master had the same flaw for its
  end and gains `delete_migrated()` (bit63-org/antikythera#383).
