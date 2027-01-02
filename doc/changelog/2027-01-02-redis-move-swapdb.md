- **Redis `MOVE`, `COPY … DB` and `SWAPDB` work across databases.**
  `MOVE` and `COPY … DB` run as one transaction across the two
  databases' key spaces (so they need transactions on) and keep the
  value's type and deadline; `SWAPDB` swaps two databases with one
  catalog write, which every gateway serves from its next catalog
  refresh (`doc/redis-gateway.md`, *Databases*;
  `.kiro/specs/redis-general-data-types/` task 44).
