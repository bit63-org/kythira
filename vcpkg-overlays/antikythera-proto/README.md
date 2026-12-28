# antikythera-proto overlay port

Antikythera's header-only wire formats, from
[bit63-org/antikythera](https://github.com/bit63-org/antikythera) at a pinned
commit, exported as `antikythera::proto`. kythira's khold module
(`services/khold/`, `.kiro/specs/khold-block-service/` Requirement 1.4)
consumes it for hold wire versions 1 and 2, the signed `VolumeLayout`, the
reports and the signing test vectors; the EC2 module
(`services/ec2/`, `.kiro/specs/ec2-compatible-api/` task 1) consumes it for
`proto::ec2_id`, the link framing, envelopes, reports and the frames the
controller signs, and helm's mailbox slot codec for the commands.

## What it installs

- `include/antikythera/proto/*.hpp`: every header of antikythera's
  `src/proto/`.
- `include/antikythera/common/{wire,crc32c}.hpp`: the two helpers those
  headers include.
- `include/antikythera/helm/{mailbox,device_pool}.hpp` and
  `share/antikythera-proto/src/helm/mailbox.cpp`: helm's mailbox slot codec
  (header, command bodies, the signed slot image). A controller signs a slot
  and sends it inside an `Envelope`. Its one source file is installed as
  source, not compiled: it needs `std::expected`, vcpkg would build it with
  the consumer's compiler, and kythira's Clang 18 legs lack it. The config
  file names it in `ANTIKYTHERA_PROTO_MAILBOX_SOURCE`, and kythira's EC2
  module compiles it where the toolchain can.
- `include/antikythera/hold/master/{master,master_state}.hpp` and
  `share/antikythera-proto/src/hold/master/{master,master_state}.cpp`: the
  hold volume master (`ak_hold_master`) and its committed-state encoding.
  The EC2 module links it on each volume group's leader
  (`.kiro/specs/ec2-compatible-api/` task 9) rather than porting the rules.
  Installed as source for the same reason as the mailbox codec, named in
  `ANTIKYTHERA_PROTO_HOLD_MASTER_SOURCES`.
- `include/antikythera/objstore/*.hpp` and
  `share/antikythera-proto/src/objstore/*.cpp`: antikythera's object store
  client (image manifest versions 1 and 2, `ObjectStore` with list and
  remove, the S3 client and SigV4 signer, the HTTP response and
  ListObjectsV2 parsers, the streamed manifest reader, `Fetcher` and
  `ChunkCache`). khold's snapshots
  upload chunks and column parts with it and restores fetch them
  (`.kiro/specs/khold-block-service/` tasks 27-28). Installed as source for
  the same reason as the mailbox codec, named in
  `ANTIKYTHERA_PROTO_OBJSTORE_SOURCES`; it needs OpenSSL.
- `share/antikythera-proto/antikythera-proto-config.cmake`: the
  `antikythera::proto` interface target, whose include directory is
  `include/antikythera`, so a consumer writes `#include "proto/volume_layout.hpp"`
  exactly as antikythera does.

Nothing is compiled by the port. The headers depend only on the standard library (and
`<nmmintrin.h>` on x86, for the SSE4.2 CRC32C path, which they enable per
function with `target("sse4.2")`).

## Why a port and not a copy

The codecs are antikythera's: its CI fuzzes them and its roles speak them.
A copy in kythira would drift. A pinned port keeps one source of truth, and
kythira's khold and EC2 tests reproduce antikythera's test vectors
(`proto/test_vectors.hpp`) byte for byte, so a pin that changes a wire
format without a matching kythira change fails in kythira's CI.

It is a default dependency in `vcpkg.json` rather than a feature: it
installs in seconds, and a default dependency is in every cached
`vcpkg_installed` tree.

## Toolchain

The headers use `std::expected`, which libstdc++ provides only when the
compiler reports `__cpp_concepts >= 202002L`: GCC 13 and newer, Clang 19 and
newer. Clang 18 over libstdc++ 13, which kythira's clang legs and
clang-tidy use, does not. The top-level `CMakeLists.txt` probes for it and
builds khold only where it compiles; see `services/khold/README.md`. The EC2
module builds everywhere: `proto/ec2_id.hpp` needs nothing newer, and only
its fleet-link parts (the vectors test, signing, the fleet layer) are left
out where `std::expected` is missing; see `services/ec2/README.md`.

## Moving the pin

Change `REF` in `portfile.cmake` to a commit on antikythera's `main` (the
full 40-character id) and run khold's and EC2's tests
(`ctest -L khold-module`, `ctest -L ec2-module`). A wire change in
antikythera needs the matching khold or EC2 change in the same kythira pull
request. The licence is
antikythera's Apache-2.0, installed as the port's copyright file.
