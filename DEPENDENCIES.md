# Dependencies

This document lists the dependencies required to build and use the network simulator library.

## Required Dependencies

### C++ Compiler
- **GCC 13+**, **Clang 16+**, or **MSVC 2022+**
- Must support C++23 standard
- Concepts support required

### Build System
- **CMake 3.20 or higher**

### Libraries

#### folly (Facebook Open-source Library)
- **Status**: Required for full implementation
- **Purpose**: Provides Future/Promise implementation and executor framework
- **Installation**:
  ```bash
  # Ubuntu/Debian
  sudo apt-get install libfolly-dev

  # macOS (Homebrew)
  brew install folly

  # From source
  git clone https://github.com/facebook/folly.git
  cd folly
  mkdir build && cd build
  cmake ..
  make
  sudo make install
  ```

#### Boost
- **Status**: Required
- **Components**: system, thread, unit_test_framework, json
- **Minimum Version**: 1.70+
- **Notes**: `boost::json` is a *compiled* component, not header-only — a consumer that
  parses JSON must link it or fail at link time rather than at configure time. Consumed by
  `acme_certificate_provider.hpp` and by the OCI providers
  (`oci_http_client.hpp`, and the `oci_instance_pool_quorum_manager.hpp` /
  `oci_certificates_provider.hpp` built on it), which parse every OCI REST response through it.
- **Installation**:
  ```bash
  # Ubuntu/Debian
  sudo apt-get install libboost-all-dev

  # macOS (Homebrew)
  brew install boost
  ```

#### cpp-httplib
- **Status**: Required
- **Purpose**: The HTTP client and server behind `cpp_httplib_client`/`cpp_httplib_server`
  (`include/raft/http_transport.hpp`), `acme_certificate_provider.hpp`'s ACME (RFC 8555)
  client, and `oci_http_client.hpp` — the signed-JSON transport shared by
  `oci_instance_pool_quorum_manager.hpp` and `oci_certificates_provider.hpp`.
- **Notes**: Unconditional, header-only, and supplied by vcpkg. Listed here because it was
  previously undocumented despite being required; the OCI components add no dependency of
  their own, they only add consumers of this one.
- **Minimum Version**: 0.58.0. Older releases have unauthenticated remote crash bugs
  (negative chunk sizes, decompression bombs past `set_payload_max_length`, multipart
  `filename*` regex stack overflow). The builtin baseline predates the fixes, so
  `vcpkg-configuration.json` takes `cpp-httplib` (with `openssl` and `c-ares`, for
  DTLS/DNS crash fixes) from a `microsoft/vcpkg` git registry at a newer commit, leaving
  every other port on the baseline. libcoap 4.3.5b comes from
  `vcpkg-overlays/libcoap`, a copy of that registry's port plus a patch for an upstream
  release-build regression in its certificate callback (see that directory's README).

#### antikythera-proto (Apache-2.0) — khold and EC2 modules
- **Status**: Default vcpkg dependency; used only when `CONFIG_KHOLD=y` or `CONFIG_EC2=y`
- **Purpose**: antikythera's header-only wire formats (hold wire versions 1 and 2,
  `VolumeLayout`, reports, the link, envelopes and controller frames, `ec2_id`,
  signing test vectors) and helm's mailbox slot codec, which the khold block service
  (`services/khold/`, `.kiro/specs/khold-block-service/` Requirement 1.4) and the EC2
  controller (`services/ec2/`, `.kiro/specs/ec2-compatible-api/` task 1) speak with
  oar-blk and helm. Exported as `antikythera::proto`.
- **Notes**: Supplied by `vcpkg-overlays/antikythera-proto`, which fetches
  `bit63-org/antikythera` at a pinned commit with `vcpkg_from_git` and installs
  `src/proto/*.hpp`, `src/common/{wire,crc32c}.hpp` and `src/helm/mailbox.hpp`;
  nothing is compiled. Most headers need `std::expected` (GCC 13+, Clang 19+ over
  libstdc++), so khold, and EC2's fleet-link parts, are skipped on Clang 18 builds
  (see the port's README).

## Optional Dependencies

### libfiu (Fault Injection Userspace) — test-only
- **Status**: Optional, test-only — chaos test targets only compiled when detected
- **Purpose**: Provides `fiu_do_on()` / `fiu_fail()` fault injection API used by chaos tests
- **Minimum Version**: 0.6
- **Installation**:
  ```bash
  # Ubuntu/Debian
  sudo apt install libfiu-dev

  # Verify
  pkg-config --modversion libfiu
  ls /usr/include/fiu.h /usr/include/fiu-local.h /usr/include/fiu-control.h
  ```
- **Notes**: When libfiu is absent, the build is fully clean; chaos test targets are simply
  not compiled. The production library and all other tests are never affected.

### OpenSSL ≥ 3.0 — certificate_authority (CA testing/provisioning framework)
- **Status**: Optional — already a project dependency (HTTPS/TLS support); this component
  reuses the same `find_package(OpenSSL QUIET)` detection
- **Purpose**: `EVP_PKEY` key generation, `X509`/`X509_CRL` construction and signing, and
  `X509V3` extension handling for `include/raft/certificate_authority.hpp`, `ca_service`,
  and `ca_cluster_node`
- **Notes**: When OpenSSL is not detected, the `certificate_authority` target, `ca_service`,
  `ca_cluster_node`, and any test target depending on them are simply not defined; the rest
  of the build is unaffected (`KYTHIRA_HAS_OPENSSL` mirrors the existing `KYTHIRA_HAS_LDNS` /
  `KYTHIRA_HAS_POCO_DNSSD` optional-dependency pattern).
- **Additional consumers**: `acme_certificate_provider.hpp` (JWS/ES256 request signing) and
  `oci_signing.hpp` — the latter implements OCI Request Signing Version 1 (RSA-SHA256 over a
  canonical string) entirely on OpenSSL EVP primitives, which is precisely why OCI support
  needs no vendor SDK and adds nothing to `vcpkg.json`.

### OCI (Oracle Cloud Infrastructure) — no new dependency
- **Status**: Built by default; opt out with `CONFIG_OCI_QUORUM_MANAGER=n` and/or
  `CONFIG_OCI_CERTIFICATES_PROVIDER=n`. Both `depends on CONFIG_HTTP_TRANSPORT_TLS`, so
  a configuration with that off (`configs/minimal_defconfig`) builds no OCI support at all.
- **Purpose**: `oci_instance_pool_quorum_manager.hpp` and `oci_certificates_provider.hpp`.
- **Notes**: Listed for discoverability rather than because anything must be installed.
  Unlike the AWS/GCP/Azure entries below, there is **no vendor SDK to detect** and no
  `find_package` call: the providers sign their own requests against OpenSSL and send them
  over cpp-httplib, parsing responses with `boost::json` — all three already required above.
  The kconfig flags therefore select whether OCI support is *built*, not whether a dependency
  was *found*, so disabling them can never be the cause of a configure failure.

  The `HTTP_TRANSPORT_TLS` dependency is not cosmetic. Every OCI endpoint is https, and
  that symbol is the only thing in this tree that defines `CPPHTTPLIB_OPENSSL_SUPPORT` —
  without which cpp-httplib rejects an https origin outright. OCI support would otherwise
  build cleanly and fail on its first real call, with a whole green test suite behind it,
  since every OCI test points `endpoint_override` at a plain-http local server.

### gRPC + Protocol Buffers — gRPC transport
- **Status**: Optional — `raft_grpc_transport` target only compiled when detected
  (and Folly is available); mirrors the libcoap graceful-degradation pattern
- **Purpose**: HTTP/2 + Protocol Buffers implementation of the
  `network_client`/`network_server` concept family
  (`include/raft/grpc_transport.hpp`, `grpc_transport_impl.hpp`). `protoc` +
  `grpc_cpp_plugin` generate `raft.pb.{h,cc}`/`raft.grpc.pb.{h,cc}` from
  `proto/raft.proto` at build time (generated code is not checked in)
- **Minimum Version**: gRPC ≥ 1.42 provides the stable (non-experimental)
  callback API this transport uses; the version is left unpinned in `vcpkg.json`
  so the project's pinned `builtin-baseline` supplies it (that baseline's gRPC
  is well past 1.42), avoiding an unsatisfiable `version>=` constraint against
  the baseline
- **Installation**: `grpc` vcpkg port (declared in `vcpkg.json`); pulls in
  Protobuf transitively
- **Notes**: `find_package(gRPC CONFIG)` / `find_package(Protobuf CONFIG)` back
  `GRPC_TRANSPORT_FOUND` and the `GRPC_TRANSPORT` Kconfig symbol. When gRPC/
  Protobuf are absent the `raft_grpc_transport` target and its tests/example are
  simply not defined; the rest of the build is unaffected. Under
  `-DKYTHIRA_KCONFIG_STRICT=ON`, `CONFIG_GRPC_TRANSPORT=y` with gRPC missing is a
  hard configure error. See `.kiro/specs/grpc-transport/` and
  `doc/grpc_transport_README.md`.

### libnyoci (MIT) — alternate CoAP transport backend
- **Status**: Optional and **opt-in** — not part of a default install. Enabled by
  the `coap-libnyoci` vcpkg feature and the `COAP_TRANSPORT_LIBNYOCI` Kconfig
  symbol (default `n`). Additive rather than a replacement: it does *not* depend
  on `COAP_TRANSPORT`, and both CoAP backends can be built into one tree
- **Purpose**: a second implementation of the `network_client`/`network_server`
  concept family speaking CoAP —
  `coap_libnyoci_client`/`coap_libnyoci_server`
  (`include/raft/coap_transport_libnyoci_impl.hpp`) — over
  [libnyoci][libnyoci] instead of libcoap. libnyoci is a full RFC 7252 stack, so
  it owns the socket, the message/token layer, retransmission of confirmable
  messages, duplicate suppression and Block2 transfer; the adapter only bridges
  its C callbacks into `future_template<...>` promises
- **Version**: pinned to commit `11a6e1b` (master, 2019-04-15), **not** the
  `0.07.00rc1` tag — that tag is the 2017 initial release and predates both the
  fuzzing/robustness fixes and the `nyoci_inbound_get_path()` signature the
  adapter calls
- **Installation**: built from source by the `vcpkg-overlays/libnyoci` overlay
  port. Because libnyoci is **autotools**, the port uses `vcpkg_configure_make`
  + `vcpkg_install_make` + `vcpkg_fixup_pkgconfig`, and the host needs the
  autotools chain *plus* `autoconf-archive` (`configure.ac` calls `AX_PTHREAD`):
  ```bash
  sudo apt install autoconf automake libtool autoconf-archive pkg-config
  cmake -S . -B build -DVCPKG_MANIFEST_FEATURES=coap-libnyoci
  ```
- **Notes**: discovery is `pkg_check_modules(LIBNYOCI QUIET libnyoci)` — libnyoci
  ships no CMake config package — and backs `LIBNYOCI_AVAILABLE`. When absent,
  the adapter header still compiles (keeping its full concept surface, so the
  conformance test's `static_assert`s stay meaningful) and its integration tests
  skip rather than fail. Under `-DKYTHIRA_KCONFIG_STRICT=ON`,
  `CONFIG_COAP_TRANSPORT_LIBNYOCI=y` with libnyoci missing is a hard configure
  error.

  **Security**: the port enables libnyoci's OpenSSL DTLS plugin
  (`--enable-tls`), which backs `dtls_psk`, `dtls_pki` and `dtls_rpk`. kythira's own
  `coap_security_provider` is not reusable here — it is expressed entirely in
  libcoap types — so DTLS *configuration* forks per backend, though the config
  surface (`coap_client_config`, `translate_legacy_fields()`) is shared.
  `oscore` works too, but through a different route: `include/raft/oscore.hpp`
  implements RFC 8613 against CoAP message bytes, so object security does not
  depend on the CoAP library at all. `dtls_rpk` needs the RFC 7250
  certificate-type extensions, which arrived in OpenSSL 3.2: the vcpkg baseline's
  OpenSSL has them, but a build against an older OpenSSL **refuses `dtls_rpk` at
  construction** rather than silently downgrading. Note the plugin is
  upstream-"experimental" and calls OpenSSL 1.x-era APIs that are
  deprecated-but-present in 3.x.

  **DTLS-PKI needs small certificates.** libnyoci reads every inbound datagram
  into a fixed `char packet[NYOCI_MAX_PACKET_LENGTH+1]` — 1033 bytes by default
  — and that applies to DTLS handshake records too. An RSA-2048 certificate
  flight overruns it and is silently truncated, so the handshake stalls and the
  request times out with no diagnostic. ECDSA P-256 fits comfortably; use it, or
  build libnyoci with a larger `NYOCI_MAX_CONTENT_LENGTH`. PSK is unaffected.

  **Block-wise**: libnyoci implements **Block2 but no Block1**, so an over-large
  *request* is rejected with a descriptive error instead of being split — this
  bounds InstallSnapshot. See `.kiro/specs/coap-transport-libnyoci/`,
  `doc/coap_library_alternatives.md`, and `doc/TODO.md` for the OSCORE
  follow-up.

  A translation unit must include **either** `raft/coap_transport.hpp` **or**
  `raft/coap_transport_libnyoci_impl.hpp`, never both: libcoap defines the CoAP
  option numbers as macros and libnyoci as enumerators, so the two C headers
  cannot coexist. They do not conflict at link time.

### cantcoap (BSD-2-Clause) — codec-only CoAP transport backend
- **Status**: Optional and **opt-in**. Enabled by the `coap-cantcoap` vcpkg
  feature and the `COAP_TRANSPORT_CANTCOAP` Kconfig symbol (default `n`).
  Additive: independent of both `COAP_TRANSPORT` and
  `COAP_TRANSPORT_LIBNYOCI`, and all three CoAP backends can coexist in one
  build
- **Purpose**: a third implementation of the `network_client`/`network_server`
  concept family — `coap_cantcoap_client`/`coap_cantcoap_server`
  (`include/raft/coap_transport_cantcoap_impl.hpp`). cantcoap is a CoAP
  **message codec only**: it builds and parses RFC 7252 PDUs and provides no
  socket, no retransmission, no duplicate detection, no block-wise state machine
  and no DTLS. The adapter supplies all of that, reusing kythira's existing
  `pending_message` / `received_message_info` / `block_option` scaffolding and
  the transport-neutral OSCORE implementation in `include/raft/oscore.hpp`
  (with the EDHOC bootstrap when lakers is present). DTLS is OpenSSL driven over
  the adapter's own socket (`include/raft/coap_cantcoap_dtls.hpp`), so it needs
  no library beyond the OpenSSL kythira already links; `dtls_rpk` additionally
  needs OpenSSL 3.2 or later
- **Version**: pinned to commit `99e9ed5` (master, 2026-05-09). cantcoap
  publishes no tags at all, so a commit pin is the only option; unlike libnyoci
  the project is still maintained, so periodic re-pinning is worthwhile
- **Installation**: built from source by the `vcpkg-overlays/cantcoap` overlay
  port. Upstream ships **no build system**, so the port vendors a
  `CMakeLists.txt` into the source tree and drives it with the standard
  `vcpkg_cmake_*` helpers:
  ```bash
  cmake -S . -B build -DVCPKG_MANIFEST_FEATURES=coap-cantcoap
  ```
  No unusual host tooling is required — this is the cheap end of the packaging
  spectrum, in contrast to libnyoci's autotools port.
- **Notes**: discovery is `find_package(cantcoap CONFIG)` against the config
  package the vendored build exports, and backs `CANTCOAP_AVAILABLE`. When
  absent, the adapter header still compiles with its full concept surface and
  its integration tests skip rather than fail.

  **Security**: OSCORE works (object security, via `raft/oscore.hpp`); **DTLS is
  refused at construction**. cantcoap is cleartext-only and, unlike libnyoci,
  has no DTLS plugin to drive — supplying it would mean implementing the DTLS
  handshake and record layer over this backend's own socket. The EDHOC bootstrap
  is likewise not served here yet; static OSCORE credentials work.

  As with libnyoci, a translation unit must include **either**
  `raft/coap_transport.hpp` **or** `raft/coap_transport_cantcoap_impl.hpp`,
  never both: libcoap defines the CoAP option numbers as macros and cantcoap as
  enumerators, so the two headers cannot coexist. Nor can the cantcoap and
  libnyoci headers, for the same reason.

### AWS SDK ACM Private CA component — aws_acm_pca_provider
- **Status**: Optional — independent of the core `KYTHIRA_HAS_AWS_SDK` component set
  already used by `aws_ec2_quorum_manager`/`aws_asg_quorum_manager`
- **Purpose**: `Aws::ACMPCA::ACMPCAClient` calls (`IssueCertificate`, `GetCertificate`,
  `GetCertificateAuthorityCertificate`, `RevokeCertificate`) backing
  `aws_acm_pca_provider`, one of two `certificate_provider` implementations
- **Notes**: `find_package(AWSSDK QUIET COMPONENTS acm-pca)` defines
  `KYTHIRA_HAS_AWS_ACM_PCA`. Environments with the core AWS SDK but without this
  component still build everything except `aws_acm_pca_provider`.

### google-cloud-cpp ≥ 2.20 (compute component) — GCP Compute Engine and Managed Instance Group quorum managers
- **Status**: Optional — the GCP analogue of the core AWS SDK component set; the
  two quorum managers are only compiled when detected
- **Purpose**: `google::cloud::compute_instances_v1::InstancesClient`,
  `compute_instance_group_managers_v1::InstanceGroupManagersClient`, and
  `compute_zone_operations_v1::ZoneOperationsClient` calls
  (`instances.insert`/`.list`/`.get`/`.delete`/`.setLabels`,
  `instanceGroupManagers.get`/`.resize`/`.listManagedInstances`/
  `.deleteInstances`, `zoneOperations.get`) backing `gcp_compute_quorum_manager`
  and `gcp_mig_quorum_manager`
- **Minimum Version**: google-cloud-cpp ≥ 2.20 (CI builds 2.37.0)
- **Installation**: `google-cloud-cpp` vcpkg port with the `compute` and
  `privateca` features, declared in `vcpkg.json` under the opt-in `gcp`
  manifest feature (`--x-feature=gcp`) rather than the default dependency
  set. The `compute` component builds the entire Compute API surface (large),
  so keeping it behind a feature avoids forcing that build onto every CI
  matrix leg; the dedicated `gcp-sdk-build` CI job enables the feature and
  compiles the SDK-gated code against it. Operators wanting the GCP backends
  install with `--x-feature=gcp` (or add it to their own default set).
- **Notes**: `find_package(google_cloud_cpp_compute QUIET COMPONENTS
  compute_instances compute_instance_group_managers compute_zone_operations)`
  defines `KYTHIRA_HAS_GCP_SDK` when all three components are present. Backs the
  `GCP_SDK` Kconfig symbol. When absent, both GCP quorum managers are simply not
  defined; the rest of the build is unaffected.

### google-cloud-cpp (privateca component) — GCP Certificate Authority Service certificate provider
- **Status**: Optional — independent of `KYTHIRA_HAS_GCP_SDK` (mirrors how
  `KYTHIRA_HAS_AWS_ACM_PCA` is independent of `KYTHIRA_HAS_AWS_SDK`)
- **Purpose**: `google::cloud::privateca_v1::CertificateAuthorityServiceClient`
  calls (`CreateCertificate`, `GetCertificateAuthority`,
  `ListCertificateAuthorities`, `RevokeCertificate`) backing
  `gcp_privateca_certificate_provider`, the GCP analogue of `aws_acm_pca_provider`
- **Installation**: `google-cloud-cpp` vcpkg port with the `privateca` feature,
  declared under the opt-in `gcp` manifest feature (see the compute entry above)
- **Notes**: `find_package(google_cloud_cpp_privateca QUIET)` defines
  `KYTHIRA_HAS_GCP_PRIVATECA`. Backs the `GCP_PRIVATECA` Kconfig symbol.
  Environments with the compute components but without `privateca` still build
  everything except `gcp_privateca_certificate_provider`, and vice versa.

### google-cloud-cpp (storage component) — GCS object client for cloud persistence
- **Status**: Optional — independent of **both** `KYTHIRA_HAS_GCP_SDK` and
  `KYTHIRA_HAS_GCP_PRIVATECA`, and for a stronger reason than privateca's: the
  storage component shares no code with the Compute API surface, so a node that
  persists Raft state in GCS need not carry the quorum managers at all
- **Purpose**: `google::cloud::storage::Client` calls (`InsertObject`,
  `ReadObject`, `DeleteObject`, `ListObjects`, `GetObjectMetadata`) backing
  `gcp_gcs_client`, the GCS member of the `key_object_store` family that
  `object_store_persistence_engine` is generic over. It is the one provider
  client in that family that takes an SDK dependency: `azure_blob_client` and
  `alibaba_oss_client` speak REST directly and `aws_s3_client` reuses an SDK
  this tree already requires, but GCS authentication needs service-account JWT
  signing and Application Default Credentials, which is a security-critical
  component this library already provides (see `gcp_gcs_client.hpp`'s
  "Considered and rejected" note)
- **Minimum Version**: google-cloud-cpp ≥ 2.20 (CI builds 2.37.0). Two APIs are
  load-bearing: `IfGenerationMatch` (a well-known parameter over
  `std::int64_t`, so `IfGenerationMatch(0)` is create-only) and
  `LimitedErrorCountRetryPolicy(0)`, which is what holds the client to the
  retry-free contract `key_object_store` requires
- **Installation**: `google-cloud-cpp` vcpkg port with the `storage` feature,
  declared under the opt-in `gcp` manifest feature (see the compute entry
  above). **`storage` is also in google-cloud-cpp's own default feature set**,
  which this manifest never disables, so listing it changes nothing about what
  gets built today — it makes the dependency intentional, so an upstream change
  to those defaults cannot silently remove a component a persistence backend
  needs
- **Notes**: `find_package(google_cloud_cpp_storage QUIET)` defines
  `KYTHIRA_HAS_GCP_STORAGE`. Backs the `GCP_STORAGE` Kconfig symbol. When
  absent, `gcp_gcs_client` is simply not defined and a named configure-time
  STATUS message says so; the rest of the build is unaffected.

### Azure SDK for C++ (azure-core-cpp, azure-identity-cpp) — azure_vm_quorum_manager, azure_vmss_quorum_manager
- **Status**: Optional — `find_package(azure-core-cpp CONFIG)` +
  `find_package(azure-identity-cpp CONFIG)`
- **Purpose**: `Azure::Core::Http::HttpPipeline`-based ARM REST calls (there is no
  generated ARM Compute/Network management-plane client in the C++ SDK ecosystem)
  backing `azure_vm_quorum_manager` and `azure_vmss_quorum_manager`, plus
  `Azure::Identity::{EnvironmentCredential,ManagedIdentityCredential,AzureCliCredential,
  ChainedTokenCredential}` for authentication
- **Notes**: Defines `KYTHIRA_HAS_AZURE_SDK`. Independent of the AWS SDK entries
  above — an environment can have either, both, or neither.

### Azure Key Vault Keys SDK (azure-security-keyvault-keys-cpp) — azure_key_vault_ca_provider
- **Status**: Optional — independent of the core `KYTHIRA_HAS_AZURE_SDK` component
  set above, mirroring `AWS SDK ACM Private CA component`'s independence from
  `KYTHIRA_HAS_AWS_SDK`
- **Purpose**: `Azure::Security::KeyVault::Keys::KeyClient::Sign()` backing
  `azure_key_vault_ca_provider`, one of three `certificate_provider` implementations
- **Notes**: `find_package(azure-security-keyvault-keys-cpp CONFIG)` defines
  `KYTHIRA_HAS_AZURE_KEY_VAULT`. Environments with the core Azure SDK but without
  this component still build everything except `azure_key_vault_ca_provider`.

### libssh2 — real-EC2 `ca_cluster_node` deployment test
- **Status**: Optional, test-only — `ca_cluster_node_real_ec2_test` only compiled when
  detected (and only actually run against real AWS when `KYTHIRA_AWS_REAL_EC2_TESTS`
  is set at runtime — always compiled but runtime-skipped otherwise)
- **Purpose**: SSHes into freshly-launched EC2 instances to start `ca_cluster_node`
  once all three peers' addresses are known (the node binary itself never needs SSH)
- **Notes**: `find_package(libssh2 QUIET)`, falling back to a pkg-config check, defines
  `LIBSSH2_FOUND`. Without it, `ca_cluster_node_real_ec2_test` is simply not compiled;
  everything else is unaffected.

### ccache — faster rebuilds
- **Status**: Optional — the default launcher when present.
  `-DKYTHIRA_COMPILER_LAUNCHER=auto` (the default) takes ccache if it is on
  `PATH`, then sccache, then builds with no launcher at all, in which case the
  build is identical to today. `-DKYTHIRA_COMPILER_LAUNCHER=none` forces it off
  even when installed; the old `-DKYTHIRA_ENABLE_CCACHE=OFF` still works as an
  alias for one release and says so with a deprecation warning.
- **Purpose**: Skips recompiling a translation unit whose preprocessed content and
  compiler flags exactly match a prior compile. Measured on this project's own CI: a
  from-scratch rebuild where nothing changed since the last build dropped from 29m07s to
  11m59s (~59% reduction) — the remaining time is link time, which ccache cannot cache;
  a build that touches a widely-included header will see less benefit than this best case.
- **Installation**:
  ```bash
  # Ubuntu/Debian
  sudo apt install ccache

  # macOS (Homebrew)
  brew install ccache
  ```
- **Notes**: No `--max-size` configuration is required for local use — ccache's own
  5 GB default applies. Its own *default cache directory* is `~/.cache/ccache`
  (ccache ≥4.0 follows the XDG Base Directory spec; older `~/.ccache`-based
  documentation you may find online is for ccache 3.x) — CI explicitly sets
  `CCACHE_DIR=~/.ccache` to keep its `actions/cache` step's tracked path simple
  and predictable, but a local install needs no such override and can just use
  its real default. CI also uses smaller, explicit `--max-size` values scoped to
  each job's own disk budget (`.kiro/specs/ccache-adoption/`); that sizing is
  CI-only and not relevant to local use.

### sccache — the same idea, with the cache somewhere else
- **Status**: Optional, and **no local build needs it**. Named explicitly with
  `-DKYTHIRA_COMPILER_LAUNCHER=sccache`, or picked up by `auto` on a machine
  that has sccache but not ccache. An explicit name that is not on `PATH` is a
  configure error rather than a silent fallback — a launcher that quietly does
  nothing is worse than one that refuses, which this project learned from a
  ccache directory that nothing restored for five days.
- **Purpose**: What ccache does, except that the objects can live in object
  storage rather than on the machine that compiled them. That is why CI uses
  it (`.kiro/specs/oci-build-cache/`): a GitHub runner is destroyed after every
  job, so a local cache is cold every time, and this repository's Actions cache
  is over its 10 GB ceiling and evicting. sccache also caches **rustc**, which
  ccache cannot, so the `lakers` port's `cargo build` is cached for the first
  time. Measured on this repository: the `Full suite (stdexec)` leg's Build
  step went from 170.3 minutes to **3.0** at a 100% hit rate over 561
  translation units, and every `Build & Test` leg builds in 2.2–4.1 minutes.
  See `doc/ci_build_cache.md`.
- **Installation**: there is no apt package. CI installs a pinned release
  tarball verified by SHA-256; locally, take a release binary from
  <https://github.com/mozilla/sccache/releases> or `cargo install sccache`.
- **Pointing a local build at CI's bucket, read-only** — optional, and only
  worth it if you are rebuilding what CI has already built:
  ```bash
  export AWS_ACCESS_KEY_ID=...        # the kythira-build-cache-ro key
  export AWS_SECRET_ACCESS_KEY=...
  export AWS_ENDPOINT_URL=https://<namespace>.compat.objectstorage.<region>.oraclecloud.com
  export AWS_REGION=<region>
  export SCCACHE_BUCKET=kythira-build-cache
  export SCCACHE_ENDPOINT="$AWS_ENDPOINT_URL"
  export SCCACHE_REGION="$AWS_REGION"
  export SCCACHE_S3_KEY_PREFIX=sccache/
  sccache --start-server
  cmake -B build -G Ninja -DKYTHIRA_COMPILER_LAUNCHER=sccache ...
  ```
  The read-only key cannot write: sccache counts the refused uploads as cache
  write errors in `sccache --show-stats` and returns the compile anyway. That
  is the intended behaviour, not a misconfiguration — only a push to `main`
  writes what everyone else reads. See `doc/ci_build_cache.md`.
- **Notes**: sccache has no direct mode, so every lookup preprocesses; on a
  machine where ccache already works, ccache is usually the better local
  choice and is what `auto` picks. The two can coexist — the launcher is a
  configure-time choice per build tree, not a machine-wide one.

### mold — faster linking
- **Status**: Optional, build-time only. `-DKYTHIRA_LINKER=auto` (the default)
  uses mold when the compiler accepts `-fuse-ld=mold` and otherwise changes
  nothing. `-DKYTHIRA_LINKER=mold` or `=lld` asks for one by name and is a
  configure error when it is missing; `-DKYTHIRA_LINKER=default` opts out.
- **Purpose**: A parallel linker for this project's own executables. Link
  steps are about half of all build edges and no compiler cache can skip them.
  CI requests it by name in every linking job and checks each build's
  `.comment` section afterwards (`scripts/check-linker.sh`).
- **Installation**: `apt install mold`. CI uses Ubuntu 24.04's package, mold
  2.30.0, on x64 and arm64. Older distributions may ship a 1.x release, which
  nothing here has measured.
- **Notes**: Measured on CI (`.kiro/specs/mold-linker/` task 1, October 2026):
  summed link time fell **27.1%** on the clang++-18 x64 Release leg and
  **33.1%** on the clang coverage leg, with peak memory per link down from
  about 550 MiB to 65 MiB. **With clang, link against vcpkg ports built by
  clang too.** GCC-built static libraries keep a VTT inside the vtable's
  COMDAT group that clang does not emit, and mold rejects the result ("refers
  to a discarded COMDAT section probably due to an ODR violation") where
  ld.bfd silently tolerates it. CI's clang jobs build their ports with
  `CC=clang-18 CXX=clang++-18` and `-latomic`; see the
  `build-and-test` vcpkg step in `.github/workflows/ci.yml`. With GCC, the
  default vcpkg tree links fine.

### iPXE (GPL-2.0-or-later, with UEFI exceptions) — the metal boot node's network boot binary
- **Status**: Optional build input, fetched by a script and never linked
  into Kythira. Only needed to build `snponly.efi` for a metal boot node
  (`KYTHIRA_METAL_IPXE_BINARY`); the C++ build never touches it.
- **Version**: v2.0.0, pinned by commit
  (`12798ec29aa8a64d8675c4378b99f5fe28447afb`) in
  [`services/metal/images/ipxe/build.sh`](services/metal/images/ipxe/build.sh),
  which fetches it from https://github.com/ipxe/ipxe unless `--src` names
  a checkout. Bump it there deliberately: the binary's digest changes.
- **Host tools**: `gcc`, `make`, `perl`, `liblzma-dev`, `git`, `openssl`;
  `sbsigntool` to sign for Secure Boot. The QEMU boot check
  (`metal_ipxe_boot`) also needs `qemu-system-x86` and `ovmf`, and is off
  without them.
  ```bash
  sudo apt install build-essential liblzma-dev sbsigntool qemu-system-x86 ovmf
  ```
- **Patched**: `services/metal/images/ipxe/patches/` holds one change, which
  `build.sh` applies to a copy of the pinned tree: images named
  `<dir>/<file>` are served as a directory of iPXE's EFI file system, so
  systemd-stub finds the provisioning file as a credential (task 6b-2). The
  patch carries iPXE's own licence.

### Linux, systemd-stub and ukify — the metal boot images
- **Status**: Optional build inputs, never linked into Kythira. Only needed
  to build the boot images (discovery now; host and wipe later) and to run
  their QEMU check (`metal_discovery_boot`, the Metal Module workflow's
  images job).
- **Version**: the kernel is any Linux tree `services/metal/images/kernel/
  build.sh --src` is given; CI uses Ubuntu 24.04's `linux-source-6.8.0`,
  fetched once per Metal Module run by `scripts/fetch-linux-source.sh`
  (tries the runner's mirror, then Canonical's and kernel.org's) and
  handed to the QEMU jobs as an artifact.
  The EFI stub and `ukify` are Ubuntu 24.04's systemd 255; `images/uki/
  pcr11.py` predicts PCR 11 for that stub's section order.
- **Host tools**: the kernel's build dependencies, `systemd-ukify`,
  `systemd-boot-efi`, `sbsigntool`, `zstd`, `openssl`; the QEMU check adds
  `qemu-system-x86`, `ovmf` (its Secure Boot build), `swtpm`,
  `python3-virt-firmware` (to enroll Secure Boot keys) and, to compare the
  reported EK hash, `tpm2-tools`.
  ```bash
  sudo apt install linux-source-6.8.0 flex bison bc libelf-dev libssl-dev \
      systemd-ukify systemd-boot-efi sbsigntool zstd qemu-system-x86 ovmf \
      swtpm swtpm-tools tpm2-tools python3-virt-firmware
  ```
- **The boot network check** (task 15b, `network_boot_check.py`, the Metal
  Module workflow's network job) adds `dnsmasq-base` and `iproute2`, and
  runs as root for its own network namespace.
- **The service VM image** (task 7c-2) is no UKI: `images/uki/build.sh
  --image service_vm` builds the same kernel tree with
  `images/kernel/service-vm.config` (a PVH entry, the root built in) and
  needs neither the stub nor `ukify`. Its QEMU check
  (`service_vm_boot_check.py`, the Metal Module workflow's service-vm job)
  boots it with `-kernel` and needs `qemu-system-x86`, `swtpm`,
  `swtpm-tools` and `tpm2-tools`, but no OVMF. `images/uki/pcr13.py`
  predicts PCR 13 for systemd-stub's measurement of a slot's `*.raw`
  extra files.
- **The khold service VM image** (khold task 32, `build.sh --image
  service_vm --service-vm khold`) adds antikythera's `ak-khold`, built
  from an antikythera checkout with `g++-14` (or Clang 19), `cmake` and
  `ninja-build`; it needs only OpenSSL beside the C++ runtime. Its QEMU
  check (`khold_vm_boot_check.py`, the Metal Module workflow's khold-vm
  job) also needs `/dev/vhost-vsock` (`modprobe vhost_vsock`), but no
  TPM tools.

### openssl, the aws CLI and sbsigntool — the image release sign stage
- **Status**: Tools of the release pipeline's sign stage
  (`.kiro/specs/image-release-pipeline/`), never linked into Kythira.
  `releases/kms_sign.py`, `sb_sign.py` and `make_db_cert.py` use only
  Python's standard library and these commands.
- **Purpose**: `openssl` signs with the test fleet's per-run keys and
  verifies every signature; the `aws` CLI (preinstalled on GitHub-hosted
  runners) calls `kms sign` / `kms get-public-key` for a real fleet's
  keys. `sbsign`/`sbverify` (`sbsigntool`), the systemd EFI stub
  (`systemd-boot-efi`) and `ukify` (`systemd-ukify`) are needed only by
  `releases/tests/test_sb_sign.py`, which checks `sb_sign.py` byte for
  byte against `sbsign`.
  ```bash
  sudo apt install openssl sbsigntool systemd-boot-efi systemd-ukify
  ```

### kconfiglib — build configuration tooling (Kconfig)
- **Status**: Optional Python *tooling*, not a C++ library — distinct from every
  dependency above. Only needed to run `menuconfig`/`guiconfig`/`savedefconfig`
  or to regenerate the Kconfig-derived autoconf artifacts from a changed
  `.config`; a machine without it configures and builds identically (every
  `find_package()` call falls back to unconditional probing, equivalent to
  every optional symbol defaulting to `y`)
- **Purpose**: Pure-Python parser/menu engine for the root [`Kconfig`](Kconfig)
  file — the same configuration language used by the Linux kernel, Zephyr,
  Buildroot, and coreboot — layered over the `find_package()`-driven optional-
  dependency matrix documented throughout this file. See the "Build
  Configuration (Kconfig)" section of [README.md](README.md) and
  [`.kiro/specs/kconfig-integration/`](.kiro/specs/kconfig-integration/) for
  the full design.
- **Installation**:
  ```bash
  pip install -r scripts/kconfig/requirements.txt
  ```

### Property-Based Testing Library
- **RapidCheck** or similar C++ property-based testing framework
- Required for property-based tests (tasks 4.5+)
- Installation instructions will be added when implementing property tests

## Current Build Status

This section predates the project's move to vcpkg manifest mode for
dependency management; see [README.md](README.md)'s Requirements/Building
sections for the current, actively-maintained build instructions. For
folly specifically, see "Building Without folly" below.

## Verifying Dependencies

To check if dependencies are installed:

```bash
# Check compiler version
g++ --version

# Check CMake version
cmake --version

# Check Boost
dpkg -l | grep libboost  # Ubuntu/Debian
brew list boost          # macOS

# Check folly
pkg-config --exists folly && echo "folly found" || echo "folly not found"
```

## Building Without folly

As of July 2026 (see `doc/TODO.md`'s "Known Follow-ups" for the two-part
Folly-decoupling work), `certificate_authority` and `tests/` build and pass
without folly installed, provided an alternate `kythira::Future` backend is
selected instead (`CONFIG_STDEXEC_BACKEND=y` or `CONFIG_BOOST_FUTURE_BACKEND=y`
in Kconfig, or `-DKYTHIRA_DEFAULT_FUTURE_BACKEND=stdexec`/`boost` without
Kconfig). Tests that are genuinely Folly-specific by design (HTTP/CoAP
transport tests, Folly concept-wrapper tests, cross-backend benchmarks) are
individually skipped rather than failing the build. `examples/` and the
standalone `cmd/*` production executables (`ca_cluster_node`, `chaos_node`,
the discovery-node binaries) remain folly-only, since their own `main()`s
call `folly::init()` directly. Without folly *and* without selecting an
alternate backend, the build system issues a warning and skips the
Folly-dependent targets, same as always.

## Next Steps

1. Install folly library for async operations support
2. Install property-based testing framework for comprehensive testing
3. Verify all dependencies are correctly linked

[libnyoci]: https://github.com/darconeous/libnyoci
