# Changelog

All notable changes to `radoxv/security` are documented in this file.

## [Unreleased]

## 0.4.1

- Use OS-random staging filenames for sealed envelopes so stale files from a
  reused process ID no longer exhaust the publication attempts.

## 0.4.0

- Add provider-backed encryption at rest and tenant/epoch cryptographic erasure
  to `security.secrets`, with atomic ciphertext-only file publication.
- Gate Linux library line coverage at 84% per file in shared CI v1.0.12.

## 0.3.1

- Use stack scratch for fixed-size HKDF, nonce, and PQC operations. Keep
  variable-length provider output staged to preserve error atomicity.
- Adopt the 96-rule `gc-none-v053` profile, pin DRIFT `0.19.0`, and use shared
  CI and release workflows `v1.0.11`.

- **DRIFT:** Bind interrupted sandbox reports and legacy error compatibility to DRIFT.

- **`security.sandbox`:** add `Sandbox.run_reported` to retain provider output and resource accounting on mid-run cancellation or timeout without changing `Sandbox.run` errors.

## 0.3.0

- **PQC and inventory:** support all four declared SLH-DSA parameter sets in
  `Key`, reject noncanonical provider signature lengths without changing
  `dst`, freeze `PQCK` v1 for internal public-key storage, and distinguish new
  crypto import evidence from unresolved suites and formats in `cbom-v1`.
  Rescans of unchanged source can report new assets or changed unknown reasons;
  the `cbom-v1` JSON structure is unchanged.
- **Zeroization:** share the length-bounded wipe with identity, wipe the entire
  capacity of exclusively owned key and secret byte buffers before release,
  and gate volatile writes in generated C and optimized native code.

- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
- **CI (`v_deps`):** sync pinned dependency refs to v0.2.2 (storage), v0.4.2 (bench), v0.4.0 (inspect).
- Bump `tools/drift/cli-version` to `0.16.2` and enable `vlint 0.3.5` (74 rules: `build-prod-lto-perf`, `mem-unsafe-mut-alias-hazard`).

## 0.2.2
- **`security.primitives`:** harden stack secret zeroization in HMAC-SHA-256,
  HKDF-SHA-256, and SHA-256/384/512 contexts with `volatile` element wrappers
  (verified `volatile` C qualifiers and 0 leaks under `-gc none` ASan/LSan/UBSan),
  reject crash-persisted `NonceGuard` ranges whose `next_counter` would clamp at
  `max_u64`, guard `plaintext.len + tag_bytes` overflow in AEAD sealing, and
  avoid `u8` counter wraparound at `hkdf_sha256_max_bytes` (`8160`).
- **`security.identity` & `security.attestation`:** fix signed `i64` clock-skew
  subtraction overflows in JWT `nbf`/`exp` and RATS freshness/future-skew checks
  (preventing wraparound bypasses under negative wall clocks), reject JWTs with
  `nbf > exp` or empty role elements, size `sign_hs256_token` JSON encoder
  buffers up to `max_bytes` (fixing >512-byte payload failures and mapping JSON
  encoder errors to `err_limit_exceeded` / `err_invalid_token`), make
  `SessionStore.create` strictly error-atomic before expired-session reclamation,
  zeroize session entropy and MAC scratch buffers via volatile stores, and fail
  closed (`primitives.err_entropy_unavailable`) on session ID collisions.
- **`security.updates` & `security.capabilities`:** use overflow-free `u64`
  ticket-length comparison and validate semantic invariants (`SemVer`, `epoch`,
  `highest_seen_epoch`, `has_prev`, `ticket_id`, journal-monotonic commit epoch)
  during updater journal decode/recovery, reject URL-smuggling host characters
  (`@`, `?`, `#`) in `EgressRule.validate`, use overflow-free delegation depth
  checks, replace timed polling in concurrent updater TSan tests with
  deterministic `sync.WaitGroup` synchronization, and harden concurrent tests
  with error-safe fixture teardown and join-before-assert.

## 0.2.1

- **`security.policy`:** accelerate `new_policy_set` and `authorize` with an
  `O(R log R)` bottom-up merge sort for canonical digest computation and
  duplicate-ID checks, internal effect-partitioned rule layout (`[deny sorted
  by id, allow sorted by id]`), and an adaptive immutable bitmap inverted index
  (`R <= 32` linear scan with no bitmap-index allocation or build cost; `R > 32`
  `[]u64` bitset intersection across `issuer`, `tenant_id`, `action_verb`,
  `resource_kind`, `subject` + wildcard, `role` + wildcard, and incremental
  ancestor-prefix hashing + `'/'` root slot, with trimmed `[lo_word..hi_word]`
  storage, inline single-rule slots, sparse posting slots for wide-span rare
  keys, and fallback to linear scan above internal index caps). Preserves
  linear evaluation semantics (verified by differential oracle tests),
  order-independent SHA-256 `digest()`, default-deny, explicit-deny dominance,
  strict `>` expiry, zero-mutation concurrent read-only `authorize()` (adding
  `policy/policy_test.v` to `make tsan`, 0 races under Linux GCC TSan), and
  idempotent `PolicySet.destroy()` under `-gc none` (0 leaks under Linux GCC
  ASan/LSan/UBSan).

## 0.2.0

- **`security.inventory`:** add deterministic `O(N log N)` sort-merge
  differential comparison (`diff_inventories`, `InventoryDiff`, `new_inventory`,
  `CryptoAsset.validate`, and `UnknownAsset.validate`) over local sorted index
  arrays without mutating input snapshots, keyed on full canonical fields
  (including `source_evidence` for `CryptoAsset` and `reason` for
  `UnknownAsset`), preserving exact multiset duplicate multiplicity, explicitly
  representing path/line moves and renames as canonical `(removed, added)` pairs
  (`infers_rename_identity() == false`), and releasing all owned records via
  idempotent `destroy()` under `-gc none`.
- **`security.privacy`:** precompile a sorted, deduplicated first-match
  `FieldRule` index (`rule_order []int`) in `new_privacy_policy` and switch
  `redact_record` / `classify_schema` lookups from linear scan to `O(log R)`
  binary search while preserving original `pol.rules` order, bit-exact
  first-match precedence on duplicate `field_name` entries, and zero-leak
  idempotent `PrivacyPolicy.destroy()` under `-gc none`.
- **TSan & CI:** add concurrent `spawn` TSan tests across `security.inventory`,
  `security.capabilities`, `security.secrets`, `security.identity`,
  `security.sandbox`, `security.updates`, `security.privacy`, and
  `security.privacy_compute` (alongside existing `AuditLog`, `NonceGuard`, and
  `ConsentStore` concurrent tests), add a fail-closed `make tsan` target, enable
  `run_tsan: true` in CI, sync ecosystem dependency pins, and enable
  `attach_drift_evidence: true` in release automation.

## 0.1.0

- Root module `security` (`120000..120099`): `Principal` (borrowed vs owned),
  `ResourceRef`, `Action`, `CapabilityId`, `Decision`, `is_canonical_path`,
  segment-boundary `path_contains`, and mutex-synchronized, redacted,
  length-prefixed SHA-256 hash-chained `AuditLog` (`verify_chain`, `verify_entries`).
- Submodule `security.primitives` (`120100..120199`): explicit `AlgorithmId`
  allowlists and algorithm-to-usage bindings, zero-leak FIPS 180-4
  SHA-256/384/512, RFC 4231 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, `run_builtin_kat`,
  `crypto.subtle` constant-time equality, staged OS CSPRNG `EntropySource`,
  key-bound `NonceGuard` with optional crash-persistence hook, zeroized private
  `Key` lifecycle, and self-test-gated `AeadProvider` / `SignatureProvider`.
- Submodule `security.pqc` (`120200..120299`): exact NIST FIPS 203/204/205
  parameter tables (`ML-KEM`, `ML-DSA`, `SLH-DSA`), bounded `"PQCK"` v1
  `KeyContainer` codec, purpose-separated anti-downgrade `HybridPolicy`,
  honest `ProviderCapabilities`, and self-test-gated `KemProvider` /
  `PqcSignatureProvider`.
- Submodule `security.inventory` (`120300..120399`): static crypto asset
  discovery over `inspect.Project` with explicit `UnknownAsset` disclosure for
  ambiguous family imports and C FFI, retention-horizon `MigrationPlan`, and
  `codec.json`-validated CBOM JSON export.
- Submodule `security.secrets` (`120400..120499`): non-logging `SecretBytes`
  with scoped `expose()` and best-effort `memory.zeroize_bytes`, tenant-scoped
  versioned `SecretStore` with rotation, rollback policy, and authoritative
  `VaultProviderRef` delegation, plus `SecretRedactor`.
- Submodule `security.identity` (`120500..120599`): strict unpadded base64url
  and `codec.json` RFC 7515/7519 `TokenVerifier` (`peek_header`, issuer-bound
  `verify_hs256` and `verify_with_provider`, rejecting `alg=none`, algorithm
  confusion, duplicate JSON keys, exclusive expiry, and nonce mismatch),
  issuer-namespaced `Identity`, and CSPRNG-backed `SessionStore` with permanent
  revocation and expired-session reclamation.
- Submodule `security.capabilities` (`120600..120699`): store-bound opaque
  `CapabilityToken`, strictly attenuating `CapabilityRegistry` with cascading
  revocation, and live-registry-checked `FileReadCapability` and
  `NetworkEgressCapability`.
- Submodule `security.policy` (`120700..120799`): immutable versioned
  `PolicySet` with order-independent length-prefixed SHA-256 digest and
  trusted-clock default-deny `authorize()` enforcing issuer/tenant binding,
  segment-boundary resource matching, and explicit-deny dominance.
- Submodule `security.sandbox` (`120800..120899`): unified `sandbox` +
  `security.isolation` boundary enforcing finite `SandboxLimits`, artifact
  SHA-256 verification, narrowed `EffectiveSandboxPolicy` (manifest mounts,
  hostcalls, and `.deny_all` when `!needs_network`), explicit `EnforcementMode`,
  context cancel/deadline mapping, and zero native fallback.
- Submodule `security.provenance` (`120900..120999`): per-root bound
  `TrustPolicy` (`allowed_builders`, `allowed_repos`, `allowed_predicates`),
  `verify_provenance()` / `verify_manifest_provenance()`, `require_trusted()`,
  rejecting SBOM predicates and separating digest match from authority.
- Submodule `security.attestation` (`121000..121099`): RFC 9334 RATS
  `appraise()` with verifier-owned `TrustedEndorsementRoot` signature chains,
  revocation lists, future-skew & freshness bounds, SHA-256/SHA-384
  measurements, `.unknown` != `.trusted`, and `require_trusted()`.
- Submodule `security.updates` (`121100..121199`): signed `ReleasePackage`,
  monotonic `security_epoch` anti-rollback, single-use journal-persisted
  `RollbackTicket`, and error-atomic crash-consistent `Updater` recovery backed
  by `storage.journal.Journal`.
- Submodule `security.vulnerabilities` (`121200..121299`): multi-segment PURL
  `ComponentId` normalization, strict SemVer 2.0.0 `compare_semver` (with
  prerelease precedence), `scan_components()` / `scan_build_plan()`,
  timestamp-ordered `VexStatement` triage, explicit `UnknownComponent`
  reporting, and access-gated redacted `IncidentRecord`.
- Submodule `security.privacy` (`121300..121399`): fail-closed `PrivacyPolicy`,
  `redact_record()` (`pseudonymization != anonymization`), `classify_schema()`,
  permanent-revocation `ConsentStore`, `RetentionRegistry` with SHA-256
  `DeletionReceipt`, and live-consent-checked `authorize_export()`.
- Submodule `security.privacy_compute` (`121400..121499`): explicit-threat-model
  `ProtocolSpec`, conservative upward-rounded fixed-point `PrivacyBudget`
  (`1e-9` epsilon / `1e-18` delta), `kernels.stats`-backed `AccuracyReport`,
  and self-test-gated `PrivacyComputeProvider`.
