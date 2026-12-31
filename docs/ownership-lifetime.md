# Ownership, Lifetime (`-gc none`) & Error Atomicity — `radoxv/security`

`radoxv/security` compiles and runs under both default Boehm GC and `-gc none`,
and is designed and gated for **0 leaks** under Linux GCC ASan/LSan/UBSan
(`make lsan` and `make ext-probe`) and **0 diagnostics** under `vlint`
(`make lint`).

## 1. Ownership & Teardown Rules

- **Borrowed inputs:** every constructor and verifier borrows caller-provided
  slices, strings, and structs for the duration of the call and deep-clones
  retained data with explicit rollback (`mut ok := false; defer { if !ok { ... } }`)
  so rejected calls leak 0 bytes.
- **Single owner & idempotent `destroy()`:** every heap-owning type releases
  all owned strings, slices, mutexes, nested records, and lower-layer handles
  in reverse order, clears pointers/lengths, and sets `initialized = false`.
  Calling `destroy()` repeatedly or on a zero value is a safe no-op.
- **Best-effort secret zeroization:** `primitives.Key.destroy()`,
  `secrets.SecretBytes.destroy()`, and `secrets.SecretStore.destroy()` overwrite
  the full capacity of exclusively owned secret byte buffers with
  `memory.zeroize_bytes()` before freeing, even at logical length zero. Store
  eviction and revocation use the same wipe. Borrowed buffers are wiped only
  up to their logical length; their spare capacity is never touched.
  Zeroization is explicitly documented as best-effort: OS swap, core dumps,
  CPU registers, and copies made by callers outside `expose()` are external.
- **Borrowed provider/clock/redactor handles (`*Ref`):** `observe.ClockRef`,
  `observe.RedactorRef`, `primitives.AeadProviderRef`,
  `primitives.SignatureProviderRef`, `pqc.KemProviderRef`,
  `pqc.PqcSignatureProviderRef`, `secrets.VaultProviderRef`,
  `sandbox.IsolationProviderRef`, and `privacy_compute.PrivacyComputeProviderRef`
  do **not** own their backing state (`self voidptr`). Callers must keep the
  backing object alive until all consumers are destroyed.

### Owning Types Requiring `destroy()` Under `-gc none`

| Module | Owning types |
| --- | --- |
| `security` | `Principal` (only when `owned`, e.g. from `clone()`/`new_owned_principal()`/`Identity.to_principal()`), `Decision`, `AuditEntry`, `AuditLog` |
| `security.primitives` | `NonceGuard`, `Key` |
| `security.pqc` | `ParsedKeyContainer`, `KemEncapOutput` |
| `security.inventory` | `CryptoInventory`, `InventoryDiff`, `MigrationPlan` |
| `security.secrets` | `SecretBytes`, `SecretMeta`, `SecretStore`, `SecretRedactor`, `CryptoErasureStore`, `SealedEnvelope` |
| `security.identity` | `TokenHeader`, `Identity`, `Claims`, `TokenVerifier`, `SessionStore` |
| `security.capabilities` | `CapabilityRegistry`, `FileReadCapability`, `NetworkEgressCapability` |
| `security.policy` | `PolicySet` |
| `security.sandbox` | `Sandbox`, `ExitReport` |
| `security.provenance` | `ProvenanceEvidence` |
| `security.attestation` | `AttestationResult` |
| `security.updates` | `Updater` |
| `security.vulnerabilities` | `ComponentId`, `VulnerabilityDb`, `ScanReport`, `IncidentRecord`, `IncidentEvent` |
| `security.privacy` | `PrivacyPolicy`, `RedactedRecord`, `ConsentStore`, `RetentionRegistry`, `DeletionReceipt` |
| `security.privacy_compute` | `EncryptedValue`, `PrivacyBudget` |

### Pure Value Types (0 Heap Allocations)

`security.CapabilityId`, `inspect.Digest`, `capabilities.CapabilityToken`,
`pqc.PqcParams`, `updates.SemVer`, `updates.RecoveryReport`,
`privacy_compute.AccuracyReport`, and all enum discriminants allocate 0 bytes.

## 2. V 0.5.3 `-gc none` Safeguards

- All domain errors use `base.errors.new_literal(code, category, '...')` with
  disjoint codes in `120000..121499`. Release caught errors with
  `base.errors.destroy_error(err)` under `-gc none`.
- Fixed-size arrays (`[N]u8`) are avoided as fields inside structs returned in
  `!R` or passed to `&T` methods (preventing V 0.5.3 `vlang/v#33658` heap
  promotion).
- `vlib/crypto/{aes,ed25519,hkdf,sha256,sha512}` are not called in production
  because their intermediate `[]u8` allocations leak under `-gc none`; only
  zero-leak `crypto.rand.read` and `crypto.subtle.constant_time_compare` are
  imported from `vlib/crypto`.
- No `vlib/log`, `os.stat`, or `os.mmap_open` calls appear anywhere in the
  repository.

## 3. Error Atomicity Guarantees

- Every `*_into(..., mut dst []u8)` function validates all inputs and checks
  `dst.len` (not merely `dst.cap`) before writing any byte to `dst`.
- Rejected calls to `AuditLog.append`, `NonceGuard.next_nonce_into`,
  `SecretStore.put`/`rotate`/`rollback`, `CapabilityRegistry.delegate`/`revoke`,
  `SessionStore.create`/`revoke`, `Updater.install`/`rollback`,
  `ConsentStore.grant`/`revoke`, `RetentionRegistry.register`/`mark_deleted`,
  and `PrivacyBudget.spend_*` leave live state completely unchanged.

## 4. Concurrency Contract

- Mutex-protected containers (`AuditLog`, `NonceGuard`, `SecretStore`,
  `SessionStore`, `CapabilityRegistry`, `Sandbox`, `Updater`, `ConsentStore`,
  `RetentionRegistry`, `PrivacyBudget`) synchronize concurrent calls while
  alive; callers must still ensure no concurrent calls overlap `destroy()`.
- Immutable initialized objects (`PolicySet`, `TokenVerifier`, `VulnerabilityDb`,
  `CryptoInventory`, `InventoryDiff`, `PrivacyPolicy`) are safe for concurrent
  read-only queries while alive.
- Zero background threads and zero global mutable state exist in the library.

## 5. Optimized wipe gate

On Linux x86-64, `make zeroize-prod` checks that the generated C uses volatile
lvalues for byte-buffer and SHA-256 wipes. It then runs `-prod -gc none` probes
with a separately compiled allocator hook observing live bytes just before
`free`, and checks the optimized SHA-256 wipe's byte and word stores. The gate
uses GCC by default; select Clang with `make zeroize-prod ZEROIZE_CC=clang`.
The Linux x86-64 `make tsan` CI target and local `make check-ci` include the
default compiler gate. Native assertions also cover the vault scratch buffer
on successful and rejected fetches, and generated C is checked for identity's
MAC and entropy scratch cleanup. DRIFT observations are separate from the
optimized-code check.
