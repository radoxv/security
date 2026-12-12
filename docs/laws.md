# Mathematical Laws & Independent Oracles — `radoxv/security`

Every module pairs unit/boundary tests with law and model-based suites
(`*_laws_test.v`) driven by pinned deterministic seeds and independent oracles
that never duplicate internal production predicates.

## 1. `security` (Root)

- **Hash-Chain Tamper Sensitivity:** flipping any byte in a recorded event's
  detail, action, actor, or previous digest invalidates `verify_chain()` when
  recomputed by an independent SHA-256 chain oracle.
- **Redaction Idempotence & Non-Leakage:** sensitive patterns supplied to
  `observe.Redactor` never survive into stored `AuditEntry.detail`.
- **CapabilityId Round-Trip:** `CapabilityId` hex encoding/decoding round-trips
  losslessly; undersized `dst` buffers leave all bytes untouched.

## 2. `security.primitives`

- **Official KAT Conformance:** SHA-256/384/512 match NIST FIPS 180-4 vectors
  (empty, `"abc"`, multi-block boundary); HMAC-SHA-256 matches RFC 4231 cases
  1–4; HKDF-SHA-256 matches RFC 5869 cases 1–3.
- **Constant-Time Equality Reflexivity & Symmetry:** `constant_time_equal(a, a) == true`,
  `constant_time_equal(a, b) == constant_time_equal(b, a)`, and flipping any
  single bit or changing length yields `false`.
- **Nonce Monotonicity & Strict Non-Reuse:** `NonceGuard` produces strictly
  distinct 96-bit nonces across every issued call up to `max_messages`, signals
  `needs_rekey()` at `rekey_threshold`, and fails closed atomically once
  exhausted.
- **Key Lifecycle Monotonicity:** transitions follow `.active` -> `.rotate_pending`
  -> `.retired` -> `.destroyed`; sealing with a non-active key fails closed.

## 3. `security.pqc`

- **NIST FIPS 203/204/205 Exact Size Invariant:** every `PqcAlgorithm` maps to
  exact official byte lengths; any `+1` or `-1` length perturbation fails closed.
- **KeyContainer Round-Trip & Tamper Rejection:** `parse_key_container(encode_key_container_into(alg, k))`
  recovers `(alg, k)`; corrupting magic, version, or length or omitting `alg`
  from the allowlist fails closed.
- **Anti-Downgrade Selection Law:** `HybridPolicy.select_suite` never selects a
  suite below `min_nist_level` and never falls back to classical-only under
  `.forbid_classical_fallback`.

## 4. `security.inventory`

- **Deterministic Scan & CBOM Validity:** scanning the same `inspect.Project`
  twice yields identical asset/unknown lists and valid RFC 8259 CBOM JSON
  parsed by `codec.json.parse(..., .reject)` with `"exhaustive": false`.
- **Retention Horizon Monotonicity:** increasing `data_retention_years` never
  turns `requires_pqc_now() == true` back to `false`.

## 5. `security.secrets`

- **Non-Disclosure of `str()`:** `SecretBytes.str()` is constant
  `'[SECRET REDACTED]'` for all payloads.
- **Version Monotonicity & Rollback Consistency:** `put` creates version 1;
  each `rotate` strictly increases `active_version`; `rollback` under
  `.allow_previous_version` restores exact prior bytes; under `.forbid_rollback`
  it fails closed leaving active bytes untouched.

## 6. `security.identity`

- **JWT HS256 Round-Trip & Tamper Sensitivity:** any single-byte modification
  to header, payload, or signature fails `verify_hs256` with
  `err_signature_invalid` or `err_invalid_token`.
- **Algorithm Confusion & `alg=none` Immunity:** tokens declaring `alg="none"`
  or any algorithm outside `allowed_algs` are always rejected with
  `err_alg_rejected`.
- **Revocation Permanence:** once `SessionStore.revoke(id)` succeeds,
  `status(id)` reports `.revoked` regardless of remaining TTL.

## 7. `security.capabilities`

- **Non-Amplification Lattice Law:** for every valid delegation `parent -> child`,
  `child.rights ⊆ parent.rights`, `child.tenant == parent.tenant`,
  `child.scope ⊆ parent.scope`, and `child.expires_at <= parent.expires_at`.
  Any violation fails atomically with `err_amplification_denied`.
- **Cascading Revocation Completeness:** revoking node `u` in any generated
  delegation tree revokes `u` and every descendant `v` of `u`, while leaving
  non-descendant branches unaffected (verified against an independent tree
  oracle).
- **Path Jail Soundness:** `FileReadCapability.resolve_relative_path` rejects
  every `..`, absolute, backslash, or NUL path and always returns a path
  strictly prefixed by `root_prefix + "/"`.

## 8. `security.policy`

- **Default-Deny & Explicit-Deny Dominance:** for any permutation of rules in
  `PolicySet`, adding an matching `.deny` rule flips `.allow` to `.deny`, and
  an empty rule set denies every request (`.default_deny`).
- **Tenant Isolation Invariant:** whenever `principal.tenant_id != resource.tenant_id`,
  `authorize()` returns `.deny` with `.tenant_mismatch`.
- **Canonical Digest Order-Invariance:** permuting the input slice of
  `PolicyRule`s yields the exact same `PolicySet.digest()`.

## 9. `security.sandbox`

- **No-Fallback Invariant:** an invalid, backend-mismatched, or incapable
  provider always fails construction closed; `Sandbox` never executes untrusted
  manifests in-process.
- **Least-Privilege Subset Check:** requesting any hostcall outside
  `HostCallPolicy`, any `.read_write` mount over a `.read_only` ceiling, or
  network access under `.deny_all` fails closed before invoking the provider.

## 10. `security.provenance`

- **Digest-Not-Authority Law:** matching `expected_subject` with an invalid
  signature, untrusted root, untrusted builder, expired attestation, or SBOM
  predicate always produces `is_trusted() == false`.

## 11. `security.attestation`

- **Unknown != Trusted Law:** missing endorsement or missing expected
  measurement register always yields `.unknown` (`is_trusted() == false`,
  `is_unknown() == true`).
- **Freshness & Nonce Binding:** replaying a valid evidence blob with a new
  nonce, different session digest, or advanced clock past `max_age_sec` fails
  with `.nonce_mismatch` or `.stale`.

## 12. `security.updates`

- **Anti-Rollback Monotonicity:** installing any `ReleasePackage` with
  `security_epoch < current_epoch` or `security_epoch < min_security_epoch`
  always fails atomically with `err_rollback_rejected`.
- **Crash-Recovery Idempotence:** replaying an incomplete journal prefix
  recovers cleanly to the last committed `(version, epoch)` and repeating
  `recover()` yields the exact same state.

## 13. `security.vulnerabilities`

- **PURL Normalization Round-Trip:** `parse_purl(c.canonical_purl()!)` recovers
  identical `(ecosystem, namespace, name, version)`.
- **Version Range Oracle Consistency:** exact semver comparison matches an
  independent lexicographic `(major, minor, patch)` tuple oracle; unparseable
  versions are reported in `UnknownComponent` rather than silently marked safe.

## 14. `security.privacy`

- **Pseudonymization != Anonymization Invariant:** any `RedactedRecord`
  containing a `.pseudonymize` field has `contains_pseudonymized == true` and
  `is_anonymized == false`; exporting it to `.public_export` fails closed.
- **Consent Revocation & Deletion Receipt Binding:** revoking consent fails all
  subsequent `check()` calls; `DeletionReceipt.receipt_digest` changes if
  `record_id`, `data_digest`, or deletion timestamp changes.

## 15. `security.privacy_compute`

- **Budget Conservation & Monotonicity:** sequential spends satisfy
  `spent_epsilon + remaining_epsilon == max_epsilon` (within IEEE-754 rounding)
  and never exceed `max_epsilon` / `max_delta`; rejected overspends leave
  `spent_*` unchanged.
- **Parallel Batch Exactness:** a parallel batch over disjoint partitions
  charges `max_i(eps_i)` and `max_i(delta_i)` sequentially onto the budget.
- **Accuracy Oracle Parity:** `compute_accuracy_report` matches an independent
  direct sum calculation for MAE, max error, RMSE, and bias, and rejects
  `NaN`/`Inf` fail-closed.
