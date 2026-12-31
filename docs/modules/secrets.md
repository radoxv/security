# Module `security.secrets`

- **V6 Surface:** `secrets` (P1)
- **Import:** `import security.secrets`
- **Layer:** 1
- **Allowed runtime imports:** `security`, `base.clock`, `base.errors`, `memory`, `observe`, `sync`
- **Error code range:** `120400..120499`

## Responsibility

Provides non-logging `SecretBytes` with scoped callback exposure and best-effort
zeroization (`memory.zeroize_bytes`), a tenant-scoped versioned `SecretStore`
supporting rotation, explicit rollback policy, and pluggable external
`VaultProviderRef` (OS keyring / KMS), and a `SecretRedactor` facade over
`observe.Redactor`. `CryptoErasureStore` encrypts records at rest and erases them
by destroying their in-memory epoch keys rather than rewriting the filesystem.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120401` | `invalid_input` | Invalid `SecretStoreConfig`, `.unset` backend/policy, or invalid clock/redactor |
| `err_uninitialized` | `120402` | `invalid_input` | Uninitialized `SecretBytes`, `SecretStore`, or `SecretRedactor` |
| `err_invalid_input` | `120403` | `invalid_input` | Empty secret name/value, nil callback, or invalid principal |
| `err_not_found` | `120404` | `not_found` | Named secret does not exist |
| `err_access_denied` | `120405` | `conflict` | Principal tenant does not match `allowed_tenant` |
| `err_limit_exceeded` | `120406` | `limit_exceeded` | Secret byte length or max secret count exceeded |
| `err_conflict` | `120407` | `conflict` | Secret already exists on `put` (use `rotate` to update) |
| `err_version_not_found` | `120408` | `not_found` | Target rollback version missing or evicted |
| `err_rollback_forbidden` | `120409` | `conflict` | `rollback` denied under `RollbackPolicy.forbid_rollback` |
| `err_closed` | `120410` | `closed` | Store already destroyed |
| `err_provider_failed` | `120411` | `unavailable` | External `VaultProviderRef` failed |
| `err_key_erased` | `120412` | `not_found` | The requested tenant or epoch key is missing or erased |
| `err_sealed_file` | `120413` | `unavailable` | The sealed file could not be published |
| `err_sealed_file_durability` | `120414` | `unavailable` | The file was published but parent directory sync failed |
| `err_erasure_auth_failed` | `120112` | `corrupt` | The AEAD tag did not authenticate the ciphertext and metadata (shared primitives code) |

## Public Types & Functions

- Enum: `RollbackPolicy { unset, allow_previous_version, forbid_rollback }`.
- `SecretBytes`: `new_secret_bytes(raw, max_bytes) !`, `len()`, `is_valid()`, `str()` (always `'[SECRET REDACTED]'`), `expose(cb, user_data) !`, `destroy()`.
- `VaultProviderRef` (tenant-scoped, version-aware `fetch_fn`/`store_fn`/`activate_fn`/`delete_fn`), `SecretStoreConfig`, owned `SecretMeta` (`destroy()`), `SecretStore`: `new_secret_store`, `new_secret_store_with_provider`, `put`, `get`, `rotate`, `rollback`, `revoke_all_versions`, `meta`, `destroy`.
- `SecretRedactor`: `new_secret_redactor(cfg observe.RedactionConfig) !`, `clean_text(text, max_bytes, overflow) !(string, bool)`, `is_universal_redaction() bool` (`false`), `guarantees_hardware_zeroization() bool` (`false`), `destroy()`.
- `CryptoErasureConfig`, `CryptoErasureAlgorithm`, `ErasureProviderRef`, and owned `CryptoErasureStore`: `new_crypto_erasure_store`, `create_epoch`, `rotate_epoch`, `seal_at_rest`, `open_at_rest`, `crypto_erase_epoch`, `crypto_erase_tenant`, and `destroy`.
- Owned `SealedEnvelope`: `encode`, `parse_sealed_envelope`, `destroy`, and `atomic_write_sealed_file`. `ErasureReceipt` reports the erasure mode and key count; both filesystem-dependence predicates return `false`.

## Invariants & Boundaries

- `SecretBytes.str()` never exposes secret bytes.
- Best-effort zeroization (`memory.zeroize_bytes`) clears the full capacity of
  exclusively owned secret byte buffers before eviction, revocation, or
  destruction, even when the logical length is zero. It cannot erase OS swap,
  register spills, or copies retained by callbacks outside `expose()`.

### Cryptographic erasure

- The caller supplies an audited AES-256-GCM provider, a CSPRNG, and a known-answer self-test. Callbacks run under the store mutex and must not re-enter it or retain input or output buffers. There is no built-in cipher, persistent key storage, or automatic fallback. The Linux tests use OpenSSL; the library does not link to it.
- Use the higher epoch for new records after rotation. Old records remain readable until their epoch or tenant is erased. Epoch IDs are strictly increasing per tenant; erasing a tenant retires its namespace for the store's lifetime, and the retired namespace still counts toward `max_tenants`. A live epoch can seal at most 2³² records. Losing the process or destroying the store makes its envelopes unrecoverable unless keys were copied outside the store.
- Envelope framing authenticates its public tenant, epoch and record identifiers. Do not put secret data in those identifiers. Parsing validates framing and size, not authenticity. `open_at_rest` returns owned `SecretBytes`; erase cannot recall plaintext already released to the caller.
- The writer accepts only an envelope returned by `seal_at_rest`, not untrusted parsed bytes. It stages the envelope in a trusted destination directory. POSIX uses exclusive creation, file sync, same-directory replacement and directory sync; a directory-sync failure after replacement is reported separately. Windows uses an exclusive temporary file, `FlushFileBuffers` and write-through replacement for local filesystem paths. These operations do not erase old plaintext files, backups, swap, or crash dumps.
