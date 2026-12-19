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
`observe.Redactor`.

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

## Public Types & Functions

- Enum: `RollbackPolicy { unset, allow_previous_version, forbid_rollback }`.
- `SecretBytes`: `new_secret_bytes(raw, max_bytes) !`, `len()`, `is_valid()`, `str()` (always `'[SECRET REDACTED]'`), `expose(cb, user_data) !`, `destroy()`.
- `VaultProviderRef` (tenant-scoped, version-aware `fetch_fn`/`store_fn`/`activate_fn`/`delete_fn`), `SecretStoreConfig`, owned `SecretMeta` (`destroy()`), `SecretStore`: `new_secret_store`, `new_secret_store_with_provider`, `put`, `get`, `rotate`, `rollback`, `revoke_all_versions`, `meta`, `destroy`.
- `SecretRedactor`: `new_secret_redactor(cfg observe.RedactionConfig) !`, `clean_text(text, max_bytes, overflow) !(string, bool)`, `is_universal_redaction() bool` (`false`), `guarantees_hardware_zeroization() bool` (`false`), `destroy()`.

## Invariants & Boundaries

- `SecretBytes.str()` never exposes secret bytes.
- Best-effort zeroization (`memory.zeroize_bytes`) clears the full capacity of
  exclusively owned secret byte buffers before eviction, revocation, or
  destruction, even when the logical length is zero. It cannot erase OS swap,
  register spills, or copies retained by callbacks outside `expose()`.
