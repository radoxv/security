# Module `security.updates`

- **V6 Surface:** `security.updates` (P2)
- **Import:** `import security.updates`
- **Layer:** 2
- **Allowed runtime imports:** `security.primitives`, `base.context`, `base.errors`, `codec`, `inspect`, `observe`, `storage.journal`, `storage.pages`, `sync`
- **Error code range:** `121100..121199`

## Responsibility

Provides signed release verification, monotonic `security_epoch` anti-rollback
enforcement, authorized signed rollback tickets, and crash-consistent update
state transitions persisted in a CRC32C-framed `storage.journal.Journal`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `121101` | `invalid_input` | Invalid `UpdaterConfig`, `VersionPolicy`, or `.unset` durability/checksum/recovery |
| `err_uninitialized` | `121102` | `invalid_input` | Uninitialized `Updater`, `bctx.Context`, or provider |
| `err_invalid_input` | `121103` | `invalid_input` | Invalid `ReleasePackage`, `RollbackTicket`, or empty artifact |
| `err_rollback_rejected` | `121104` | `conflict` | `security_epoch` below current epoch or `min_security_epoch` |
| `err_signature_invalid` | `121105` | `corrupt` | Package or rollback ticket signature failed verification |
| `err_release_expired` | `121106` | `timeout` | Package or ticket past `expires_at_unix` |
| `err_incompatible_version` | `121107` | `conflict` | Package version below `min_compatible` |
| `err_digest_mismatch` | `121108` | `corrupt` | SHA-256 of artifact bytes differs from `pkg.artifact_digest` |
| `err_journal_failed` | `121109` | `unavailable` | Underlying `storage.journal.Journal` I/O or corruption failure |
| `err_rollback_unauthorized` | `121110` | `conflict` | Rollback attempted under `.forbid_rollback` or mismatched target slot |
| `err_canceled` | `121111` | `canceled` | `bctx.Context` canceled or deadline exceeded |
| `err_closed` | `121112` | `closed` | `Updater` already closed/destroyed |
| `err_provider_unavailable` | `121113` | `unavailable` | Uninitialized `primitives.SignatureProvider` in `UpdaterConfig` |

## Public Types & Functions

- Enums: `UpdateState`, `RollbackAuthMode`.
- `SemVer` (`validate()`, `compare()`), `VersionPolicy`, `ReleasePackage` (`canonical_payload()`), single-use `RollbackTicket` (`updater_id`, `ticket_id`, `from_*`, `target_*`, `target_digest`, `canonical_payload()`), `UpdaterConfig` (binds `trusted_algorithm` + self-tested `sig_provider`, requires `.crc32c`; `open_file` enforces fsync durability + `.strict_fail` recovery), `RecoveryReport`.
- `Updater`: `open_memory(cfg) !Updater`, `open_file(path, cfg) !Updater`, `install(mut ctx bctx.Context, pkg, artifact_bytes) !`, `stage_only(mut ctx bctx.Context, pkg, artifact_bytes) !`, `rollback(mut ctx bctx.Context, ticket) !`, `recover() !RecoveryReport`, `current_version()`, `current_epoch()`, `highest_epoch()`, `state()`, `owns_secure_boot_anchor() bool` (`false`), `destroy()`.

## Invariants & Boundaries

- Every `install` verifies context, expiry, anti-rollback epoch, compatibility, artifact SHA-256, and cryptographic signature before writing `.staged` -> `.verified` -> `.activating` -> `.committed` records to `storage.journal.Journal`.
- `recover()` replays the journal and falls back deterministically to the last `.committed` slot if a crash interrupted staging/activation.
- OS/bootloader secure-boot verification is external (`owns_secure_boot_anchor() == false`).
