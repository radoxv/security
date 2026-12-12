# Module `security` (Root)

- **V6 Surface:** `security` (P1)
- **Import:** `import security`
- **Layer:** 0
- **Allowed runtime imports:** `base.clock`, `base.errors`, `inspect`, `observe`, `sync`
- **Error code range:** `120000..120099`

## Responsibility

Defines the shared authorization domain vocabulary (`Principal`, `ResourceRef`,
`Action`, `CapabilityId`, `Decision`, `DecisionReason`) and a bounded,
mutex-synchronized, hash-chained, policy-redacted `AuditLog` reusing
`inspect.sha256_bytes`, `observe.ClockRef`, and `observe.RedactorRef`.
Canonical capability delegation/revocation lives in `security.capabilities`;
canonical policy evaluation lives in `security.policy`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120001` | `invalid_input` | Invalid `AuditConfig` bounds, unset clock/redactor, or invalid policy |
| `err_uninitialized` | `120002` | `invalid_input` | Operation on zero-valued or destroyed `AuditLog` / `CapabilityId` |
| `err_invalid_input` | `120003` | `invalid_input` | Empty/non-canonical `Principal`, `ResourceRef`, `Action`, or `AuditEventInput` |
| `err_limit_exceeded` | `120004` | `limit_exceeded` | `AuditLog` at `max_entries` or `detail` exceeds `max_detail_bytes` |
| `err_out_of_bounds` | `120005` | `invalid_input` | `entry_at` index out of range |
| `err_buffer_too_small` | `120006` | `invalid_input` | `dst.len < 32` in `CapabilityId.format_hex_into` |
| `err_audit_tampered` | `120007` | `corrupt` | Audit chain digest mismatch detected |
| `err_closed` | `120008` | `closed` | Operation attempted on closed/destroyed log |

## Public Types & Functions

- `pub const version = '0.1.0'`
- Enums (`.unset` first): `DecisionEffect { unset, allow, deny }`, `DecisionReason`, `AuditSeverity`.
- `Principal { subject, issuer, tenant_id, roles }` (`validate() !`, `clone()`, `destroy()`).
- `ResourceRef { kind, tenant_id, path }` (`validate() !` rejects `..`, NUL, control bytes).
- `Action { verb }` (`validate() !` accepts lowercase ASCII `[a-z0-9._:-]`).
- `CapabilityId` (0-heap opaque 128-bit ID: `capability_id_from_u64(hi, lo) !`, `parse_capability_id(hex) !`, `is_valid()`, `equal()`, `format_hex_into(mut dst []u8) !int`, `hex() !string`).
- `Decision { effect, reason, policy_version, matched_rule_id, detail }` (`is_allowed()`, `destroy()`).
- `AuditConfig` (including `max_identifier_bytes`), `AuditEventInput`, `AuditEntry`, `AuditLog`: `new_audit_log(cfg) !AuditLog`, `append(ev) !u64`, `len()`, `head_digest()`, `entry_at(idx) !AuditEntry`, `verify_chain() !`, `verify_entries(entries) !`, `destroy()`.
- `is_canonical_path(path string) bool` and segment-boundary `path_contains(parent string, child string) bool`.

## Invariants & Boundaries

- Every `AuditEntry.detail` passes through `observe.RedactorRef.sanitize_text` before storage; raw secrets matching the redactor policy are never stored.
- `entry_digest` hashes a canonical length-prefixed encoding (`"security.audit.v1"` + fixed-width `seq`, `unix_seconds`, `nanoseconds`, `offset_minutes`, `severity`, `outcome`, 32-byte `prev_digest`, and `u32`-length-prefixed `category`, `actor_subject`, `tenant_id`, `action`, `resource`, `detail`), eliminating variable-length boundary collisions.
- `AuditLog` provides in-memory tamper detection; durable WORM storage requires exporting to an external append-only backend.
