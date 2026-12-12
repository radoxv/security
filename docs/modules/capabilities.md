# Module `security.capabilities`

- **V6 Surface:** `security.capabilities` (P1)
- **Import:** `import security.capabilities`
- **Layer:** 1
- **Allowed runtime imports:** `security`, `base.errors`, `observe`, `sync`
- **Error code range:** `120600..120699`

## Responsibility

Implements an explicit object-capability model: store-bound opaque
`CapabilityToken` handles, strictly attenuating delegation (`CapabilityRegistry`)
that forbids authority amplification, cascading revocation across delegation
trees, path-jailed `FileReadCapability`, and default-deny
`NetworkEgressCapability`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120601` | `invalid_input` | Invalid `RegistryConfig`, `CapabilitySpec`, or `EgressRule` |
| `err_uninitialized` | `120602` | `invalid_input` | Uninitialized registry or capability wrapper |
| `err_invalid_input` | `120603` | `invalid_input` | Zero rights, unknown right bits, or non-canonical scope |
| `err_not_found` | `120604` | `not_found` | Unknown or stale token generation |
| `err_revoked` | `120605` | `closed` | Token or ancestor was revoked |
| `err_expired` | `120606` | `timeout` | Current wall clock exceeds `expires_at_unix` |
| `err_amplification_denied` | `120607` | `conflict` | Delegation attempted to widen rights, tenant, scope, or expiry |
| `err_scope_denied` | `120608` | `conflict` | Target scope outside capability scope or missing right |
| `err_limit_exceeded` | `120609` | `limit_exceeded` | `max_capabilities` or `max_delegation_depth` exceeded |
| `err_path_escape` | `120610` | `invalid_input` | Path traversal (`..`), absolute path, NUL, or backslash rejected |
| `err_egress_denied` | `120611` | `conflict` | Destination not in `NetworkEgressCapability` allowlist |
| `err_store_mismatch` | `120612` | `conflict` | Token presented to a different `CapabilityRegistry` instance |

## Public Types & Functions

- Bitmask constants: `right_read`, `right_write`, `right_exec`, `right_network_egress`, `right_delegate`, `right_all_valid`.
- `RegistryConfig`, `CapabilitySpec`, `CapabilityToken` (0-heap opaque handle).
- `CapabilityRegistry`: `new_registry`, `issue_root`, `delegate`, `revoke`, `check`, `is_revoked`, `open_file_read_capability`, `open_network_egress_capability`, `enforces_os_isolation() bool` (`false`), `destroy`.
- `FileReadCapability`: issued by `reg.open_file_read_capability`; `resolve_relative_path(mut reg, rel_path)` re-checks live authority (revocation/expiry/scope) on every call (lexical confinement only; OS openat/symlink confinement lives in `security.sandbox`).
- `EgressRule`, `NetworkEgressCapability`: issued by `reg.open_network_egress_capability`; `authorize_destination(mut reg, scheme, host, port)` re-checks live authority on every call.

## Invariants & Boundaries

- `delegate` enforces `(child.rights & ~parent.rights) == 0`, identical `tenant_id`, canonical path containment, and `child.expires_at_unix <= parent.expires_at_unix`.
- `revoke` is mutex-synchronized and cascades to all descendants; in-flight checks that already returned before `revoke` acquired the lock are documented as a time-of-check/time-of-use window.
- Capabilities are in-process authority tokens (`enforces_os_isolation() == false`); untrusted native code must run behind `security.sandbox`.
