# Module `security.policy`

- **V6 Surface:** `security.policy` (P2)
- **Import:** `import security.policy`
- **Layer:** 1
- **Allowed runtime imports:** `security`, `base.errors`, `inspect`, `observe`
- **Error code range:** `120700..120799`

## Responsibility

Provides shared, immutable, versioned RBAC/tenant/issuer authorization policy
evaluation strictly separated from OS isolation mechanisms. Enforces
default-deny, explicit-deny dominance, strict issuer and tenant isolation,
segment-boundary canonical resource prefix binding (`security.path_contains`),
trusted-clock rule expiry, and auditable `security.Decision` explanations.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120701` | `invalid_input` | Invalid `PolicyVersion`, `PolicyRule`, `PolicyLimits`, or clock |
| `err_uninitialized` | `120702` | `invalid_input` | Uninitialized `PolicySet` |
| `err_invalid_input` | `120703` | `invalid_input` | Invalid `PolicyRequest` |
| `err_limit_exceeded` | `120704` | `limit_exceeded` | Rule count or principal role count exceeds `PolicyLimits` |
| `err_duplicate_rule` | `120705` | `conflict` | Duplicate `PolicyRule.id` inside a `PolicySet` |

## Public Types & Functions

- Enums: `SubjectMatchKind { unset, exact_subject, any_authenticated_in_tenant }`, `RoleMatchKind { unset, exact_role, any_role }`.
- `PolicyVersion { id, revision }` (`validate() !`).
- `PolicyRule { id, effect, issuer, tenant_id, subject_match, subject, role_match, required_role, action_verb, resource_kind, resource_prefix, not_after_unix }` (`validate() !`).
- `PolicyLimits { max_rules, max_roles_per_principal }` (`validate() !`).
- `PolicySet`: `new_policy_set(ver, rules, limits) !PolicySet`, `version()`, `digest() inspect.Digest`, `rule_count()`, `is_valid()`, `destroy()`.
- `PolicyRequest { principal, action, resource }` (`validate() !`).
- `authorize(ps &PolicySet, req &PolicyRequest, clk observe.ClockRef) !security.Decision`.

## Invariants & Boundaries

- **Default deny:** empty or non-matching `PolicySet` returns `effect == .deny`, `reason == .default_deny`.
- **Explicit deny wins:** any matching active `.deny` rule overrides all matching `.allow` rules regardless of priority or slice order.
- **Strict tenant binding:** `principal.tenant_id != resource.tenant_id` always yields `.deny` with `.tenant_mismatch`.
- `PolicySet.digest()` sorts rules canonically by `id` before SHA-256 hashing so permutation of input rules preserves digest equality.
