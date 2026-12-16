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
- **Explicit deny wins:** any matching active `.deny` rule overrides all matching `.allow` rules regardless of priority or slice order; within the winning effect, the active matching rule with the lexicographically smallest `id` is attributed in `Decision.matched_rule_id`.
- **Strict tenant binding:** `principal.tenant_id != resource.tenant_id` always yields `.deny` with `.tenant_mismatch`.
- **Canonical order-independent digest:** `new_policy_set` sorts rules in `O(R log R)` by `id` before SHA-256 hashing so any permutation of input rules produces the identical `PolicySet.digest()`.
- **Adaptive bitmap inverted index:** internally partitions validated rules as `[deny sorted by id, allow sorted by id]`. For `R <= 32` rules, `new_policy_set` skips bitmap-index allocation/construction and evaluates via linear scan; for `R > 32` rules, it builds an immutable `[]u64` bitmap inverted index (trimmed word ranges, inline single-rule slots, sparse posting slots for wide-span rare keys, explicit wildcard/root slots, and incremental ancestor-prefix hashing), falling back to linear scan if internal index safety caps (`max_index_rules`, `max_index_words`, `max_index_postings`) are exceeded. Requests matching `<= 16` roles and `<= 16` non-root prefixes avoid temporary index scratch heap allocations in `authorize()`; wider requests lazily allocate temporary scratch bounded by the request's role/prefix counts and free it before returning. Preserves brute-force linear evaluation semantics (verified by differential oracle tests across cutoff, word-boundary, expiry, and overflow cases), performs zero mutation on `PolicySet` during `authorize()` (safe for concurrent read-only calls when paired with a thread-safe `observe.ClockRef` and non-overlapping `destroy()`, verified under Linux GCC TSan), and releases all owned index tables and rule strings idempotently in `PolicySet.destroy()` under `-gc none` (verified under Linux GCC ASan/LSan/UBSan).
- **Timing note:** policy indexing operates strictly on authorization policy attributes (`issuer`, `tenant_id`, `action_verb`, `resource_kind`, `subject`, `required_role`, `resource_prefix`), never on cryptographic secrets; `authorize()` does not claim constant-time evaluation.
