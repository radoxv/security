# Module `security.privacy_compute`

- **V6 Surface:** `privacy.compute` (P2)
- **Import:** `import security.privacy_compute`
- **Layer:** 2
- **Allowed runtime imports:** `security.primitives`, `base.context`, `base.errors`, `inspect`, `kernels`, `kernels.stats`, `math`, `sync`
- **Error code range:** `121400..121499`

## Responsibility

Provides explicit-threat-model provider boundaries for FHE, MPC, and
Differential Privacy (`ProtocolSpec`, `EncryptedValue`,
`PrivacyComputeProviderRef`), thread-safe fail-closed `PrivacyBudget`
accounting with exact sequential and disjoint-parallel `(epsilon, delta)`
composition, and measured privacy/utility `AccuracyReport` backed by
`kernels.stats.Moments`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `121401` | `invalid_input` | Invalid `ProtocolSpec`, `PrivacyBudgetConfig`, or empty leakage disclosure |
| `err_uninitialized` | `121402` | `invalid_input` | Uninitialized `PrivacyBudget`, `EncryptedValue`, `bctx.Context`, or provider |
| `err_invalid_input` | `121403` | `invalid_input` | Negative epsilon/delta, empty batch, or mismatched sample slice lengths |
| `err_budget_exhausted` | `121404` | `limit_exceeded` | Spend would exceed `max_epsilon` or `max_delta` (budget left unchanged) |
| `err_nan_or_inf` | `121405` | `invalid_input` | Non-finite float rejected in budget or accuracy calculation |
| `err_provider_unavailable` | `121406` | `unavailable` | Nil or uninitialized `PrivacyComputeProviderRef` |
| `err_protocol_mismatch` | `121407` | `conflict` | Requested `ProtocolSpec` mechanism differs from provider mechanism |
| `err_canceled` | `121408` | `canceled` | `bctx.Context` canceled or deadline exceeded |
| `err_limit_exceeded` | `121409` | `limit_exceeded` | Ciphertext exceeds explicit `max_in_bytes` / `max_out_bytes` bound |
| `err_kat_failed` | `121410` | `corrupt` | Provider mandatory `self_test()` failed |

## Public Types & Functions

- Enums: `PrivacyMechanism`, `ThreatModel`.
- `ProtocolSpec` (`validate() !` mandates non-empty `disclosed_leakage` and `participants >= 2` for `.mpc`).
- `EncryptedValue` (`validate() !`, `new_encrypted_value`, `clone()`, `destroy()`).
- `PrivacyBudgetConfig`, `DisjointPartitionSpend`, `PrivacyBudget` (conservative upward-rounded fixed-point accounting: `1e-9` nano-units for epsilon and `1e-18` atto-units for delta; `new_privacy_budget`, `spend_sequential`, `spend_parallel_batch` enforcing unique `partition_id`s, `spent_*`, `remaining_*`, `is_exhausted`, `destroy`).
- `AccuracyReport`, `compute_accuracy_report(reference []f64, noisy []f64) !AccuracyReport`.
- `PrivacyComputeProviderRef` (binds `provider_id`, `mechanism`, `accepted_parameter_digest`, `accepted_format_tag`, `max_in_bytes`, `max_out_bytes`, `eval_fn`, `self_test_fn`), `open_provider(ref) !PrivacyComputeProvider` (`evaluate(mut ctx, spec, operation, input) !EncryptedValue`).
- Epistemic predicate: `has_builtin_production_fhe() bool` (`false`).

## Invariants & Boundaries

- Zero custom FHE/MPC cryptography; evaluation delegates exclusively to audited external providers through `PrivacyComputeProviderRef`.
- `spend_parallel_batch` validates every element and charges `max_i(eps_i)` and `max_i(delta_i)` sequentially onto the budget atomically.
