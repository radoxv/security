# Module `security.attestation`

- **V6 Surface:** `security.attestation` (P2)
- **Import:** `import security.attestation`
- **Layer:** 2
- **Allowed runtime imports:** `security.primitives`, `base.errors`, `inspect`, `observe`
- **Error code range:** `121000..121099`

## Responsibility

Implements RFC 9334 RATS remote attestation and confidential-computing
appraisal: validates freshness and future-skew bounds, constant-time nonce and
session binding, verifier-owned `TrustedEndorsementRoot` endorsement signature
chains and revocation lists, evidence signatures (`primitives.SignatureProvider`),
and unique SHA-256/SHA-384 `ReferenceValues` register comparison.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `121001` | `invalid_input` | Invalid `AppraisalPolicy`, `ReferenceValues`, duplicate root ID, or policy version mismatch |
| `err_uninitialized` | `121002` | `invalid_input` | Uninitialized result or digest |
| `err_invalid_input` | `121003` | `invalid_input` | Invalid `AttestationEvidence`, `Endorsement`, or duplicate register/endorsement ID |
| `err_limit_exceeded` | `121004` | `limit_exceeded` | Measurement or endorsement count exceeds explicit bound |
| `err_provider_unavailable` | `121005` | `unavailable` | Uninitialized `primitives.SignatureProvider` |
| `err_untrusted` | `121006` | `corrupt` | `require_trusted()` failed on `.untrusted` verdict |
| `err_unknown_verdict` | `121007` | `conflict` | `require_trusted()` failed on `.unknown` verdict |
| `err_stale_or_future` | `121008` | `timeout` | `require_trusted()` failed on `.stale` or `.future_timestamp` verdict |
| `err_nonce_mismatch` | `121009` | `conflict` | `require_trusted()` failed on `.nonce_mismatch` verdict |
| `err_endorsement_invalid` | `121010` | `corrupt` | `require_trusted()` failed on `.endorsement_invalid` verdict |

## Public Types & Functions

- Enums: `TeePlatform`, `MeasurementAlg { unset, sha256, sha384 }`, `AppraisalVerdict { unset, trusted, untrusted, unknown, stale, future_timestamp, nonce_mismatch, endorsement_invalid }`.
- `Measurement` (32-byte SHA-256 or 48-byte SHA-384), `AttestationEvidence` (`canonical_payload() ![]u8`), `TrustedEndorsementRoot`, `Endorsement` (signed by root via `issuer_signature`), `ReferenceValues`, `AppraisalPolicy` (verifier-owned `endorsement_roots`, `revoked_endorsement_ids`, `max_future_skew_sec`), `AttestationResult` (`is_trusted()`, `is_unknown()`, `require_trusted() !`, `destroy()`).
- `appraise(evidence, endorsements, refs, policy, root_provider, evidence_provider) !AttestationResult`.

## Invariants & Boundaries

- **`unknown` != `trusted`:** missing endorsement ID or missing expected measurement register returns `.unknown` (`is_trusted() == false`).
- **Side-channel honesty:** `AttestationResult.protects_all_side_channels` is always `false`; hardware microarchitectural side channels are outside software appraisal scope.
