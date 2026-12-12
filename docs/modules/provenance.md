# Module `security.provenance`

- **V6 Surface:** `security.provenance` (P1)
- **Import:** `import security.provenance`
- **Layer:** 2
- **Allowed runtime imports:** `security.primitives`, `base.errors`, `inspect`, `inspect.artifacts`, `observe`
- **Error code range:** `120900..120999`

## Responsibility

Verifies integrity and origin provenance of artifacts, models, and datasets
against explicit `TrustPolicy` roots, allowed builder identities, freshness
windows, and cryptographic signatures (`primitives.SignatureProviderRef`),
including direct integration with `inspect.artifacts.Manifest`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120901` | `invalid_input` | Invalid `TrustPolicy`, `TrustedRoot`, or SBOM predicate passed as provenance |
| `err_uninitialized` | `120902` | `invalid_input` | Uninitialized `inspect.artifacts.Manifest`, digest, or provider |
| `err_invalid_input` | `120903` | `invalid_input` | Invalid `ProvenanceAttestation` or `SignatureEnvelope` |
| `err_digest_mismatch` | `120904` | `conflict` | Subject digest mismatch (reported in verdict or validation) |
| `err_untrusted_root` | `120905` | `conflict` | Signing key ID / algorithm not in `TrustPolicy.roots` |
| `err_untrusted_builder` | `120906` | `conflict` | `builder_id` not in `TrustPolicy.allowed_builders` |
| `err_signature_invalid` | `120907` | `corrupt` | External signature verification returned false or failed |
| `err_expired` | `120908` | `timeout` | Attestation expired or older than `max_age_sec` |
| `err_sbom_not_provenance` | `120909` | `invalid_input` | SBOM predicate supplied where provenance attestation is required |
| `err_provider_unavailable` | `120910` | `unavailable` | Uninitialized `primitives.SignatureProvider` |
| `err_untrusted_repo` | `120911` | `conflict` | `source_repo` not authorized for the signing `TrustedRoot` |

## Public Types & Functions

- Enums: `PredicateKind`, `VerifyVerdict`.
- `ProvenanceAttestation` (`validate() !`, `canonical_payload() ![]u8` — deterministic length-prefixed binary envelope `security.provenance.v1`, not DSSE JSON), `SignatureEnvelope`, `TrustedRoot` (per-root bound `allowed_builders`, `allowed_repos`, `allowed_predicates`), `TrustPolicy` (unique root `key_id`s), `ProvenanceEvidence` (`is_trusted()`, `require_trusted() !`, `destroy()`).
- `verify_provenance(expected_subject, att, sig, policy, sig_provider) !ProvenanceEvidence`.
- `verify_manifest_provenance(manifest &artifacts.Manifest, att, sig, policy, sig_provider) !ProvenanceEvidence`.
- Epistemic predicates: `digest_match_is_authority() bool` (`false`), `is_drift_release_gate() bool` (`false`).

## Invariants & Boundaries

- **Digest match != authority:** matching `expected_subject` never yields `.verified` without a valid signature under a trusted root, an allowlisted builder, a provenance predicate, and freshness.
- **SBOM != provenance:** `.sbom_spdx` and `.sbom_cyclonedx` predicates are rejected as provenance authority.
- Never acts as a parallel release gate to DRIFT.
