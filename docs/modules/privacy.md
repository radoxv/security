# Module `security.privacy`

- **V6 Surface:** `security.privacy` (P2)
- **Import:** `import security.privacy`
- **Layer:** 2
- **Allowed runtime imports:** `base.clock`, `base.errors`, `codec.schema`, `inspect`, `observe`, `sync`
- **Error code range:** `121300..121399`

## Responsibility

Enforces versioned data classification (`codec.schema`-aware), fail-closed
record minimization and redaction (`observe.RedactorRef`), revocable scoped
`ConsentStore`, retention expiry with verifiable SHA-256 `DeletionReceipt`s,
and fail-closed `DataFlowRule` export checks enforcing that pseudonymization
is never anonymization.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `121301` | `invalid_input` | Invalid `PrivacyPolicy`, `FieldRule`, `DataFlowRule`, or non-fail-closed default transform |
| `err_uninitialized` | `121302` | `invalid_input` | Uninitialized policy, store, registry, schema, or redactor |
| `err_invalid_input` | `121303` | `invalid_input` | Empty subject/purpose/record ID or empty salt for pseudonymization |
| `err_export_denied` | `121304` | `conflict` | Export blocked by classification ceiling, pseudonymization rule, or missing consent |
| `err_consent_missing` | `121305` | `not_found` | No consent granted for `(subject_id, purpose)` |
| `err_consent_revoked` | `121306` | `closed` | Consent was revoked |
| `err_retention_expired` | `121307` | `timeout` | Consent expired or record already past retention |
| `err_limit_exceeded` | `121308` | `limit_exceeded` | Field or record capacity exceeded |
| `err_not_found` | `121309` | `not_found` | Unknown retention record ID |

## Public Types & Functions

- Enums: `DataClassification`, `FieldTransform`, `ExportClearance`.
- `FieldRule`, `PrivacyPolicyConfig` (`validate() !` requires `default_transform` to be `.redact` or `.drop`), `PrivacyPolicy` (`new_privacy_policy`, `is_valid`, `version`, `destroy`), `RecordField`, `RedactedRecord` (tracks policy-computed `max_classification`, `contains_pseudonymized`, `is_anonymized`, `destroy()`).
- `redact_record(fields, pol, redactor, salt) !RedactedRecord`.
- `classify_schema(s &schema.Schema, pol &PrivacyPolicy) ![]DataClassification`.
- `ConsentStoreConfig`, `ConsentStore` (`new_consent_store`, `is_valid`, `grant`, `revoke`, `check`, `destroy`; permanent revocation, fail-closed capacity).
- `DeletionReceipt` (unsigned tamper-evident SHA-256 digest receipt), `verify_deletion_receipt`, `RetentionConfig`, `RetentionRegistry` (`new_retention_registry`, `is_valid`, `register`, `is_expired`, `mark_deleted`, `destroy`).
- `DataFlowRule`, `authorize_export(flow, actual_source_zone, actual_dest_zone, rec &RedactedRecord, subject_id, mut consents ConsentStore) !` (reads policy-computed `RedactedRecord` flags and verifies live consent directly; fails closed with `err_export_denied` / `conflict`).
- Epistemic predicates: `pseudonymization_is_anonymization() bool` (`false`), `is_universal_redaction() bool` (`false`).

## Invariants & Boundaries

- **Pseudonymization != anonymization:** any record with a pseudonymized field sets `contains_pseudonymized = true` and `is_anonymized = false`, and `authorize_export` rejects exporting pseudonymized data under `.public_export`.
- `PrivacyPolicy.default_transform` must be `.redact` or `.drop` so unclassified fields never leak through.
- `new_privacy_policy` precompiles an internal sorted index over `FieldRule.field_name` (keeping strictly the first occurrence on duplicate names) so `redact_record` and `classify_schema` resolve rules in `O(log R)` while preserving original `pol.rules` order and exact first-match semantics without indexing sensitive field values.
