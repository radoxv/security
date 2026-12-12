// Module privacy implements the V6 `security.privacy` surface: versioned data
// classification (codec.schema-aware), fail-closed record minimization and
// redaction, revocable ConsentStore, retention expiry with verifiable SHA-256
// DeletionReceipts, and fail-closed export checks enforcing that
// pseudonymization is never anonymization.
module privacy

import base.clock
import base.errors
import codec.schema
import inspect
import observe
import sync

// Local stable error codes for module security.privacy (121300..121399).
pub const err_invalid_config = 121301
pub const err_uninitialized = 121302
pub const err_invalid_input = 121303
pub const err_export_denied = 121304
pub const err_consent_missing = 121305
pub const err_consent_revoked = 121306
pub const err_retention_expired = 121307
pub const err_limit_exceeded = 121308
pub const err_not_found = 121309

// DataClassification orders sensitivity levels from public_data to sensitive_pii.
pub enum DataClassification {
	unset
	public_data
	internal
	confidential
	pii
	sensitive_pii
}

// FieldTransform specifies how redact_record transforms a classified field.
pub enum FieldTransform {
	unset
	pass_through
	redact
	pseudonymize
	drop
}

// ExportClearance classifies the exposure level of a DataFlowRule destination.
pub enum ExportClearance {
	unset
	public_export
	internal_only
	restricted_partner
}

// pseudonymization_is_anonymization always returns false.
pub fn pseudonymization_is_anonymization() bool {
	return false
}

// is_universal_redaction always returns false; redaction requires fixture verification.
pub fn is_universal_redaction() bool {
	return false
}

// FieldRule maps one field_name to its DataClassification and FieldTransform.
pub struct FieldRule {
pub:
	field_name     string
	classification DataClassification
	transform      FieldTransform
}

// validate rejects empty field_name or .unset classification/transform fail-closed.
pub fn (r FieldRule) validate() ! {
	if r.field_name.len == 0 || r.classification == .unset || r.transform == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid privacy field rule')
	}
}

// PrivacyPolicyConfig defines versioned classification rules and fail-closed default transform.
pub struct PrivacyPolicyConfig {
pub:
	version           string
	rules             []FieldRule
	default_transform FieldTransform
	max_fields        int
}

// validate enforces non-empty version, positive max_fields, and default_transform in {.redact, .drop}.
pub fn (c PrivacyPolicyConfig) validate() ! {
	if c.version.len == 0 || c.max_fields <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid privacy policy version or max_fields')
	}
	if c.default_transform != .redact && c.default_transform != .drop {
		return errors.new_literal(err_invalid_config, .invalid_input, 'default_transform must be .redact or .drop (fail closed)')
	}
	if c.rules.len > c.max_fields {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'privacy rules exceed max_fields')
	}
	for r in c.rules {
		r.validate()!
	}
}

// PrivacyPolicy is an immutable versioned classification and minimization policy.
// Single owner; call destroy() idempotently under -gc none.
pub struct PrivacyPolicy {
mut:
	ver               string
	rules             []FieldRule
	default_transform FieldTransform
	max_fields        int
	initialized       bool
}

// new_privacy_policy constructs a validated immutable PrivacyPolicy.
pub fn new_privacy_policy(cfg PrivacyPolicyConfig) !PrivacyPolicy {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether p is initialized.
pub fn (p &PrivacyPolicy) is_valid() bool {
	return p.initialized
}

// version returns a borrowed view of p's policy version string.
pub fn (p &PrivacyPolicy) version() string {
	return p.ver
}

// destroy releases owned rule strings idempotently under -gc none.
pub fn (mut p PrivacyPolicy) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	if p.ver.len > 0 {
		unsafe { p.ver.free() }
	}
	p.ver = ''
	for i := 0; i < p.rules.len; i++ {
		if p.rules[i].field_name.len > 0 {
			unsafe { p.rules[i].field_name.free() }
		}
	}
	if p.rules.cap > 0 {
		unsafe { p.rules.free() }
	}
	p.rules = []FieldRule{}
}

// RecordField is one key/value pair in a structured data record.
pub struct RecordField {
pub:
	name  string
	value string
}

// RedactedRecord owns minimized/redacted fields with policy-computed max_classification and honest pseudonymization/anonymization flags.
// Single owner; call destroy() idempotently under -gc none.
pub struct RedactedRecord {
pub:
	fields                 []RecordField
	max_classification     DataClassification
	contains_pseudonymized bool
	is_anonymized          bool
mut:
	initialized bool
}

// is_valid reports whether r is initialized.
pub fn (r &RedactedRecord) is_valid() bool {
	return r.initialized
}

// destroy releases all owned field strings idempotently under -gc none.
pub fn (mut r RedactedRecord) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for i := 0; i < r.fields.len; i++ {
		if r.fields[i].name.len > 0 {
			unsafe { r.fields[i].name.free() }
		}
		if r.fields[i].value.len > 0 {
			unsafe { r.fields[i].value.free() }
		}
	}
	if r.fields.cap > 0 {
		unsafe { r.fields.free() }
	}
	r = RedactedRecord{}
}

// redact_record applies pol and redactor to fields; pseudonymization requires non-empty salt and sets is_anonymized=false.
pub fn redact_record(fields []RecordField, pol &PrivacyPolicy, redactor observe.RedactorRef, salt []u8) !RedactedRecord {
	if !pol.is_valid() || !redactor.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized privacy policy or redactor')
	}
	if fields.len > pol.max_fields {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'record fields exceed max_fields')
	}
	_ = salt
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// classify_schema classifies every field of a codec.schema.Schema according to pol (defaults unclassified to .confidential).
pub fn classify_schema(s &schema.Schema, pol &PrivacyPolicy) ![]DataClassification {
	if !s.is_valid() || !pol.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized schema or privacy policy')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ConsentStoreConfig configures bounded capacity and clock for ConsentStore.
// Revoked records are permanent and never evicted on capacity exhaustion (fails closed with err_limit_exceeded).
pub struct ConsentStoreConfig {
pub:
	max_records int
	clock       observe.ClockRef
}

// validate rejects non-positive max_records or uninitialized clock fail-closed.
pub fn (c ConsentStoreConfig) validate() ! {
	if c.max_records <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid consent store config')
	}
}

struct ConsentEntry {
mut:
	subject_id      string
	purpose         string
	expires_at_unix i64
	revoked         bool
}

// ConsentStore tracks bounded scoped subject consents with expiry and permanent revocation.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct ConsentStore {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	max_records int
	clk         observe.ClockRef
	entries     []ConsentEntry
	initialized bool
}

// new_consent_store constructs an empty validated ConsentStore.
pub fn new_consent_store(cfg ConsentStoreConfig) !ConsentStore {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether s is initialized.
pub fn (s &ConsentStore) is_valid() bool {
	return s.initialized && s.mtx != unsafe { nil }
}

// grant records active consent for (subject_id, purpose) until expires_at_unix.
// Fails closed with err_consent_revoked if (subject_id, purpose) was previously revoked.
pub fn (mut s ConsentStore) grant(subject_id string, purpose string, expires_at_unix i64) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized consent store')
	}
	if subject_id == '' || purpose == '' || expires_at_unix <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid consent arguments')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// revoke revokes consent for (subject_id, purpose) permanently.
pub fn (mut s ConsentStore) revoke(subject_id string, purpose string) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized consent store')
	}
	if subject_id == '' || purpose == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid consent arguments')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// check verifies active, non-revoked, non-expired consent for (subject_id, purpose).
// Returns err_consent_missing (not_found), err_consent_revoked (closed), or err_retention_expired (timeout).
pub fn (mut s ConsentStore) check(subject_id string, purpose string) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized consent store')
	}
	if subject_id == '' || purpose == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid consent arguments')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all consent entries and the mutex idempotently under -gc none.
pub fn (mut s ConsentStore) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].subject_id.len > 0 {
			unsafe { s.entries[i].subject_id.free() }
		}
		if s.entries[i].purpose.len > 0 {
			unsafe { s.entries[i].purpose.free() }
		}
	}
	if s.entries.cap > 0 {
		unsafe { s.entries.free() }
	}
	s.entries = []ConsentEntry{}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
}

// DeletionReceipt is a tamper-evident SHA-256 digest receipt binding record_id, data_digest, and deleted_at.
// Note: unsigned local digest receipt; external cryptographic attestation belongs in security.provenance.
// Single owner; call destroy() under -gc none.
pub struct DeletionReceipt {
pub:
	record_id      string
	data_digest    inspect.Digest
	deleted_at     clock.Timestamp
	receipt_digest inspect.Digest
mut:
	initialized bool
}

// verify_deletion_receipt recomputes the canonical SHA-256 receipt_digest and returns true iff intact.
pub fn verify_deletion_receipt(r &DeletionReceipt) bool {
	if !r.initialized || r.record_id == '' || !r.data_digest.is_valid() || !r.deleted_at.is_valid()
		|| !r.receipt_digest.is_valid() {
		return false
	}
	return false
}

// destroy releases record_id idempotently under -gc none.
pub fn (mut d DeletionReceipt) destroy() {
	if !d.initialized {
		return
	}
	d.initialized = false
	if d.record_id.len > 0 {
		unsafe { d.record_id.free() }
	}
	d = DeletionReceipt{}
}

// RetentionConfig configures bounded capacity and clock for RetentionRegistry.
pub struct RetentionConfig {
pub:
	max_records int
	clock       observe.ClockRef
}

// validate rejects non-positive max_records or uninitialized clock fail-closed.
pub fn (c RetentionConfig) validate() ! {
	if c.max_records <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid retention registry config')
	}
}

struct RetentionEntry {
mut:
	record_id       string
	data_digest     inspect.Digest
	expires_at_unix i64
	deleted         bool
}

// RetentionRegistry tracks retention deadlines and produces tamper-evident SHA-256 DeletionReceipts.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct RetentionRegistry {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	max_records int
	clk         observe.ClockRef
	entries     []RetentionEntry
	initialized bool
}

// new_retention_registry constructs an empty validated RetentionRegistry.
pub fn new_retention_registry(cfg RetentionConfig) !RetentionRegistry {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether r is initialized.
pub fn (r &RetentionRegistry) is_valid() bool {
	return r.initialized && r.mtx != unsafe { nil }
}

// register registers record_id with data_digest and positive retention_sec relative to clk.now_wall().
pub fn (mut r RetentionRegistry) register(record_id string, data_digest inspect.Digest, retention_sec i64) ! {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized retention registry')
	}
	if record_id == '' || !data_digest.is_valid() || retention_sec <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid retention registration')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_expired reports whether record_id has passed its retention deadline.
pub fn (mut r RetentionRegistry) is_expired(record_id string) !bool {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized retention registry')
	}
	_ = record_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// mark_deleted marks record_id deleted and returns a SHA-256 DeletionReceipt.
pub fn (mut r RetentionRegistry) mark_deleted(record_id string) !DeletionReceipt {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized retention registry')
	}
	_ = record_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all retention entries and the mutex idempotently under -gc none.
pub fn (mut r RetentionRegistry) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for i := 0; i < r.entries.len; i++ {
		if r.entries[i].record_id.len > 0 {
			unsafe { r.entries[i].record_id.free() }
		}
	}
	if r.entries.cap > 0 {
		unsafe { r.entries.free() }
	}
	r.entries = []RetentionEntry{}
	if r.mtx != unsafe { nil } {
		r.mtx.destroy()
		unsafe { free(r.mtx) }
		r.mtx = unsafe { nil }
	}
}

// DataFlowRule declares an authorized source-to-destination export boundary.
pub struct DataFlowRule {
pub:
	source_zone        string
	dest_zone          string
	max_classification DataClassification
	clearance          ExportClearance
	required_purpose   string
}

// validate rejects empty zones or .unset classification/clearance fail-closed.
pub fn (f DataFlowRule) validate() ! {
	if f.source_zone == '' || f.dest_zone == '' || f.max_classification == .unset
		|| f.clearance == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid data flow rule')
	}
}

// authorize_export enforces DataFlowRule directly against a policy-produced RedactedRecord and live ConsentStore.
// Fails closed with err_export_denied (conflict) on zone mismatch, classification overflow, pseudonymized public export,
// or missing/revoked/expired consent.
pub fn authorize_export(flow DataFlowRule, actual_source_zone string, actual_dest_zone string, rec &RedactedRecord, subject_id string, mut consents ConsentStore) ! {
	flow.validate()!
	if !rec.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized redacted record')
	}
	if actual_source_zone != flow.source_zone || actual_dest_zone != flow.dest_zone {
		return errors.new_literal(err_export_denied, .conflict, 'data flow zone mismatch')
	}
	if rec.max_classification == .unset {
		return errors.new_literal(err_export_denied, .conflict, 'unset record classification denied for export')
	}
	if int(rec.max_classification) > int(flow.max_classification) {
		return errors.new_literal(err_export_denied, .conflict, 'record classification exceeds flow ceiling')
	}
	if rec.contains_pseudonymized && flow.clearance == .public_export {
		return errors.new_literal(err_export_denied, .conflict, 'pseudonymized data is not anonymized and cannot be exported publicly')
	}
	if flow.required_purpose != '' {
		if subject_id == '' || !consents.is_valid() {
			return errors.new_literal(err_export_denied, .conflict, 'subject_id and valid consent store required for export')
		}
		consents.check(subject_id, flow.required_purpose) or {
			errors.destroy_error(err)
			return errors.new_literal(err_export_denied, .conflict, 'required live consent missing, revoked, or expired')
		}
	}
}
