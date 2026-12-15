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
	rule_order        []int
	default_transform FieldTransform
	max_fields        int
	initialized       bool
}

fn clone_str(s string) string {
	return s.clone()
}

const rule_sort_run = 16

fn compare_rule_index(rules []FieldRule, a int, b int) int {
	na := rules[a].field_name
	nb := rules[b].field_name
	if na < nb {
		return -1
	}
	if na > nb {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

fn merge_rule_run(rules []FieldRule, src []int, mut dst []int, left int, mid int, right int) {
	if mid >= right || compare_rule_index(rules, src[mid - 1], src[mid]) <= 0 {
		for k := left; k < right; k++ {
			dst[k] = src[k]
		}
		return
	}
	mut i := left
	mut j := mid
	mut k := left
	for i < mid && j < right {
		if compare_rule_index(rules, src[i], src[j]) <= 0 {
			dst[k] = src[i]
			i++
		} else {
			dst[k] = src[j]
			j++
		}
		k++
	}
	for i < mid {
		dst[k] = src[i]
		i++
		k++
	}
	for j < right {
		dst[k] = src[j]
		j++
		k++
	}
}

// build_rule_order sorts rule indices by (field_name, original_index) and retains only
// the first rule for duplicate field_names so O(log R) lookup preserves first-match precedence.
fn build_rule_order(rules []FieldRule) []int {
	n := rules.len
	if n == 0 {
		return []int{}
	}
	mut order := []int{len: n, cap: n}
	unsafe { order.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		order[i] = i
	}
	if n == 1 {
		return order
	}
	mut scratch := []int{len: n, cap: n}
	unsafe { scratch.flags.set(.noslices) }
	defer {
		if scratch.cap > 0 {
			unsafe { scratch.free() }
		}
	}
	mut start := 0
	for start < n {
		rem := n - start
		end := if rule_sort_run < rem { start + rule_sort_run } else { n }
		for i := start + 1; i < end; i++ {
			key := order[i]
			mut j := i - 1
			for j >= start && compare_rule_index(rules, order[j], key) > 0 {
				order[j + 1] = order[j]
				j--
			}
			order[j + 1] = key
		}
		start = end
	}
	mut src_is_order := true
	mut width := rule_sort_run
	for width < n {
		mut left := 0
		for left < n {
			rem_l := n - left
			mid := if width < rem_l { left + width } else { n }
			rem_m := n - mid
			right := if width < rem_m { mid + width } else { n }
			if src_is_order {
				merge_rule_run(rules, order, mut scratch, left, mid, right)
			} else {
				merge_rule_run(rules, scratch, mut order, left, mid, right)
			}
			left = right
		}
		src_is_order = !src_is_order
		if width > (n - 1) >> 1 {
			break
		}
		width <<= 1
	}
	if !src_is_order {
		for i := 0; i < n; i++ {
			order[i] = scratch[i]
		}
	}
	// Deduplicate adjacent identical field_names, keeping strictly the smallest original index.
	mut unique_len := 1
	for i := 1; i < n; i++ {
		if rules[order[i]].field_name != rules[order[unique_len - 1]].field_name {
			order[unique_len] = order[i]
			unique_len++
		}
	}
	if unique_len == n {
		return order
	}
	mut compact := []int{cap: unique_len}
	unsafe { compact.flags.set(.noslices) }
	for i := 0; i < unique_len; i++ {
		compact << order[i]
	}
	unsafe { order.free() }
	return compact
}

fn (p &PrivacyPolicy) find_field_rule(name string) (FieldRule, bool) {
	mut lo := 0
	mut hi := p.rule_order.len
	for lo < hi {
		mid := lo + ((hi - lo) >> 1)
		if p.rules[p.rule_order[mid]].field_name < name {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < p.rule_order.len {
		idx := p.rule_order[lo]
		if p.rules[idx].field_name == name {
			return p.rules[idx], true
		}
	}
	return FieldRule{}, false
}

fn append_u32_be(mut buf []u8, v u32) {
	buf << u8((v >> 24) & 0xff)
	buf << u8((v >> 16) & 0xff)
	buf << u8((v >> 8) & 0xff)
	buf << u8(v & 0xff)
}

fn append_u64_be(mut buf []u8, v u64) {
	buf << u8((v >> 56) & 0xff)
	buf << u8((v >> 48) & 0xff)
	buf << u8((v >> 40) & 0xff)
	buf << u8((v >> 32) & 0xff)
	buf << u8((v >> 24) & 0xff)
	buf << u8((v >> 16) & 0xff)
	buf << u8((v >> 8) & 0xff)
	buf << u8(v & 0xff)
}

fn append_str_bytes(mut buf []u8, s string) {
	for i := 0; i < s.len; i++ {
		buf << s[i]
	}
}

// new_privacy_policy constructs a validated immutable PrivacyPolicy.
pub fn new_privacy_policy(cfg PrivacyPolicyConfig) !PrivacyPolicy {
	cfg.validate()!
	mut cloned_rules := []FieldRule{}
	if cfg.rules.len > 0 {
		cloned_rules = []FieldRule{cap: cfg.rules.len}
		unsafe { cloned_rules.flags.set(.noslices) }
		for r in cfg.rules {
			cloned_rules << FieldRule{
				field_name:     clone_str(r.field_name)
				classification: r.classification
				transform:      r.transform
			}
		}
	}
	rule_order := build_rule_order(cloned_rules)
	return PrivacyPolicy{
		ver:               clone_str(cfg.version)
		rules:             cloned_rules
		rule_order:        rule_order
		default_transform: cfg.default_transform
		max_fields:        cfg.max_fields
		initialized:       true
	}
}

// is_valid reports whether p is initialized.
pub fn (p &PrivacyPolicy) is_valid() bool {
	return p.initialized
}

// version returns a borrowed view of p's policy version string.
pub fn (p &PrivacyPolicy) version() string {
	return p.ver
}

// destroy releases owned rule strings and index idempotently under -gc none.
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
	if p.rule_order.cap > 0 {
		unsafe { p.rule_order.free() }
	}
	p.rule_order = []int{}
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

fn free_record_fields(mut fields []RecordField) {
	for i := 0; i < fields.len; i++ {
		if fields[i].name.len > 0 {
			unsafe { fields[i].name.free() }
		}
		if fields[i].value.len > 0 {
			unsafe { fields[i].value.free() }
		}
	}
	if fields.cap > 0 {
		unsafe { fields.free() }
	}
}

fn compute_pseudonym(salt []u8, name string, value string) !string {
	prefix := 'security.privacy.pseudo.v1'
	total := prefix.len + 8 + salt.len + 8 + name.len + 8 + value.len
	mut buf := []u8{cap: total}
	unsafe { buf.flags.set(.noslices) }
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	append_str_bytes(mut buf, prefix)
	append_u64_be(mut buf, u64(salt.len))
	for b in salt {
		buf << b
	}
	append_u64_be(mut buf, u64(name.len))
	append_str_bytes(mut buf, name)
	append_u64_be(mut buf, u64(value.len))
	append_str_bytes(mut buf, value)
	d := inspect.sha256_bytes(buf)
	full_hex := d.hex()!
	defer {
		if full_hex.len > 0 {
			unsafe { full_hex.free() }
		}
	}
	// Format 'pseudo:' + first 16 hex chars without intermediate slice allocs.
	out_len := 7 + 16
	unsafe {
		mut obuf := malloc_noscan(out_len + 1)
		p := 'pseudo:'
		for i := 0; i < 7; i++ {
			obuf[i] = p[i]
		}
		for i := 0; i < 16; i++ {
			obuf[7 + i] = full_hex[i]
		}
		obuf[out_len] = 0
		return tos(obuf, out_len)
	}
}

// redact_record applies pol and redactor to fields; pseudonymization requires non-empty salt and sets is_anonymized=false.
pub fn redact_record(fields []RecordField, pol &PrivacyPolicy, redactor observe.RedactorRef, salt []u8) !RedactedRecord {
	if !pol.is_valid() || !redactor.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized privacy policy or redactor')
	}
	if fields.len > pol.max_fields {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'record fields exceed max_fields')
	}
	mut out_fields := []RecordField{cap: fields.len}
	unsafe { out_fields.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for i := 0; i < out_fields.len; i++ {
				if out_fields[i].name.len > 0 {
					unsafe { out_fields[i].name.free() }
				}
				if out_fields[i].value.len > 0 {
					unsafe { out_fields[i].value.free() }
				}
			}
			if out_fields.cap > 0 {
				unsafe { out_fields.free() }
			}
		}
	}
	mut max_cls := DataClassification.unset
	mut has_pseudo := false
	mut all_anon := true
	for f in fields {
		if f.name == '' {
			return errors.new_literal(err_invalid_input, .invalid_input, 'empty record field name')
		}
		rule, found := pol.find_field_rule(f.name)
		cls := if found { rule.classification } else { DataClassification.confidential }
		xform := if found { rule.transform } else { pol.default_transform }
		match xform {
			.drop {
				continue
			}
			.redact {
				if int(cls) > int(max_cls) {
					max_cls = cls
				}
				rep := redactor.replacement()
				val := if rep != '' { clone_str(rep) } else { clone_str('[REDACTED]') }
				out_fields << RecordField{
					name:  clone_str(f.name)
					value: val
				}
			}
			.pseudonymize {
				if salt.len == 0 {
					return errors.new_literal(err_invalid_input, .invalid_input, 'pseudonymization requires non-empty salt')
				}
				if int(cls) > int(max_cls) {
					max_cls = cls
				}
				pval := compute_pseudonym(salt, f.name, f.value)!
				has_pseudo = true
				all_anon = false
				out_fields << RecordField{
					name:  clone_str(f.name)
					value: pval
				}
			}
			.pass_through {
				if int(cls) > int(max_cls) {
					max_cls = cls
				}
				if int(cls) >= int(DataClassification.pii) {
					all_anon = false
				}
				max_b := redactor.max_value_bytes()
				san_val, _ := redactor.sanitize_text(f.value, if max_b > 0 { max_b } else { 4096 },
					.truncate)!
				out_fields << RecordField{
					name:  clone_str(f.name)
					value: san_val
				}
			}
			.unset {
				return errors.new_literal(err_invalid_config, .invalid_input, 'unset field transform')
			}
		}
	}
	if max_cls == .unset {
		max_cls = .public_data
	}
	if has_pseudo {
		all_anon = false
	}
	ok = true
	return RedactedRecord{
		fields:                 out_fields
		max_classification:     max_cls
		contains_pseudonymized: has_pseudo
		is_anonymized:          all_anon
		initialized:            true
	}
}

// classify_schema classifies every field of a codec.schema.Schema according to pol (defaults unclassified to .confidential).
pub fn classify_schema(s &schema.Schema, pol &PrivacyPolicy) ![]DataClassification {
	if !s.is_valid() || !pol.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized schema or privacy policy')
	}
	n := s.field_count()
	mut out := []DataClassification{cap: n}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		fv := s.field_at(i) or {
			if out.cap > 0 {
				unsafe { out.free() }
			}
			return err
		}
		rule, found := pol.find_field_rule(fv.name)
		out << if found { rule.classification } else { DataClassification.confidential }
	}
	return out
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
	init_cap := if cfg.max_records < 64 { cfg.max_records } else { 64 }
	mut entries := []ConsentEntry{cap: init_cap}
	unsafe { entries.flags.set(.noslices) }
	return ConsentStore{
		mtx:         sync.new_mutex()
		max_records: cfg.max_records
		clk:         cfg.clock
		entries:     entries
		initialized: true
	}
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
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].subject_id == subject_id && s.entries[i].purpose == purpose {
			if s.entries[i].revoked {
				return errors.new_literal(err_consent_revoked, .closed, 'consent permanently revoked')
			}
			s.entries[i].expires_at_unix = expires_at_unix
			return
		}
	}
	if s.entries.len >= s.max_records {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'consent store capacity exceeded')
	}
	s.entries << ConsentEntry{
		subject_id:      clone_str(subject_id)
		purpose:         clone_str(purpose)
		expires_at_unix: expires_at_unix
		revoked:         false
	}
}

// revoke revokes consent for (subject_id, purpose) permanently.
pub fn (mut s ConsentStore) revoke(subject_id string, purpose string) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized consent store')
	}
	if subject_id == '' || purpose == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid consent arguments')
	}
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].subject_id == subject_id && s.entries[i].purpose == purpose {
			s.entries[i].revoked = true
			return
		}
	}
	return errors.new_literal(err_consent_missing, .not_found, 'consent record not found')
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
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].subject_id == subject_id && s.entries[i].purpose == purpose {
			if s.entries[i].revoked {
				return errors.new_literal(err_consent_revoked, .closed, 'consent revoked')
			}
			now := s.clk.now_wall()!
			if now.unix_seconds() >= s.entries[i].expires_at_unix {
				return errors.new_literal(err_retention_expired, .timeout, 'consent expired')
			}
			return
		}
	}
	return errors.new_literal(err_consent_missing, .not_found, 'consent missing')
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

fn compute_receipt_digest(record_id string, data_digest inspect.Digest, deleted_at clock.Timestamp) inspect.Digest {
	prefix := 'security.privacy.deletion.v1'
	total := prefix.len + 4 + record_id.len + 32 + 8 + 4
	mut buf := []u8{cap: total}
	unsafe { buf.flags.set(.noslices) }
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	append_str_bytes(mut buf, prefix)
	append_u32_be(mut buf, u32(record_id.len))
	append_str_bytes(mut buf, record_id)
	db := data_digest.bytes()
	for i := 0; i < 32; i++ {
		buf << db[i]
	}
	append_u64_be(mut buf, u64(deleted_at.unix_seconds()))
	append_u32_be(mut buf, u32(deleted_at.nanoseconds()))
	return inspect.sha256_bytes(buf)
}

// verify_deletion_receipt recomputes the canonical SHA-256 receipt_digest and returns true iff intact.
pub fn verify_deletion_receipt(r &DeletionReceipt) bool {
	if !r.initialized || r.record_id == '' || !r.data_digest.is_valid() || !r.deleted_at.is_valid()
		|| !r.receipt_digest.is_valid() {
		return false
	}
	expected := compute_receipt_digest(r.record_id, r.data_digest, r.deleted_at)
	return expected.equal(r.receipt_digest)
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
	init_cap := if cfg.max_records < 64 { cfg.max_records } else { 64 }
	mut entries := []RetentionEntry{cap: init_cap}
	unsafe { entries.flags.set(.noslices) }
	return RetentionRegistry{
		mtx:         sync.new_mutex()
		max_records: cfg.max_records
		clk:         cfg.clock
		entries:     entries
		initialized: true
	}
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
	r.mtx.@lock()
	defer {
		r.mtx.unlock()
	}
	for i := 0; i < r.entries.len; i++ {
		if r.entries[i].record_id == record_id {
			return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate retention record_id')
		}
	}
	if r.entries.len >= r.max_records {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'retention registry capacity exceeded')
	}
	now := r.clk.now_wall()!
	now_sec := now.unix_seconds()
	if now_sec > max_i64 - retention_sec {
		return errors.new_literal(err_invalid_input, .invalid_input, 'retention expiry timestamp overflow')
	}
	r.entries << RetentionEntry{
		record_id:       clone_str(record_id)
		data_digest:     data_digest
		expires_at_unix: now_sec + retention_sec
		deleted:         false
	}
}

// is_expired reports whether record_id has passed its retention deadline.
pub fn (mut r RetentionRegistry) is_expired(record_id string) !bool {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized retention registry')
	}
	if record_id == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty retention record_id')
	}
	r.mtx.@lock()
	defer {
		r.mtx.unlock()
	}
	for i := 0; i < r.entries.len; i++ {
		if r.entries[i].record_id == record_id {
			now := r.clk.now_wall()!
			return now.unix_seconds() >= r.entries[i].expires_at_unix
		}
	}
	return errors.new_literal(err_not_found, .not_found, 'retention record not found')
}

// mark_deleted marks record_id deleted and returns a SHA-256 DeletionReceipt.
pub fn (mut r RetentionRegistry) mark_deleted(record_id string) !DeletionReceipt {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized retention registry')
	}
	if record_id == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty retention record_id')
	}
	r.mtx.@lock()
	defer {
		r.mtx.unlock()
	}
	for i := 0; i < r.entries.len; i++ {
		if r.entries[i].record_id == record_id {
			if r.entries[i].deleted {
				return errors.new_literal(err_invalid_input, .invalid_input, 'retention record already deleted')
			}
			now := r.clk.now_wall()!
			r.entries[i].deleted = true
			rcpt_digest := compute_receipt_digest(r.entries[i].record_id, r.entries[i].data_digest,
				now)
			return DeletionReceipt{
				record_id:      clone_str(r.entries[i].record_id)
				data_digest:    r.entries[i].data_digest
				deleted_at:     now
				receipt_digest: rcpt_digest
				initialized:    true
			}
		}
	}
	return errors.new_literal(err_not_found, .not_found, 'retention record not found')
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
// Fails closed with err_export_denied (conflict) on zone mismatch, classification overflow, raw/pseudonymized PII public export,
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
	if flow.clearance == .public_export
		&& (rec.contains_pseudonymized || int(rec.max_classification) >= int(DataClassification.pii)) {
		return errors.new_literal(err_export_denied, .conflict, 'pii or pseudonymized data cannot be exported publicly')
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
