// Module security defines the shared authorization vocabulary (Principal,
// ResourceRef, Action, CapabilityId, Decision) and a bounded, mutex-protected,
// hash-chained, policy-redacted AuditLog for the radoxv/security library.
module security

import base.clock
import base.errors
import inspect
import observe
import sync

// version is the current library release version matching v.mod.
pub const version = '0.1.0'

// Local stable error codes for root module security (120000..120099).
pub const err_invalid_config = 120001
pub const err_uninitialized = 120002
pub const err_invalid_input = 120003
pub const err_limit_exceeded = 120004
pub const err_out_of_bounds = 120005
pub const err_buffer_too_small = 120006
pub const err_audit_tampered = 120007
pub const err_closed = 120008

// DecisionEffect represents an authorization outcome. Zero value .unset fails closed.
pub enum DecisionEffect {
	unset
	allow
	deny
}

// DecisionReason classifies why an authorization Decision was reached.
pub enum DecisionReason {
	unset
	default_deny
	explicit_allow
	explicit_deny
	tenant_mismatch
	expired
	invalid_subject
	missing_capability
	policy_error
}

// AuditSeverity classifies the operational severity of an AuditEventInput.
pub enum AuditSeverity {
	unset
	info
	notice
	warning
	critical
}

// Principal identifies an authenticated actor scoped to an issuer and tenant.
// Borrowed when constructed directly as a struct literal; owned when returned by
// clone() or identity.Identity.to_principal(). destroy() is a safe no-op on borrowed values.
pub struct Principal {
pub:
	subject   string
	issuer    string
	tenant_id string
	roles     []string
mut:
	owned bool
}

// validate rejects empty subject, issuer, tenant_id, or empty/control-byte roles fail-closed.
pub fn (p Principal) validate() ! {
	if !is_safe_identifier(p.subject) || !is_safe_identifier(p.issuer)
		|| !is_safe_identifier(p.tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid principal fields')
	}
	for r in p.roles {
		if !is_safe_identifier(r) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid principal role')
		}
	}
}

// new_owned_principal constructs a deep-cloned, single-owner Principal whose destroy() releases memory.
pub fn new_owned_principal(subject string, issuer string, tenant_id string, roles []string) !Principal {
	probe := Principal{
		subject:   subject
		issuer:    issuer
		tenant_id: tenant_id
		roles:     roles
	}
	probe.validate()!
	return probe.clone()
}

// clone returns an independent deep-cloned owned copy of p.
pub fn (p Principal) clone() Principal {
	mut roles_copy := []string{cap: p.roles.len}
	unsafe { roles_copy.flags.set(.noslices) }
	for r in p.roles {
		roles_copy << clone_str(r)
	}
	return Principal{
		subject:   p.subject.clone()
		issuer:    p.issuer.clone()
		tenant_id: p.tenant_id.clone()
		roles:     roles_copy
		owned:     true
	}
}

// destroy releases owned strings and role slice idempotently under -gc none (no-op if borrowed).
pub fn (mut p Principal) destroy() {
	if !p.owned {
		return
	}
	p.owned = false
	if p.subject.len > 0 {
		unsafe { p.subject.free() }
	}
	if p.issuer.len > 0 {
		unsafe { p.issuer.free() }
	}
	if p.tenant_id.len > 0 {
		unsafe { p.tenant_id.free() }
	}
	if p.roles.cap > 0 {
		unsafe { p.roles.free() }
	}
	p = Principal{}
}

// ResourceRef identifies a canonical tenant-scoped resource target.
pub struct ResourceRef {
pub:
	kind      string
	tenant_id string
	path      string
}

// validate verifies non-empty kind/tenant_id and a canonical path without traversal or NUL bytes.
pub fn (r ResourceRef) validate() ! {
	if !is_safe_identifier(r.kind) || !is_safe_identifier(r.tenant_id) || !is_canonical_path(r.path) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid resource reference')
	}
}

// Action represents a typed authorization verb (lowercase ASCII [a-z0-9._:-]).
pub struct Action {
pub:
	verb string
}

// validate verifies that verb is non-empty and contains only [a-z0-9._:-].
pub fn (a Action) validate() ! {
	if a.verb.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty action verb')
	}
	for i := 0; i < a.verb.len; i++ {
		b := a.verb[i]
		ok := (b >= `a` && b <= `z`) || (b >= `0` && b <= `9`) || b == `.` || b == `_`
			|| b == `:` || b == `-`
		if !ok {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid action verb character')
		}
	}
}

// CapabilityId is a 0-heap opaque 128-bit capability identifier. Zero value is invalid.
pub struct CapabilityId {
	hi u64
	lo u64
}

// capability_id_from_u64 constructs a validated non-zero CapabilityId.
pub fn capability_id_from_u64(hi u64, lo u64) !CapabilityId {
	if hi == 0 && lo == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'capability id cannot be zero')
	}
	return CapabilityId{
		hi: hi
		lo: lo
	}
}

// parse_capability_id parses a 32-character lowercase hexadecimal CapabilityId fail-closed.
pub fn parse_capability_id(hex string) !CapabilityId {
	_ = hex
	return errors.new_literal(err_invalid_input, .unsupported, 'not implemented')
}

// is_valid reports whether id is non-zero.
pub fn (id CapabilityId) is_valid() bool {
	return id.hi != 0 || id.lo != 0
}

// equal reports whether two valid CapabilityIds match.
pub fn (id CapabilityId) equal(other CapabilityId) bool {
	return id.is_valid() && other.is_valid() && id.hi == other.hi && id.lo == other.lo
}

// format_hex_into writes 32 lowercase hex bytes into dst without partial writes on error.
pub fn (id CapabilityId) format_hex_into(mut dst []u8) !int {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability id')
	}
	if dst.len < 32 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 32 bytes')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// hex returns a caller-owned 32-character lowercase hex string.
pub fn (id CapabilityId) hex() !string {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability id')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// Decision captures an auditable authorization verdict with reason and policy metadata.
// Single owner; call destroy() under -gc none.
pub struct Decision {
pub:
	effect          DecisionEffect
	reason          DecisionReason
	policy_version  string
	matched_rule_id string
	detail          string
}

// is_allowed reports whether d explicitly allows the request (fail-closed on .unset or .deny).
pub fn (d Decision) is_allowed() bool {
	return d.effect == .allow
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut d Decision) destroy() {
	if d.policy_version.len > 0 {
		unsafe { d.policy_version.free() }
	}
	if d.matched_rule_id.len > 0 {
		unsafe { d.matched_rule_id.free() }
	}
	if d.detail.len > 0 {
		unsafe { d.detail.free() }
	}
	d = Decision{}
}

// AuditConfig configures a bounded, redacted, hash-chained AuditLog.
pub struct AuditConfig {
pub:
	max_entries          int
	max_identifier_bytes int
	max_detail_bytes     int
	redactor             observe.RedactorRef
	clock                observe.ClockRef
}

// validate rejects non-positive bounds or uninitialized redactor/clock fail-closed.
pub fn (c AuditConfig) validate() ! {
	if c.max_entries <= 0 || c.max_identifier_bytes <= 0 || c.max_detail_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'audit limits must be positive')
	}
	if !c.redactor.is_valid() || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'audit redactor and clock must be initialized')
	}
}

// AuditEventInput supplies the fields for appending an event to an AuditLog.
pub struct AuditEventInput {
pub:
	severity      AuditSeverity
	category      string
	actor_subject string
	tenant_id     string
	action        string
	resource      string
	outcome       DecisionEffect
	detail        string
}

// validate rejects .unset enums or empty/control-byte identifiers fail-closed.
pub fn (ev AuditEventInput) validate() ! {
	if ev.severity == .unset || ev.outcome == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'audit severity and outcome must not be unset')
	}
	if !is_safe_identifier(ev.category) || !is_safe_identifier(ev.actor_subject)
		|| !is_safe_identifier(ev.tenant_id) || !is_safe_identifier(ev.action)
		|| !is_safe_identifier(ev.resource) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid audit event identifiers')
	}
}

// AuditEntry is an owned snapshot of one hash-chained, redacted audit record.
// Call destroy() idempotently under -gc none.
pub struct AuditEntry {
pub:
	seq             u64
	timestamp       clock.Timestamp
	severity        AuditSeverity
	category        string
	actor_subject   string
	tenant_id       string
	action          string
	resource        string
	outcome         DecisionEffect
	detail          string
	detail_redacted bool
	prev_digest     inspect.Digest
	entry_digest    inspect.Digest
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut e AuditEntry) destroy() {
	if e.category.len > 0 {
		unsafe { e.category.free() }
	}
	if e.actor_subject.len > 0 {
		unsafe { e.actor_subject.free() }
	}
	if e.tenant_id.len > 0 {
		unsafe { e.tenant_id.free() }
	}
	if e.action.len > 0 {
		unsafe { e.action.free() }
	}
	if e.resource.len > 0 {
		unsafe { e.resource.free() }
	}
	if e.detail.len > 0 {
		unsafe { e.detail.free() }
	}
	e = AuditEntry{}
}

// AuditLog is a bounded, mutex-synchronized, append-only SHA-256 hash-chained audit log.
// Single owner; call destroy() idempotently under -gc none.
pub struct AuditLog {
mut:
	mtx                  &sync.Mutex = unsafe { nil }
	max_entries          int
	max_identifier_bytes int
	max_detail_bytes     int
	redactor             observe.RedactorRef
	clk                  observe.ClockRef
	entries              []AuditEntry
	head                 inspect.Digest
	initialized          bool
	closed               bool
}

// new_audit_log constructs an empty validated AuditLog.
pub fn new_audit_log(cfg AuditConfig) !AuditLog {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether l is initialized and not closed.
pub fn (l &AuditLog) is_valid() bool {
	return l.initialized && !l.closed && l.mtx != unsafe { nil }
}

// append redacts detail, chains length-prefixed SHA-256 entry_digest, and stores atomically.
pub fn (mut l AuditLog) append(ev AuditEventInput) !u64 {
	if l.closed {
		return errors.new_literal(err_closed, .closed, 'audit log is closed')
	}
	if !l.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized audit log')
	}
	ev.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// len returns the number of stored entries under lock (0 if uninitialized/closed).
pub fn (mut l AuditLog) len() int {
	if !l.is_valid() {
		return 0
	}
	l.mtx.lock()
	n := l.entries.len
	l.mtx.unlock()
	return n
}

// head_digest returns the latest entry_digest under lock (or genesis SHA-256 when empty).
pub fn (mut l AuditLog) head_digest() inspect.Digest {
	if !l.is_valid() {
		return inspect.Digest{}
	}
	l.mtx.lock()
	h := l.head
	l.mtx.unlock()
	return h
}

// entry_at returns an owned clone of the entry at idx under lock.
pub fn (mut l AuditLog) entry_at(idx int) !AuditEntry {
	if l.closed {
		return errors.new_literal(err_closed, .closed, 'audit log is closed')
	}
	if !l.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized audit log')
	}
	l.mtx.lock()
	defer {
		l.mtx.unlock()
	}
	if idx < 0 || idx >= l.entries.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'audit entry index out of bounds')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify_entries independently verifies a slice of AuditEntry records from genesis, failing with err_audit_tampered on any mismatch.
pub fn verify_entries(entries []AuditEntry) ! {
	_ = entries
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify_chain recomputes every length-prefixed hash link under lock, failing with err_audit_tampered if corrupt.
pub fn (mut l AuditLog) verify_chain() ! {
	if l.closed {
		return errors.new_literal(err_closed, .closed, 'audit log is closed')
	}
	if !l.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized audit log')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all entries and the mutex idempotently under -gc none.
pub fn (mut l AuditLog) destroy() {
	if !l.initialized {
		return
	}
	l.initialized = false
	l.closed = true
	for i := 0; i < l.entries.len; i++ {
		l.entries[i].destroy()
	}
	if l.entries.cap > 0 {
		unsafe { l.entries.free() }
	}
	l.entries = []AuditEntry{}
	if l.mtx != unsafe { nil } {
		l.mtx.destroy()
		unsafe { free(l.mtx) }
		l.mtx = unsafe { nil }
	}
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn is_safe_identifier(s string) bool {
	if s == '' {
		return false
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return observe.is_valid_utf8(s)
}

// is_canonical_path checks that path is non-empty, starts with '/', has no NUL/control/backslash/.. segments.
pub fn is_canonical_path(path string) bool {
	if path == '' || path[0] != `/` || !observe.is_valid_utf8(path) {
		return false
	}
	if path.len > 1 && path[path.len - 1] == `/` {
		return false
	}
	mut seg_start := 1
	for i := 1; i <= path.len; i++ {
		if i < path.len {
			b := path[i]
			if b < 0x20 || b == 0x7f || b == `\\` {
				return false
			}
		}
		if i == path.len || path[i] == `/` {
			seg_len := i - seg_start
			if seg_len == 0 && path.len > 1 {
				return false
			}
			if seg_len == 1 && path[seg_start] == `.` {
				return false
			}
			if seg_len == 2 && path[seg_start] == `.` && path[seg_start + 1] == `.` {
				return false
			}
			seg_start = i + 1
		}
	}
	return true
}

// path_contains reports whether canonical parent strictly contains canonical child on a path-segment boundary.
// Example: path_contains('/data', '/data/x') == true, path_contains('/data', '/data2') == false, path_contains('/', '/x') == true.
pub fn path_contains(parent string, child string) bool {
	if !is_canonical_path(parent) || !is_canonical_path(child) {
		return false
	}
	if parent == '/' {
		return true
	}
	if child.len < parent.len {
		return false
	}
	for i := 0; i < parent.len; i++ {
		if child[i] != parent[i] {
			return false
		}
	}
	return child.len == parent.len || child[parent.len] == `/`
}
