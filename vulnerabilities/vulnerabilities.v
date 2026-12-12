// Module vulnerabilities implements the V6 `security.vulnerabilities` surface:
// normalized PURL ComponentId, exact namespace/ecosystem/SemVer 2.0.0 Advisory
// matching, inspect.builds.BuildPlan scanning, structured VexStatement triage,
// explicit UnknownComponent reporting, and access-gated redacted IncidentRecord.
module vulnerabilities

import base.clock
import base.errors
import inspect.builds
import observe

// Local stable error codes for module security.vulnerabilities (121200..121299).
pub const err_invalid_config = 121201
pub const err_uninitialized = 121202
pub const err_invalid_input = 121203
pub const err_invalid_purl = 121204
pub const err_limit_exceeded = 121205
pub const err_access_denied = 121206
pub const err_out_of_bounds = 121207

// Severity classifies advisory or finding impact. Zero value .unset fails closed.
pub enum Severity {
	unset
	low
	medium
	high
	critical
}

// VexStatus classifies the exploitability triage status of an advisory against a component.
pub enum VexStatus {
	unset
	not_affected
	affected
	fixed
	under_investigation
}

// IncidentAccessLevel orders disclosure clearance for IncidentRecord timelines.
pub enum IncidentAccessLevel {
	unset
	public_summary
	responder
	security_admin
}

// ComponentId identifies a normalized software package (PURL ecosystem, namespace, name, version).
// Single owner when returned by parse_purl; call destroy() under -gc none.
pub struct ComponentId {
pub:
	ecosystem string
	namespace string
	name      string
	version   string
mut:
	owned bool
}

// validate rejects empty ecosystem, name, or version fail-closed.
pub fn (c ComponentId) validate() ! {
	if c.ecosystem.len == 0 || c.name.len == 0 || c.version.len == 0 {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'invalid component identifier')
	}
}

// parse_purl strictly parses and normalizes pkg:<ecosystem>/[<namespace>/]<name>@<version>.
pub fn parse_purl(purl string) !ComponentId {
	_ = purl
	return errors.new_literal(err_invalid_purl, .unsupported, 'not implemented')
}

// canonical_purl formats c as a caller-owned canonical PURL string.
pub fn (c ComponentId) canonical_purl() !string {
	c.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut c ComponentId) destroy() {
	if !c.owned {
		return
	}
	c.owned = false
	if c.ecosystem.len > 0 {
		unsafe { c.ecosystem.free() }
	}
	if c.namespace.len > 0 {
		unsafe { c.namespace.free() }
	}
	if c.name.len > 0 {
		unsafe { c.name.free() }
	}
	if c.version.len > 0 {
		unsafe { c.version.free() }
	}
	c = ComponentId{}
}

// Advisory represents a vulnerability record covering [affected_min, affected_max_exclusive) in SemVer 2.0.0 order.
pub struct Advisory {
pub:
	id                     string
	source                 string
	ecosystem              string
	namespace              string
	package_name           string
	affected_min           string
	affected_max_exclusive string
	severity               Severity
	published_at_unix      i64
	summary                string
}

// validate enforces non-empty identifiers, valid SemVer 2.0.0 endpoints with affected_min < affected_max_exclusive, and positive timestamp.
pub fn (a Advisory) validate() ! {
	if a.id == '' || a.source == '' || a.ecosystem == '' || a.package_name == ''
		|| a.affected_min == '' || a.affected_max_exclusive == '' || a.severity == .unset
		|| a.published_at_unix <= 0 || a.summary == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid vulnerability advisory')
	}
	cmp := compare_semver(a.affected_min, a.affected_max_exclusive) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'advisory version bounds must be valid semver')
	}
	if cmp >= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'affected_min must be strictly less than affected_max_exclusive')
	}
}

// compare_semver parses and compares two strict SemVer 2.0.0 strings (major.minor.patch[-prerelease]).
// Prerelease versions sort strictly before their corresponding release (e.g. 1.0.0-alpha < 1.0.0).
pub fn compare_semver(a string, b string) !int {
	if a == '' || b == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver string')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// VexStatement records a structured VEX exploitability triage decision with mandatory author and justification.
// Note: unsigned structured statement; cryptographic attestation belongs in security.provenance.
pub struct VexStatement {
pub:
	advisory_id    string
	component_purl string
	author         string
	status         VexStatus
	justification  string
	issued_at_unix i64
}

// validate enforces non-empty advisory_id, component_purl, author, non-unset status, justification, and timestamp.
pub fn (v VexStatement) validate() ! {
	if v.advisory_id == '' || v.component_purl == '' || v.author == '' || v.status == .unset
		|| v.justification == '' || v.issued_at_unix <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid vex statement')
	}
}

// Finding records a matched vulnerability advisory with motivated severity and effective VEX status.
pub struct Finding {
pub:
	advisory_id    string
	component_purl string
	severity       Severity
	effective_vex  VexStatus
	evidence       string
}

// UnknownComponent records a component whose version or format could not be reliably matched.
pub struct UnknownComponent {
pub:
	raw_ref string
	reason  string
}

// ScanLimits defines explicit positive bounds for VulnerabilityDb and ScanReport.
pub struct ScanLimits {
pub:
	max_components int
	max_advisories int
	max_findings   int
}

// validate rejects non-positive scan limits fail-closed.
pub fn (l ScanLimits) validate() ! {
	if l.max_components <= 0 || l.max_advisories <= 0 || l.max_findings <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'scan limits must be positive')
	}
}

// VulnerabilityDb stores bounded advisories and VEX statements for deterministic matching.
// Single owner; call destroy() idempotently under -gc none.
pub struct VulnerabilityDb {
mut:
	limits      ScanLimits
	advisories  []Advisory
	vex_list    []VexStatement
	initialized bool
}

// new_db constructs an empty validated VulnerabilityDb.
pub fn new_db(limits ScanLimits) !VulnerabilityDb {
	limits.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether db is initialized.
pub fn (db &VulnerabilityDb) is_valid() bool {
	return db.initialized
}

// add_advisory validates and inserts an Advisory atomically.
pub fn (mut db VulnerabilityDb) add_advisory(adv Advisory) ! {
	if !db.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized vulnerability db')
	}
	adv.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// add_vex validates and inserts a VexStatement atomically.
pub fn (mut db VulnerabilityDb) add_vex(stmt VexStatement) ! {
	if !db.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized vulnerability db')
	}
	stmt.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// advisory_count returns the count of registered advisories.
pub fn (db &VulnerabilityDb) advisory_count() int {
	return if db.initialized { db.advisories.len } else { 0 }
}

// destroy releases all stored advisories and VEX statements idempotently under -gc none.
pub fn (mut db VulnerabilityDb) destroy() {
	if !db.initialized {
		return
	}
	db.initialized = false
	for i := 0; i < db.advisories.len; i++ {
		if db.advisories[i].id.len > 0 {
			unsafe { db.advisories[i].id.free() }
		}
		if db.advisories[i].source.len > 0 {
			unsafe { db.advisories[i].source.free() }
		}
		if db.advisories[i].ecosystem.len > 0 {
			unsafe { db.advisories[i].ecosystem.free() }
		}
		if db.advisories[i].namespace.len > 0 {
			unsafe { db.advisories[i].namespace.free() }
		}
		if db.advisories[i].package_name.len > 0 {
			unsafe { db.advisories[i].package_name.free() }
		}
		if db.advisories[i].affected_min.len > 0 {
			unsafe { db.advisories[i].affected_min.free() }
		}
		if db.advisories[i].affected_max_exclusive.len > 0 {
			unsafe { db.advisories[i].affected_max_exclusive.free() }
		}
		if db.advisories[i].summary.len > 0 {
			unsafe { db.advisories[i].summary.free() }
		}
	}
	if db.advisories.cap > 0 {
		unsafe { db.advisories.free() }
	}
	db.advisories = []Advisory{}
	for i := 0; i < db.vex_list.len; i++ {
		if db.vex_list[i].advisory_id.len > 0 {
			unsafe { db.vex_list[i].advisory_id.free() }
		}
		if db.vex_list[i].component_purl.len > 0 {
			unsafe { db.vex_list[i].component_purl.free() }
		}
		if db.vex_list[i].author.len > 0 {
			unsafe { db.vex_list[i].author.free() }
		}
		if db.vex_list[i].justification.len > 0 {
			unsafe { db.vex_list[i].justification.free() }
		}
	}
	if db.vex_list.cap > 0 {
		unsafe { db.vex_list.free() }
	}
	db.vex_list = []VexStatement{}
}

// ScanReport holds matched Findings and explicit UnknownComponents from a vulnerability scan.
// Single owner; call destroy() idempotently under -gc none.
pub struct ScanReport {
mut:
	findings    []Finding
	unknowns    []UnknownComponent
	initialized bool
}

// scan_components matches components against db, recording unparseable versions in UnknownComponent.
pub fn scan_components(components []ComponentId, db &VulnerabilityDb, limits ScanLimits) !ScanReport {
	if !db.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized vulnerability db')
	}
	limits.validate()!
	if components.len > limits.max_components {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'component count exceeds max_components')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// scan_build_plan extracts pinned dependencies from an inspect.builds.BuildPlan and scans them against db.
pub fn scan_build_plan(plan &builds.BuildPlan, ecosystem string, db &VulnerabilityDb, limits ScanLimits) !ScanReport {
	if !plan.is_valid() || !db.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan or db')
	}
	if ecosystem == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty ecosystem')
	}
	limits.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether r is initialized.
pub fn (r &ScanReport) is_valid() bool {
	return r.initialized
}

// guarantees_zero_false_negatives always returns false; advisory databases are incomplete by nature.
pub fn (r &ScanReport) guarantees_zero_false_negatives() bool {
	return false
}

// finding_count returns the number of matched findings.
pub fn (r &ScanReport) finding_count() int {
	return if r.initialized { r.findings.len } else { 0 }
}

// finding_at returns a borrowed view of finding idx.
pub fn (r &ScanReport) finding_at(idx int) !Finding {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized scan report')
	}
	if idx < 0 || idx >= r.findings.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'finding index out of bounds')
	}
	return r.findings[idx]
}

// unknown_count returns the number of explicit UnknownComponent entries.
pub fn (r &ScanReport) unknown_count() int {
	return if r.initialized { r.unknowns.len } else { 0 }
}

// unknown_at returns a borrowed view of unknown component idx.
pub fn (r &ScanReport) unknown_at(idx int) !UnknownComponent {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized scan report')
	}
	if idx < 0 || idx >= r.unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unknown index out of bounds')
	}
	return r.unknowns[idx]
}

// destroy releases owned findings and unknown records idempotently under -gc none.
pub fn (mut r ScanReport) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for i := 0; i < r.findings.len; i++ {
		if r.findings[i].advisory_id.len > 0 {
			unsafe { r.findings[i].advisory_id.free() }
		}
		if r.findings[i].component_purl.len > 0 {
			unsafe { r.findings[i].component_purl.free() }
		}
		if r.findings[i].evidence.len > 0 {
			unsafe { r.findings[i].evidence.free() }
		}
	}
	if r.findings.cap > 0 {
		unsafe { r.findings.free() }
	}
	r.findings = []Finding{}
	for i := 0; i < r.unknowns.len; i++ {
		if r.unknowns[i].raw_ref.len > 0 {
			unsafe { r.unknowns[i].raw_ref.free() }
		}
		if r.unknowns[i].reason.len > 0 {
			unsafe { r.unknowns[i].reason.free() }
		}
	}
	if r.unknowns.cap > 0 {
		unsafe { r.unknowns.free() }
	}
	r.unknowns = []UnknownComponent{}
}

// IncidentConfig configures an access-gated, redacted IncidentRecord timeline.
pub struct IncidentConfig {
pub:
	id             string
	min_access     IncidentAccessLevel
	max_events     int
	max_note_bytes int
	redactor       observe.RedactorRef
	clock          observe.ClockRef
}

// validate rejects empty id, .unset min_access, non-positive bounds, or invalid redactor/clock.
pub fn (c IncidentConfig) validate() ! {
	if c.id.len == 0 || c.min_access == .unset || c.max_events <= 0 || c.max_note_bytes <= 0
		|| !c.redactor.is_valid() || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid incident config')
	}
}

// IncidentEvent is an owned snapshot of one redacted timeline entry. Call destroy() under -gc none.
pub struct IncidentEvent {
pub:
	seq       u64
	timestamp clock.Timestamp
	actor     string
	note      string
	redacted  bool
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut e IncidentEvent) destroy() {
	if e.actor.len > 0 {
		unsafe { e.actor.free() }
	}
	if e.note.len > 0 {
		unsafe { e.note.free() }
	}
	e = IncidentEvent{}
}

// IncidentRecord manages a bounded, access-gated, redacted vulnerability disclosure timeline.
// Single owner; call destroy() idempotently under -gc none.
pub struct IncidentRecord {
mut:
	cfg         IncidentConfig
	id_str      string
	events      []IncidentEvent
	initialized bool
}

// new_incident constructs an empty validated IncidentRecord.
pub fn new_incident(cfg IncidentConfig) !IncidentRecord {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// append_event checks caller access level, redacts note via observe.RedactorRef, and appends atomically.
pub fn (mut r IncidentRecord) append_event(level IncidentAccessLevel, actor string, note string) ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized incident record')
	}
	_ = level
	_ = actor
	_ = note
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// event_count returns the timeline length when level meets min_access, else err_access_denied.
pub fn (r &IncidentRecord) event_count(level IncidentAccessLevel) !int {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized incident record')
	}
	if level == .unset || int(level) < int(r.cfg.min_access) {
		return errors.new_literal(err_access_denied, .conflict, 'insufficient incident access level')
	}
	return r.events.len
}

// event_at returns an owned clone of timeline entry idx when level meets min_access.
pub fn (r &IncidentRecord) event_at(level IncidentAccessLevel, idx int) !IncidentEvent {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized incident record')
	}
	if level == .unset || int(level) < int(r.cfg.min_access) {
		return errors.new_literal(err_access_denied, .conflict, 'insufficient incident access level')
	}
	if idx < 0 || idx >= r.events.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'incident event index out of bounds')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all timeline events idempotently under -gc none.
pub fn (mut r IncidentRecord) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.id_str.len > 0 {
		unsafe { r.id_str.free() }
	}
	r.id_str = ''
	for i := 0; i < r.events.len; i++ {
		r.events[i].destroy()
	}
	if r.events.cap > 0 {
		unsafe { r.events.free() }
	}
	r.events = []IncidentEvent{}
}
