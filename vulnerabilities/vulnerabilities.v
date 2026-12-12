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
	if c.ecosystem == '' || c.name == '' || c.version == '' {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'invalid component identifier')
	}
}

fn clone_str(s string) string {
	return s.clone()
}

fn alloc_substr(s string, start int, end int, lower bool) string {
	n := end - start
	if n <= 0 {
		return ''
	}
	unsafe {
		mut buf := malloc_noscan(n + 1)
		for i := 0; i < n; i++ {
			mut b := s[start + i]
			if lower && b >= `A` && b <= `Z` {
				b = b + 32
			}
			buf[i] = b
		}
		buf[n] = 0
		return tos(buf, n)
	}
}

fn has_bad_purl_chars(s string) bool {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b <= 0x20 || b == 0x7f || b == `?` || b == `#` {
			return true
		}
	}
	return false
}

// parse_purl strictly parses and normalizes pkg:<ecosystem>/[<namespace>/]<name>@<version>.
pub fn parse_purl(purl string) !ComponentId {
	if purl.len < 8 || !purl.starts_with('pkg:') || has_bad_purl_chars(purl) {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'invalid purl prefix or characters')
	}
	mut at_idx := -1
	for i := purl.len - 1; i >= 4; i-- {
		if purl[i] == `@` {
			at_idx = i
			break
		}
	}
	if at_idx <= 4 || at_idx >= purl.len - 1 {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'missing or empty purl version')
	}
	for i := at_idx + 1; i < purl.len; i++ {
		if purl[i] == `/` || purl[i] == `@` {
			return errors.new_literal(err_invalid_purl, .invalid_input, 'invalid character in purl version')
		}
	}
	mut first_slash := -1
	mut last_slash := -1
	for i := 4; i < at_idx; i++ {
		if purl[i] == `/` {
			if first_slash < 0 {
				first_slash = i
			} else if i == last_slash + 1 {
				return errors.new_literal(err_invalid_purl, .invalid_input, 'empty path segment in purl')
			}
			last_slash = i
		}
	}
	if first_slash < 0 {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'missing ecosystem/name separator in purl')
	}
	if first_slash == 4 {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'empty ecosystem in purl')
	}
	mut ns_start := 0
	mut ns_end := 0
	mut name_start := first_slash + 1
	if last_slash > first_slash {
		ns_start = first_slash + 1
		ns_end = last_slash
		name_start = last_slash + 1
	}
	if name_start >= at_idx {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'empty package name in purl')
	}
	eco := alloc_substr(purl, 4, first_slash, true)
	ns := alloc_substr(purl, ns_start, ns_end, true)
	pkg := alloc_substr(purl, name_start, at_idx, false)
	ver := alloc_substr(purl, at_idx + 1, purl.len, false)
	return ComponentId{
		ecosystem: eco
		namespace: ns
		name:      pkg
		version:   ver
		owned:     true
	}
}

// canonical_purl formats c as a caller-owned canonical PURL string.
pub fn (c ComponentId) canonical_purl() !string {
	c.validate()!
	if has_bad_purl_chars(c.ecosystem) || has_bad_purl_chars(c.namespace)
		|| has_bad_purl_chars(c.name) || has_bad_purl_chars(c.version) {
		return errors.new_literal(err_invalid_purl, .invalid_input, 'invalid characters in component id')
	}
	ns_len := if c.namespace == '' { 0 } else { c.namespace.len + 1 }
	total := 4 + c.ecosystem.len + 1 + ns_len + c.name.len + 1 + c.version.len
	unsafe {
		mut buf := malloc_noscan(total + 1)
		mut pos := 0
		buf[pos] = `p`
		buf[pos + 1] = `k`
		buf[pos + 2] = `g`
		buf[pos + 3] = `:`
		pos += 4
		for i := 0; i < c.ecosystem.len; i++ {
			mut b := c.ecosystem[i]
			if b >= `A` && b <= `Z` {
				b = b + 32
			}
			buf[pos] = b
			pos++
		}
		buf[pos] = `/`
		pos++
		if c.namespace != '' {
			for i := 0; i < c.namespace.len; i++ {
				mut b := c.namespace[i]
				if b >= `A` && b <= `Z` {
					b = b + 32
				}
				buf[pos] = b
				pos++
			}
			buf[pos] = `/`
			pos++
		}
		for i := 0; i < c.name.len; i++ {
			buf[pos] = c.name[i]
			pos++
		}
		buf[pos] = `@`
		pos++
		for i := 0; i < c.version.len; i++ {
			buf[pos] = c.version[i]
			pos++
		}
		buf[total] = 0
		return tos(buf, total)
	}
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

struct SemverSlice {
	major     u64
	minor     u64
	patch     u64
	pre_start int
	pre_end   int
}

fn is_ascii_digit(b u8) bool {
	return b >= `0` && b <= `9`
}

fn is_ident_char(b u8) bool {
	return is_ascii_digit(b) || (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || b == `-`
}

fn parse_core_u64(s string, start int, end int) !u64 {
	if start >= end {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver numeric component')
	}
	if end - start > 1 && s[start] == `0` {
		return errors.new_literal(err_invalid_input, .invalid_input, 'leading zero in semver numeric component')
	}
	mut val := u64(0)
	for i := start; i < end; i++ {
		b := s[i]
		if !is_ascii_digit(b) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'non-digit in semver numeric component')
		}
		d := u64(b - `0`)
		if val > (max_u64 - d) / u64(10) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'semver numeric overflow')
		}
		val = val * u64(10) + d
	}
	return val
}

fn validate_ident_list(s string, start int, end int, check_numeric_leading_zero bool) ! {
	if start >= end {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver metadata')
	}
	mut seg_start := start
	for i := start; i <= end; i++ {
		if i == end || s[i] == `.` {
			if seg_start == i {
				return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver identifier')
			}
			mut all_digits := true
			for j := seg_start; j < i; j++ {
				b := s[j]
				if !is_ident_char(b) {
					return errors.new_literal(err_invalid_input, .invalid_input, 'invalid character in semver identifier')
				}
				if !is_ascii_digit(b) {
					all_digits = false
				}
			}
			if check_numeric_leading_zero && all_digits && (i - seg_start) > 1 && s[seg_start] == `0` {
				return errors.new_literal(err_invalid_input, .invalid_input, 'leading zero in numeric prerelease identifier')
			}
			seg_start = i + 1
		}
	}
}

fn parse_semver_slice(s string) !SemverSlice {
	if s == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver string')
	}
	mut core_end := s.len
	mut plus_idx := -1
	for i := 0; i < s.len; i++ {
		if s[i] == `+` {
			plus_idx = i
			core_end = i
			break
		}
	}
	if plus_idx >= 0 {
		validate_ident_list(s, plus_idx + 1, s.len, false)!
	}
	mut dash_idx := -1
	for i := 0; i < core_end; i++ {
		if s[i] == `-` {
			dash_idx = i
			break
		}
	}
	mut pre_start := 0
	mut pre_end := 0
	if dash_idx >= 0 {
		pre_start = dash_idx + 1
		pre_end = core_end
		validate_ident_list(s, pre_start, pre_end, true)!
		core_end = dash_idx
	}
	mut dot1 := -1
	mut dot2 := -1
	for i := 0; i < core_end; i++ {
		if s[i] == `.` {
			if dot1 < 0 {
				dot1 = i
			} else if dot2 < 0 {
				dot2 = i
			} else {
				return errors.new_literal(err_invalid_input, .invalid_input, 'too many dots in semver core')
			}
		}
	}
	if dot1 < 0 || dot2 < 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'semver requires major.minor.patch')
	}
	major := parse_core_u64(s, 0, dot1)!
	minor := parse_core_u64(s, dot1 + 1, dot2)!
	patch := parse_core_u64(s, dot2 + 1, core_end)!
	return SemverSlice{
		major:     major
		minor:     minor
		patch:     patch
		pre_start: pre_start
		pre_end:   pre_end
	}
}

fn next_dot_seg(s string, pos int, end int) int {
	for i := pos; i < end; i++ {
		if s[i] == `.` {
			return i
		}
	}
	return end
}

fn seg_all_digits(s string, start int, end int) bool {
	for i := start; i < end; i++ {
		if !is_ascii_digit(s[i]) {
			return false
		}
	}
	return true
}

fn compare_prerelease(a string, a_start int, a_end int, b string, b_start int, b_end int) int {
	mut pa := a_start
	mut pb := b_start
	for pa < a_end && pb < b_end {
		ea := next_dot_seg(a, pa, a_end)
		eb := next_dot_seg(b, pb, b_end)
		a_num := seg_all_digits(a, pa, ea)
		b_num := seg_all_digits(b, pb, eb)
		if a_num && b_num {
			la := ea - pa
			lb := eb - pb
			if la != lb {
				return if la < lb { -1 } else { 1 }
			}
			for i := 0; i < la; i++ {
				if a[pa + i] != b[pb + i] {
					return if a[pa + i] < b[pb + i] { -1 } else { 1 }
				}
			}
		} else if a_num != b_num {
			return if a_num { -1 } else { 1 }
		} else {
			la := ea - pa
			lb := eb - pb
			min_l := if la < lb { la } else { lb }
			for i := 0; i < min_l; i++ {
				if a[pa + i] != b[pb + i] {
					return if a[pa + i] < b[pb + i] { -1 } else { 1 }
				}
			}
			if la != lb {
				return if la < lb { -1 } else { 1 }
			}
		}
		pa = ea + 1
		pb = eb + 1
	}
	a_more := pa <= a_end
	b_more := pb <= b_end
	if a_more == b_more {
		return 0
	}
	return if !a_more { -1 } else { 1 }
}

// compare_semver parses and compares two strict SemVer 2.0.0 strings (major.minor.patch[-prerelease]).
// Prerelease versions sort strictly before their corresponding release (e.g. 1.0.0-alpha < 1.0.0).
pub fn compare_semver(a string, b string) !int {
	if a == '' || b == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty semver string')
	}
	sa := parse_semver_slice(a)!
	sb := parse_semver_slice(b)!
	if sa.major != sb.major {
		return if sa.major < sb.major { -1 } else { 1 }
	}
	if sa.minor != sb.minor {
		return if sa.minor < sb.minor { -1 } else { 1 }
	}
	if sa.patch != sb.patch {
		return if sa.patch < sb.patch { -1 } else { 1 }
	}
	a_pre := sa.pre_end > sa.pre_start
	b_pre := sb.pre_end > sb.pre_start
	if !a_pre && !b_pre {
		return 0
	}
	if a_pre && !b_pre {
		return -1
	}
	if !a_pre && b_pre {
		return 1
	}
	return compare_prerelease(a, sa.pre_start, sa.pre_end, b, sb.pre_start, sb.pre_end)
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
	init_cap := if limits.max_advisories < 64 { limits.max_advisories } else { 64 }
	mut advs := []Advisory{cap: init_cap}
	unsafe { advs.flags.set(.noslices) }
	mut vexs := []VexStatement{cap: init_cap}
	unsafe { vexs.flags.set(.noslices) }
	return VulnerabilityDb{
		limits:      limits
		advisories:  advs
		vex_list:    vexs
		initialized: true
	}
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
	if db.advisories.len >= db.limits.max_advisories {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'advisory limit exceeded')
	}
	db.advisories << Advisory{
		id:                     clone_str(adv.id)
		source:                 clone_str(adv.source)
		ecosystem:              alloc_substr(adv.ecosystem, 0, adv.ecosystem.len, true)
		namespace:              alloc_substr(adv.namespace, 0, adv.namespace.len, true)
		package_name:           clone_str(adv.package_name)
		affected_min:           clone_str(adv.affected_min)
		affected_max_exclusive: clone_str(adv.affected_max_exclusive)
		severity:               adv.severity
		published_at_unix:      adv.published_at_unix
		summary:                clone_str(adv.summary)
	}
}

// add_vex validates and inserts a VexStatement atomically.
pub fn (mut db VulnerabilityDb) add_vex(stmt VexStatement) ! {
	if !db.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized vulnerability db')
	}
	stmt.validate()!
	if db.vex_list.len >= db.limits.max_advisories {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'vex statement limit exceeded')
	}
	db.vex_list << VexStatement{
		advisory_id:    clone_str(stmt.advisory_id)
		component_purl: clone_str(stmt.component_purl)
		author:         clone_str(stmt.author)
		status:         stmt.status
		justification:  clone_str(stmt.justification)
		issued_at_unix: stmt.issued_at_unix
	}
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

fn build_raw_ref(c ComponentId) string {
	if p := c.canonical_purl() {
		return p
	} else {
		errors.destroy_error(err)
	}
	if c.name != '' {
		return clone_str(c.name)
	}
	return clone_str('unknown-component')
}

fn free_scan_buffers(mut findings []Finding, mut unknowns []UnknownComponent) {
	for i := 0; i < findings.len; i++ {
		if findings[i].advisory_id.len > 0 {
			unsafe { findings[i].advisory_id.free() }
		}
		if findings[i].component_purl.len > 0 {
			unsafe { findings[i].component_purl.free() }
		}
		if findings[i].evidence.len > 0 {
			unsafe { findings[i].evidence.free() }
		}
	}
	if findings.cap > 0 {
		unsafe { findings.free() }
	}
	for i := 0; i < unknowns.len; i++ {
		if unknowns[i].raw_ref.len > 0 {
			unsafe { unknowns[i].raw_ref.free() }
		}
		if unknowns[i].reason.len > 0 {
			unsafe { unknowns[i].reason.free() }
		}
	}
	if unknowns.cap > 0 {
		unsafe { unknowns.free() }
	}
}

fn vex_conservative_rank(s VexStatus) int {
	return match s {
		.affected { 4 }
		.under_investigation { 3 }
		.fixed { 2 }
		.not_affected { 1 }
		.unset { 0 }
	}
}

fn effective_vex_status(db &VulnerabilityDb, adv_id string, comp_purl string) VexStatus {
	mut eff := VexStatus.affected
	mut found := false
	mut best_ts := i64(0)
	for v in db.vex_list {
		if v.advisory_id == adv_id && v.component_purl == comp_purl {
			if !found || v.issued_at_unix > best_ts
				|| (v.issued_at_unix == best_ts && vex_conservative_rank(v.status) > vex_conservative_rank(eff)) {
				found = true
				best_ts = v.issued_at_unix
				eff = v.status
			}
		}
	}
	return eff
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
	mut findings := []Finding{cap: 16}
	unsafe { findings.flags.set(.noslices) }
	mut unknowns := []UnknownComponent{cap: 16}
	unsafe { unknowns.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for i := 0; i < findings.len; i++ {
				if findings[i].advisory_id.len > 0 {
					unsafe { findings[i].advisory_id.free() }
				}
				if findings[i].component_purl.len > 0 {
					unsafe { findings[i].component_purl.free() }
				}
				if findings[i].evidence.len > 0 {
					unsafe { findings[i].evidence.free() }
				}
			}
			if findings.cap > 0 {
				unsafe { findings.free() }
			}
			for i := 0; i < unknowns.len; i++ {
				if unknowns[i].raw_ref.len > 0 {
					unsafe { unknowns[i].raw_ref.free() }
				}
				if unknowns[i].reason.len > 0 {
					unsafe { unknowns[i].reason.free() }
				}
			}
			if unknowns.cap > 0 {
				unsafe { unknowns.free() }
			}
		}
	}
	for comp in components {
		if comp.ecosystem == '' || comp.name == '' || comp.version == '' {
			unknowns << UnknownComponent{
				raw_ref: build_raw_ref(comp)
				reason:  clone_str('incomplete component identifier')
			}
			continue
		}
		_ = compare_semver(comp.version, comp.version) or {
			errors.destroy_error(err)
			unknowns << UnknownComponent{
				raw_ref: build_raw_ref(comp)
				reason:  clone_str('unparseable component semver version')
			}
			continue
		}
		comp_purl := comp.canonical_purl() or {
			errors.destroy_error(err)
			unknowns << UnknownComponent{
				raw_ref: build_raw_ref(comp)
				reason:  clone_str('invalid component purl')
			}
			continue
		}
		comp_eco := alloc_substr(comp.ecosystem, 0, comp.ecosystem.len, true)
		comp_ns := alloc_substr(comp.namespace, 0, comp.namespace.len, true)
		for adv in db.advisories {
			if adv.ecosystem != comp_eco || adv.namespace != comp_ns || adv.package_name != comp.name {
				continue
			}
			cmp_min := compare_semver(comp.version, adv.affected_min)!
			cmp_max := compare_semver(comp.version, adv.affected_max_exclusive)!
			if cmp_min >= 0 && cmp_max < 0 {
				if findings.len >= limits.max_findings {
					if comp_purl.len > 0 {
						unsafe { comp_purl.free() }
					}
					if comp_eco.len > 0 {
						unsafe { comp_eco.free() }
					}
					if comp_ns.len > 0 {
						unsafe { comp_ns.free() }
					}
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'finding count exceeds max_findings')
				}
				findings << Finding{
					advisory_id:    clone_str(adv.id)
					component_purl: clone_str(comp_purl)
					severity:       adv.severity
					effective_vex:  effective_vex_status(db, adv.id, comp_purl)
					evidence:       clone_str(adv.summary)
				}
			}
		}
		if comp_purl.len > 0 {
			unsafe { comp_purl.free() }
		}
		if comp_eco.len > 0 {
			unsafe { comp_eco.free() }
		}
		if comp_ns.len > 0 {
			unsafe { comp_ns.free() }
		}
	}
	ok = true
	return ScanReport{
		findings:    findings
		unknowns:    unknowns
		initialized: true
	}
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
	n_deps := plan.dep_count()
	if n_deps > limits.max_components {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'build plan dependency count exceeds max_components')
	}
	mut comps := []ComponentId{cap: n_deps}
	unsafe { comps.flags.set(.noslices) }
	defer {
		for i := 0; i < comps.len; i++ {
			comps[i].destroy()
		}
		if comps.cap > 0 {
			unsafe { comps.free() }
		}
	}
	for i := 0; i < n_deps; i++ {
		dep := plan.dep_at(i)!
		mut slash := -1
		for j := dep.name.len - 1; j >= 0; j-- {
			if dep.name[j] == `/` {
				slash = j
				break
			}
		}
		ns := if slash > 0 { alloc_substr(dep.name, 0, slash, true) } else { '' }
		pkg := if slash > 0 {
			alloc_substr(dep.name, slash + 1, dep.name.len, false)
		} else {
			clone_str(dep.name)
		}
		comps << ComponentId{
			ecosystem: alloc_substr(ecosystem, 0, ecosystem.len, true)
			namespace: ns
			name:      pkg
			version:   clone_str(dep.version)
			owned:     true
		}
	}
	return scan_components(comps, db, limits)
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
	if c.id == '' || c.min_access == .unset || c.max_events <= 0 || c.max_note_bytes <= 0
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
	init_cap := if cfg.max_events < 64 { cfg.max_events } else { 64 }
	mut evs := []IncidentEvent{cap: init_cap}
	unsafe { evs.flags.set(.noslices) }
	return IncidentRecord{
		cfg:         cfg
		id_str:      clone_str(cfg.id)
		events:      evs
		initialized: true
	}
}

// append_event checks caller access level, redacts note via observe.RedactorRef, and appends atomically.
pub fn (mut r IncidentRecord) append_event(level IncidentAccessLevel, actor string, note string) ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized incident record')
	}
	if level == .unset || int(level) < int(r.cfg.min_access) {
		return errors.new_literal(err_access_denied, .conflict, 'insufficient incident access level')
	}
	if actor == '' || note == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'actor and note must be non-empty')
	}
	if r.events.len >= r.cfg.max_events {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'incident event limit exceeded')
	}
	sanitized, was_redacted := r.cfg.redactor.sanitize_text(note, r.cfg.max_note_bytes,
		.truncate)!
	ts := r.cfg.clock.now_wall() or {
		if sanitized.len > 0 {
			unsafe { sanitized.free() }
		}
		return err
	}
	r.events << IncidentEvent{
		seq:       u64(r.events.len + 1)
		timestamp: ts
		actor:     clone_str(actor)
		note:      sanitized
		redacted:  was_redacted
	}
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
	ev := r.events[idx]
	return IncidentEvent{
		seq:       ev.seq
		timestamp: ev.timestamp
		actor:     clone_str(ev.actor)
		note:      clone_str(ev.note)
		redacted:  ev.redacted
	}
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
