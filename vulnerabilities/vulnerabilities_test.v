module vulnerabilities

import base.clock
import base.errors
import inspect
import inspect.builds
import observe

fn make_test_clock() !(clock.ManualClock, observe.ClockRef) {
	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	return mc, clk
}

fn make_test_redactor() !(observe.Redactor, observe.RedactorRef) {
	keys := ['token', 'secret', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	rref := red.ref() or {
		red.destroy()
		return err
	}
	return red, rref
}

fn test_parse_purl_and_canonical_roundtrip() ! {
	mut c1 := parse_purl('pkg:VLang/RadoXV/security@0.1.0')!
	defer {
		c1.destroy()
	}
	assert c1.ecosystem == 'vlang'
	assert c1.namespace == 'radoxv'
	assert c1.name == 'security'
	assert c1.version == '0.1.0'
	p1 := c1.canonical_purl()!
	defer {
		unsafe { p1.free() }
	}
	assert p1 == 'pkg:vlang/radoxv/security@0.1.0'

	mut c2 := parse_purl('pkg:Cargo/serde@1.0.210')!
	defer {
		c2.destroy()
	}
	assert c2.ecosystem == 'cargo'

	// Multi-segment PURL namespace (e.g. Go modules) round-trips cleanly.
	mut c3 := parse_purl('pkg:golang/github.com/radoxv/security@0.1.0')!
	defer {
		c3.destroy()
	}
	assert c3.ecosystem == 'golang'
	assert c3.namespace == 'github.com/radoxv'
	assert c3.name == 'security'
	p3 := c3.canonical_purl()!
	defer {
		unsafe { p3.free() }
	}
	assert p3 == 'pkg:golang/github.com/radoxv/security@0.1.0'
	assert c2.namespace == ''
	assert c2.name == 'serde'
	assert c2.version == '1.0.210'
	p2 := c2.canonical_purl()!
	defer {
		unsafe { p2.free() }
	}
	assert p2 == 'pkg:cargo/serde@1.0.210'
	c2.destroy()
	c2.destroy()
}

fn test_parse_purl_rejects_invalid_inputs() ! {
	bad_purls := [
		'',
		'not-a-purl',
		'pkg:',
		'pkg:vlang',
		'pkg:/name@1.0.0',
		'pkg:vlang/@1.0.0',
		'pkg:vlang//name@1.0.0',
		'pkg:vlang/ns/name@',
		'pkg:vlang/ns/name',
		'pkg:vlang/a//c@1.0.0',
		'pkg:vlang/name@1.0.0/extra',
		'pkg:vlang/na me@1.0.0',
		'pkg:vlang/name@1.0.0\n',
		'pkg:vlang/name@1.0.0?q=1',
		'pkg:vlang/name@1.0.0#sub',
	]
	defer {
		unsafe { (&array(&bad_purls)).free() }
	}
	for bp in bad_purls {
		if mut c := parse_purl(bp) {
			c.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_purl
			assert errors.category_of(err) == .invalid_input
			errors.destroy_error(err)
		}
	}
}

fn test_compare_semver_boundaries_and_errors() ! {
	assert compare_semver('1.0.0-alpha.1', '1.0.0')! == -1
	assert compare_semver('1.0.0', '1.0.0-alpha.1')! == 1
	assert compare_semver('1.0.0+build.1', '1.0.0+build.2')! == 0
	assert compare_semver('1.0.0-alpha', '1.0.0-alpha.1')! == -1
	assert compare_semver('1.0.0-1', '1.0.0-alpha')! == -1
	assert compare_semver('1.0.0-beta.2', '1.0.0-beta.11')! == -1
	assert compare_semver('2.1.0', '2.0.99')! == 1

	bad_vers := [
		'',
		'1',
		'1.0',
		'1.0.0.0',
		'01.0.0',
		'1.02.0',
		'1.0.0-01',
		'1.0.0-',
		'1.0.0+',
		'1.0.0-alpha..1',
		'1.0.0-alpha$1',
	]
	defer {
		unsafe { (&array(&bad_vers)).free() }
	}
	for bv in bad_vers {
		if _ := compare_semver(bv, '1.0.0') {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}
}

fn test_db_limits_atomicity_and_validation() ! {
	if mut bad := new_db(ScanLimits{ max_components: 0, max_advisories: 1, max_findings: 1 }) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut db := new_db(ScanLimits{
		max_components: 4
		max_advisories: 1
		max_findings:   4
	})!
	defer {
		db.destroy()
	}
	assert db.is_valid()

	// Reversed range fails closed atomically.
	if _ := db.add_advisory(Advisory{
		id:                     'CVE-2026-0001'
		source:                 'advisory-db'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'security'
		affected_min:           '1.2.0'
		affected_max_exclusive: '1.1.0'
		severity:               .high
		published_at_unix:      1_700_000_000
		summary:                'reversed range'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert db.advisory_count() == 0

	// Valid advisory succeeds.
	db.add_advisory(Advisory{
		id:                     'CVE-2026-0002'
		source:                 'advisory-db'
		ecosystem:              'VLang'
		namespace:              'RadoXV'
		package_name:           'security'
		affected_min:           '0.1.0'
		affected_max_exclusive: '0.2.0'
		severity:               .critical
		published_at_unix:      1_700_000_000
		summary:                'critical issue'
	})!
	assert db.advisory_count() == 1

	// Capacity limit fails closed atomically.
	if _ := db.add_advisory(Advisory{
		id:                     'CVE-2026-0003'
		source:                 'advisory-db'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'security'
		affected_min:           '0.2.0'
		affected_max_exclusive: '0.3.0'
		severity:               .low
		published_at_unix:      1_700_000_000
		summary:                'second advisory'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert db.advisory_count() == 1

	// VEX without justification fails closed.
	if _ := db.add_vex(VexStatement{
		advisory_id:    'CVE-2026-0002'
		component_purl: 'pkg:vlang/radoxv/security@0.1.0'
		author:         'sec-team'
		status:         .not_affected
		justification:  ''
		issued_at_unix: 1_700_000_000
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_scan_components_exact_vex_and_unknowns() ! {
	limits := ScanLimits{
		max_components: 8
		max_advisories: 8
		max_findings:   8
	}
	mut db := new_db(limits)!
	defer {
		db.destroy()
	}
	db.add_advisory(Advisory{
		id:                     'CVE-2026-1000'
		source:                 'osv'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'security'
		affected_min:           '0.1.0'
		affected_max_exclusive: '0.2.0'
		severity:               .high
		published_at_unix:      1_700_000_000
		summary:                'vuln in 0.1.x'
	})!
	db.add_vex(VexStatement{
		advisory_id:    'CVE-2026-1000'
		component_purl: 'pkg:vlang/radoxv/security@0.1.0'
		author:         'triage@radoxv'
		status:         .not_affected
		justification:  'vulnerable code path unreachable'
		issued_at_unix: 1_700_000_200
	})!
	// Older VEX inserted AFTER newer VEX must NOT override the newer statement.
	db.add_vex(VexStatement{
		advisory_id:    'CVE-2026-1000'
		component_purl: 'pkg:vlang/radoxv/security@0.1.0'
		author:         'stale-feed'
		status:         .affected
		justification:  'initial triage'
		issued_at_unix: 1_700_000_050
	})!

	mut c_vuln := parse_purl('pkg:vlang/radoxv/security@0.1.0')!
	defer {
		c_vuln.destroy()
	}
	mut c_fixed := parse_purl('pkg:vlang/radoxv/security@0.2.0')!
	defer {
		c_fixed.destroy()
	}
	mut c_unknown := parse_purl('pkg:vlang/radoxv/security@latest')!
	defer {
		c_unknown.destroy()
	}

	mut comps := []ComponentId{cap: 3}
	unsafe { comps.flags.set(.noslices) }
	defer {
		unsafe { comps.free() }
	}
	comps << c_vuln
	comps << c_fixed
	comps << c_unknown

	mut rep := scan_components(comps, &db, limits)!
	defer {
		rep.destroy()
	}
	assert rep.is_valid()
	assert !rep.guarantees_zero_false_negatives()
	assert rep.finding_count() == 1
	assert rep.unknown_count() == 1
	f0 := rep.finding_at(0)!
	assert f0.advisory_id == 'CVE-2026-1000'
	assert f0.effective_vex == .not_affected
	u0 := rep.unknown_at(0)!
	assert u0.raw_ref == 'pkg:vlang/radoxv/security@latest'

	if _ := rep.finding_at(1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
}

fn test_scan_build_plan_integration() ! {
	limits := ScanLimits{
		max_components: 8
		max_advisories: 8
		max_findings:   8
	}
	mut db := new_db(limits)!
	defer {
		db.destroy()
	}
	db.add_advisory(Advisory{
		id:                     'CVE-2026-2000'
		source:                 'osv'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'codec'
		affected_min:           '0.1.0'
		affected_max_exclusive: '0.2.0'
		severity:               .medium
		published_at_unix:      1_700_000_000
		summary:                'codec issue'
	})!

	codec_src := 'codec-src'.bytes()
	defer {
		unsafe { codec_src.free() }
	}
	dep_dig := inspect.sha256_bytes(codec_src)
	deps := [
		builds.DepLock{
			name:           'radoxv/codec'
			repo_url:       'https://github.com/radoxv/codec'
			version:        '0.1.5'
			commit_sha:     '0123456789abcdef0123456789abcdef01234567'
			content_digest: dep_dig
		},
	]
	defer {
		unsafe { (&array(&deps)).free() }
	}
	mut plan := builds.plan_build(builds.BuildSpec{
		name:      'security'
		version:   '0.1.0'
		toolchain: inspect.ToolchainPin{
			v_version:   '0.5.3'
			v_commit:    'c53fad0000000000000000000000000000000001'
			c_compiler:  'gcc'
			target_os:   'linux'
			target_arch: 'x86_64'
		}
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		deps:      deps
	}, builds.BuildLimits{
		max_deps:           8
		max_c_deps:         4
		max_inputs:         8
		max_flags:          8
		max_cache_entries:  8
		max_artifact_bytes: 1048576
	})!
	defer {
		plan.destroy()
	}

	mut rep := scan_build_plan(&plan, 'vlang', &db, limits)!
	defer {
		rep.destroy()
	}
	assert rep.finding_count() == 1
	assert rep.unknown_count() == 0
	f0 := rep.finding_at(0)!
	assert f0.advisory_id == 'CVE-2026-2000'
	assert f0.component_purl == 'pkg:vlang/radoxv/codec@0.1.5'
	assert f0.effective_vex == .affected
}

fn test_incident_record_access_gate_and_redaction() ! {
	mut mc, clk := make_test_clock()!
	defer {
		mc.destroy()
	}
	mut red, rref := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut inc := new_incident(IncidentConfig{
		id:             'INC-2026-01'
		min_access:     .responder
		max_events:     2
		max_note_bytes: 128
		redactor:       rref
		clock:          clk
	})!
	defer {
		inc.destroy()
	}

	if _ := inc.append_event(.public_summary, 'alice', 'low access') {
		assert false
	} else {
		assert errors.code_of(err) == err_access_denied
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}

	inc.append_event(.responder, 'bob', 'secret=leak-123')!
	inc.append_event(.security_admin, 'carol', 'patched and verified')!

	if _ := inc.append_event(.responder, 'bob', 'third event') {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	if _ := inc.event_count(.public_summary) {
		assert false
	} else {
		assert errors.code_of(err) == err_access_denied
		errors.destroy_error(err)
	}

	assert inc.event_count(.responder)! == 2
	mut ev0 := inc.event_at(.responder, 0)!
	defer {
		ev0.destroy()
	}
	assert ev0.note == '[REDACTED]'
	assert ev0.redacted
	assert ev0.actor == 'bob'
}
