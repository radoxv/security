module main

import base.clock
import base.errors
import drift_v
import observe
import security.vulnerabilities
import x.json2

fn make_vuln_drift_clock() !(clock.ManualClock, observe.ClockRef) {
	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	return mc, clk
}

fn make_vuln_drift_redactor() !(observe.Redactor, observe.RedactorRef) {
	keys := ['secret', 'token']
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

fn vex_status_str(s vulnerabilities.VexStatus) string {
	return match s {
		.unset { 'unset' }
		.not_affected { 'not_affected' }
		.affected { 'affected' }
		.fixed { 'fixed' }
		.under_investigation { 'under_investigation' }
	}
}

fn run_vuln_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	observed_writes := []string{}

	match op {
		'vuln_purl_roundtrip' {
			arg := ctx.when_str(case_id, 'text_arg')!
			mut cid := vulnerabilities.parse_purl(arg)!
			defer {
				cid.destroy()
			}
			text_out = cid.canonical_purl()!
		}
		'vuln_purl_invalid' {
			arg := ctx.when_str(case_id, 'text_arg')!
			if mut cid := vulnerabilities.parse_purl(arg) {
				cid.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'vuln_scan_exact_and_vex' {
			limits := vulnerabilities.ScanLimits{
				max_components: 8
				max_advisories: 8
				max_findings:   8
			}
			mut db := vulnerabilities.new_db(limits)!
			defer {
				db.destroy()
			}
			db.add_advisory(vulnerabilities.Advisory{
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
			db.add_vex(vulnerabilities.VexStatement{
				advisory_id:    'CVE-2026-1000'
				component_purl: 'pkg:vlang/radoxv/security@0.1.0'
				author:         'triage@radoxv'
				status:         .not_affected
				justification:  'unreachable code path'
				issued_at_unix: 1_700_000_100
			})!
			mut c1 := vulnerabilities.parse_purl('pkg:vlang/radoxv/security@0.1.0')!
			defer {
				c1.destroy()
			}
			mut c2 := vulnerabilities.parse_purl('pkg:vlang/radoxv/security@rolling')!
			defer {
				c2.destroy()
			}
			mut comps := []vulnerabilities.ComponentId{cap: 2}
			unsafe { comps.flags.set(.noslices) }
			defer {
				unsafe { comps.free() }
			}
			comps << c1
			comps << c2
			mut rep := vulnerabilities.scan_components(comps, &db, limits)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.finding_count())
			int_sec = i64(rep.unknown_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				status = vex_status_str(f0.effective_vex)
			}
			bool_out = rep.guarantees_zero_false_negatives()
		}
		'vuln_scan_fixed_boundary' {
			limits := vulnerabilities.ScanLimits{
				max_components: 8
				max_advisories: 8
				max_findings:   8
			}
			mut db := vulnerabilities.new_db(limits)!
			defer {
				db.destroy()
			}
			db.add_advisory(vulnerabilities.Advisory{
				id:                     'CVE-2026-1001'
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
			mut c_fixed := vulnerabilities.parse_purl('pkg:vlang/radoxv/security@0.2.0')!
			defer {
				c_fixed.destroy()
			}
			mut comps := []vulnerabilities.ComponentId{cap: 1}
			unsafe { comps.flags.set(.noslices) }
			defer {
				unsafe { comps.free() }
			}
			comps << c_fixed
			mut rep := vulnerabilities.scan_components(comps, &db, limits)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.finding_count())
		}
		'vuln_vex_missing_justification' {
			limits := vulnerabilities.ScanLimits{
				max_components: 4
				max_advisories: 4
				max_findings:   4
			}
			mut db := vulnerabilities.new_db(limits)!
			defer {
				db.destroy()
			}
			if _ := db.add_vex(vulnerabilities.VexStatement{
				advisory_id:    'CVE-2026-1000'
				component_purl: 'pkg:vlang/radoxv/security@0.1.0'
				author:         'triage@radoxv'
				status:         .not_affected
				justification:  ''
				issued_at_unix: 1_700_000_100
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'vuln_incident_access_and_redact' {
			arg := ctx.when_str(case_id, 'text_arg')!
			mut mc, clk := make_vuln_drift_clock()!
			defer {
				mc.destroy()
			}
			mut red, rref := make_vuln_drift_redactor()!
			defer {
				red.destroy()
			}
			mut inc := vulnerabilities.new_incident(vulnerabilities.IncidentConfig{
				id:             'INC-1'
				min_access:     .responder
				max_events:     4
				max_note_bytes: 128
				redactor:       rref
				clock:          clk
			})!
			defer {
				inc.destroy()
			}
			inc.append_event(.responder, 'alice', arg)!
			mut ev0 := inc.event_at(.responder, 0)!
			defer {
				unsafe { ev0.actor.free() }
			}
			text_out = ev0.note
			bool_out = ev0.redacted
		}
		'vuln_incident_access_denied' {
			mut mc, clk := make_vuln_drift_clock()!
			defer {
				mc.destroy()
			}
			mut red, rref := make_vuln_drift_redactor()!
			defer {
				red.destroy()
			}
			mut inc := vulnerabilities.new_incident(vulnerabilities.IncidentConfig{
				id:             'INC-2'
				min_access:     .security_admin
				max_events:     4
				max_note_bytes: 128
				redactor:       rref
				clock:          clk
			})!
			defer {
				inc.destroy()
			}
			if _ := inc.append_event(.responder, 'bob', 'note') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'vuln_reversed_advisory_range' {
			limits := vulnerabilities.ScanLimits{
				max_components: 4
				max_advisories: 4
				max_findings:   4
			}
			mut db := vulnerabilities.new_db(limits)!
			defer {
				db.destroy()
			}
			if _ := db.add_advisory(vulnerabilities.Advisory{
				id:                     'CVE-2026-9999'
				source:                 'osv'
				ecosystem:              'vlang'
				namespace:              'radoxv'
				package_name:           'security'
				affected_min:           '2.0.0'
				affected_max_exclusive: '1.0.0'
				severity:               .medium
				published_at_unix:      1_700_000_000
				summary:                'reversed range'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'vuln_semver_prerelease_order' {
			a := ctx.when_str(case_id, 'text_arg')!
			b := ctx.when_str(case_id, 'text_secondary')!
			int_out = i64(vulnerabilities.compare_semver(a, b)!)
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_vulnerabilities_contract() ! {
	cases := [
		'purl-parse-and-canonical-roundtrip',
		'invalid-purl-fails-closed',
		'scan-matches-exact-range-applies-vex-and-reports-unknowns',
		'scan-excludes-fixed-max-exclusive-boundary',
		'vex-without-justification-fails-closed',
		'incident-record-enforces-access-gate-and-redacts-notes',
		'incident-record-denies-insufficient-access-level',
		'reversed-advisory-semver-range-fails-closed',
		'prerelease-sorts-before-final-release',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-vulnerabilities'
		test:     'tools.drift.tests.security_vulnerabilities_drift_test#test_security_vulnerabilities_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_vuln_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
