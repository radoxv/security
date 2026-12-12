module main

import base.clock
import base.errors
import drift_v
import observe
import security
import time
import x.json2

fn make_core_drift_redactor() !observe.Redactor {
	sk := ['token', 'secret']
	sv := ['token=', 'secret=']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})
}

fn run_core_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'core_cap_id_roundtrip' {
			id := security.capability_id_from_u64(0x0123456789abcdef, 0x0011223344556677)!
			hex_out = id.hex()!
			id2 := security.parse_capability_id(hex_out)!
			bool_out = id.equal(id2)
		}
		'core_cap_id_zero' {
			if _ := security.capability_id_from_u64(0, 0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_cap_id_format_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			id := security.capability_id_from_u64(1, 2)!
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := id.format_hex_into(mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'core_canonical_path_and_contains' {
			parent := ctx.when_str(case_id, 'text_arg')!
			child := ctx.when_str(case_id, 'text_secondary')!
			bool_out = security.is_canonical_path(parent) && security.path_contains(parent, '/data/x')
			bool_sec = security.path_contains(parent, child)
		}
		'core_audit_append_and_verify' {
			arg := ctx.when_str(case_id, 'text_arg')!
			mut red := make_core_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut log := security.new_audit_log(security.AuditConfig{
				max_entries:          8
				max_identifier_bytes: 32
				max_detail_bytes:     64
				redactor:             red_ref
				clock:                clk_ref
			})!
			defer {
				log.destroy()
			}
			_ = log.append(security.AuditEventInput{
				severity:      .notice
				category:      'auth'
				actor_subject: 'alice'
				tenant_id:     't1'
				action:        'login'
				resource:      '/session'
				outcome:       .allow
				detail:        arg
			})!
			_ = log.append(security.AuditEventInput{
				severity:      .info
				category:      'auth'
				actor_subject: 'bob'
				tenant_id:     't1'
				action:        'read'
				resource:      '/doc/1'
				outcome:       .deny
				detail:        'denied'
			})!
			int_out = i64(log.len())
			mut e0 := log.entry_at(0)!
			defer {
				e0.destroy()
			}
			text_out = if e0.detail == '' { '' } else { e0.detail.clone() }
			bool_out = e0.detail_redacted
			log.verify_chain()!
			bool_sec = true
		}
		'core_audit_tamper_and_boundary_shift' {
			mut red := make_core_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut log := security.new_audit_log(security.AuditConfig{
				max_entries:          4
				max_identifier_bytes: 32
				max_detail_bytes:     64
				redactor:             red_ref
				clock:                clk_ref
			})!
			defer {
				log.destroy()
			}
			_ = log.append(security.AuditEventInput{
				severity:      .info
				category:      'auth'
				actor_subject: 'ab'
				tenant_id:     'c'
				action:        'read'
				resource:      '/r'
				outcome:       .allow
				detail:        'ok'
			})!
			mut e0 := log.entry_at(0)!
			defer {
				e0.destroy()
			}
			mut shifted := []security.AuditEntry{cap: 1}
			unsafe { shifted.flags.set(.noslices) }
			defer {
				unsafe { shifted.free() }
			}
			shifted << security.AuditEntry{
				seq:             e0.seq
				timestamp:       e0.timestamp
				severity:        e0.severity
				category:        e0.category
				actor_subject:   'a'
				tenant_id:       'bc'
				action:          e0.action
				resource:        e0.resource
				outcome:         e0.outcome
				detail:          e0.detail
				detail_redacted: e0.detail_redacted
				prev_digest:     e0.prev_digest
				entry_digest:    e0.entry_digest
			}
			if _ := security.verify_entries(shifted) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = true
		}
		'core_audit_capacity_exceeded' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut red := make_core_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut log := security.new_audit_log(security.AuditConfig{
				max_entries:          lim
				max_identifier_bytes: 32
				max_detail_bytes:     64
				redactor:             red_ref
				clock:                clk_ref
			})!
			defer {
				log.destroy()
			}
			_ = log.append(security.AuditEventInput{
				severity:      .info
				category:      'auth'
				actor_subject: 'alice'
				tenant_id:     't1'
				action:        'read'
				resource:      '/r'
				outcome:       .allow
				detail:        'ok'
			})!
			if _ := log.append(security.AuditEventInput{
				severity:      .info
				category:      'auth'
				actor_subject: 'bob'
				tenant_id:     't1'
				action:        'read'
				resource:      '/r2'
				outcome:       .allow
				detail:        'ok'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(log.len())
			bool_out = log.len() == lim
		}
		'core_audit_unset_severity' {
			mut red := make_core_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut log := security.new_audit_log(security.AuditConfig{
				max_entries:          4
				max_identifier_bytes: 32
				max_detail_bytes:     64
				redactor:             red_ref
				clock:                clk_ref
			})!
			defer {
				log.destroy()
			}
			if _ := log.append(security.AuditEventInput{
				severity:      .unset
				category:      'auth'
				actor_subject: 'alice'
				tenant_id:     't1'
				action:        'read'
				resource:      '/r'
				outcome:       .allow
				detail:        'ok'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(log.len())
		}
		'core_decision_zero_value' {
			d := security.Decision{}
			bool_out = d.is_allowed()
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
	obs_map['hex_output'] = json2.Any(hex_out)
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
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_core_contract() ! {
	cases := [
		'capability-id-hex-roundtrip',
		'capability-id-zero-rejected',
		'capability-id-format-too-small-atomic',
		'canonical-path-and-segment-boundary-containment',
		'audit-log-redacts-secret-and-chains-sha256',
		'audit-log-tamper-and-boundary-shift-detected',
		'audit-log-capacity-limit-atomic',
		'audit-log-unset-severity-rejected-atomic',
		'decision-zero-value-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-core'
		test:     'tools.drift.tests.security_core_drift_test#test_security_core_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_core_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
