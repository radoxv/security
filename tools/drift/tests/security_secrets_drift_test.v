module main

import base.clock
import base.errors
import drift_v
import observe
import security
import security.secrets
import time
import x.json2

fn make_sec_drift_redactor() !observe.Redactor {
	sk := ['api_token', 'secret']
	sv := ['raw-secret-123']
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

fn drift_expose_cb(raw []u8, user_data voidptr) ! {
	mut out := unsafe { &string(user_data) }
	unsafe {
		*out = raw.bytestr()
	}
}

fn run_secrets_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'sec_secret_bytes_expose' {
			arg := ctx.when_str(case_id, 'text_arg')!
			raw := arg.bytes()
			defer {
				unsafe { raw.free() }
			}
			mut sb := secrets.new_secret_bytes(raw, 64)!
			defer {
				sb.destroy()
			}
			text_out = sb.str()
			int_out = i64(sb.len())
			mut exposed := ''
			sb.expose(drift_expose_cb, voidptr(&exposed))!
			bool_out = exposed == arg
			unsafe { exposed.free() }
		}
		'sec_store_rotate_and_rollback' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .allow_previous_version
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			defer {
				store.destroy()
			}
			actor := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			p1 := 'v1-payload'.bytes()
			p2 := 'v2-payload'.bytes()
			defer {
				unsafe {
					p1.free()
					p2.free()
				}
			}
			_ = store.put(actor, 'k', p1)!
			v2 := store.rotate(actor, 'k', p2)!
			int_out = i64(v2)
			rb := store.rollback(actor, 'k', 1)!
			int_sec = i64(rb)
			mut got := store.get(actor, 'k')!
			defer {
				got.destroy()
			}
			got.expose(drift_expose_cb, voidptr(&text_out))!
		}
		'sec_store_forbid_rollback' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .forbid_rollback
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			defer {
				store.destroy()
			}
			actor := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			p1 := 'v1-payload'.bytes()
			p2 := 'v2-payload'.bytes()
			defer {
				unsafe {
					p1.free()
					p2.free()
				}
			}
			_ = store.put(actor, 'k', p1)!
			_ = store.rotate(actor, 'k', p2)!
			if _ := store.rollback(actor, 'k', 1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut got := store.get(actor, 'k')!
			defer {
				got.destroy()
			}
			got.expose(drift_expose_cb, voidptr(&text_out))!
		}
		'sec_store_cross_tenant_denied' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .allow_previous_version
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			defer {
				store.destroy()
			}
			actor1 := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			actor2 := security.Principal{
				subject:   'mallory'
				issuer:    'auth'
				tenant_id: 't2'
			}
			p1 := 'v1-payload'.bytes()
			defer {
				unsafe { p1.free() }
			}
			_ = store.put(actor1, 'k', p1)!
			if mut got := store.get(actor2, 'k') {
				got.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sec_store_duplicate_put' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .allow_previous_version
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			defer {
				store.destroy()
			}
			actor := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			p1 := 'v1-payload'.bytes()
			defer {
				unsafe { p1.free() }
			}
			_ = store.put(actor, 'k', p1)!
			if _ := store.put(actor, 'k', p1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sec_store_revoke_all' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .allow_previous_version
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			defer {
				store.destroy()
			}
			actor := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			p1 := 'v1-payload'.bytes()
			defer {
				unsafe { p1.free() }
			}
			_ = store.put(actor, 'k', p1)!
			store.revoke_all_versions(actor, 'k')!
			if mut got := store.get(actor, 'k') {
				got.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sec_redactor_clean' {
			arg := ctx.when_str(case_id, 'text_arg')!
			sk := ['api_token']
			sv := ['raw-secret-123']
			defer {
				unsafe {
					(&array(&sk)).free()
					(&array(&sv)).free()
				}
			}
			mut sr := secrets.new_secret_redactor(observe.RedactionConfig{
				policy:                     errors.RedactionPolicy{
					sensitive_keys: sk
					replacement:    '[REDACTED]'
				}
				sensitive_value_substrings: sv
				max_key_bytes:              64
				max_value_bytes:            256
				max_input_bytes:            1024
				value_overflow:             .reject
			})!
			defer {
				sr.destroy()
			}
			cleaned, redacted := sr.clean_text(arg, 256, .reject)!
			text_out = cleaned
			bool_out = redacted
			bool_sec = sr.is_universal_redaction()
		}
		'sec_store_closed_after_destroy' {
			mut red := make_sec_drift_redactor()!
			defer {
				red.destroy()
			}
			red_ref := red.ref()!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
				0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut store := secrets.new_secret_store(secrets.SecretStoreConfig{
				max_secrets:             4
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .allow_previous_version
				allowed_tenant:          't1'
				clock:                   clk_ref
				redactor:                red_ref
			})!
			store.destroy()
			actor := security.Principal{
				subject:   'alice'
				issuer:    'auth'
				tenant_id: 't1'
			}
			if mut got := store.get(actor, 'k') {
				got.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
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
			if text_out != '' && text_out != '[SECRET REDACTED]' {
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

fn test_security_secrets_contract() ! {
	cases := [
		'secret-bytes-never-logs-and-exposes-scoped',
		'secret-store-put-rotate-and-allowed-rollback',
		'secret-store-forbid-rollback-atomic',
		'secret-store-cross-tenant-access-denied',
		'secret-store-duplicate-put-conflict-atomic',
		'secret-store-revoke-all-removes-secret',
		'secret-redactor-scrubs-and-discloses-non-universality',
		'secret-store-closed-after-destroy-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-secrets'
		test:     'tools.drift.tests.security_secrets_drift_test#test_security_secrets_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_secrets_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
