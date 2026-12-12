module main

import base.clock
import base.errors
import codec.schema
import drift_v
import inspect
import observe
import security.privacy
import time
import x.json2

fn make_priv_drift_clock() !(clock.ManualClock, observe.ClockRef) {
	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	return mc, clk
}

fn make_priv_drift_redactor() !(observe.Redactor, observe.RedactorRef) {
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

fn cls_to_str(c privacy.DataClassification) string {
	return match c {
		.unset { 'unset' }
		.public_data { 'public_data' }
		.internal { 'internal' }
		.confidential { 'confidential' }
		.pii { 'pii' }
		.sensitive_pii { 'sensitive_pii' }
	}
}

fn run_priv_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	observed_writes := []string{}

	match op {
		'priv_redact_and_pseudonymize' {
			mut pol := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
				version:           'v1'
				rules:             [
					privacy.FieldRule{
						field_name:     'email'
						classification: .pii
						transform:      .pseudonymize
					},
				]
				default_transform: .redact
				max_fields:        4
			})!
			defer {
				pol.destroy()
			}
			mut red, rref := make_priv_drift_redactor()!
			defer {
				red.destroy()
			}
			salt := 'drift-salt'.bytes()
			defer {
				unsafe { salt.free() }
			}
			mut rec := privacy.redact_record([
				privacy.RecordField{
					name:  'email'
					value: 'alice@example.com'
				},
				privacy.RecordField{
					name:  'note'
					value: 'unlisted'
				},
			], &pol, rref, salt)!
			defer {
				rec.destroy()
			}
			int_out = i64(rec.fields.len)
			if rec.fields.len >= 2 {
				text_out = rec.fields[1].value.clone()
			}
			bool_out = rec.contains_pseudonymized
			bool_sec = rec.is_anonymized
		}
		'priv_policy_passthrough_default_rejected' {
			if mut bad := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
				version:           'v1'
				rules:             []
				default_transform: .pass_through
				max_fields:        4
			})
			{
				bad.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'priv_export_pseudo_public_denied' {
			mut mc, clk := make_priv_drift_clock()!
			defer {
				mc.destroy()
			}
			mut consents := privacy.new_consent_store(privacy.ConsentStoreConfig{
				max_records: 4
				clock:       clk
			})!
			defer {
				consents.destroy()
			}
			mut pol := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
				version:           'v1'
				rules:             [
					privacy.FieldRule{
						field_name:     'email'
						classification: .pii
						transform:      .pseudonymize
					},
				]
				default_transform: .drop
				max_fields:        4
			})!
			defer {
				pol.destroy()
			}
			mut red, rref := make_priv_drift_redactor()!
			defer {
				red.destroy()
			}
			salt := 's1'.bytes()
			defer {
				unsafe { salt.free() }
			}
			mut rec := privacy.redact_record([
				privacy.RecordField{
					name:  'email'
					value: 'a@b.c'
				},
			], &pol, rref, salt)!
			defer {
				rec.destroy()
			}
			if _ := privacy.authorize_export(privacy.DataFlowRule{
				source_zone:        'internal'
				dest_zone:          'public'
				max_classification: .pii
				clearance:          .public_export
				required_purpose:   ''
			}, 'internal', 'public', &rec, 'sub-1', mut consents)
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'priv_export_missing_consent' {
			mut mc, clk := make_priv_drift_clock()!
			defer {
				mc.destroy()
			}
			mut consents := privacy.new_consent_store(privacy.ConsentStoreConfig{
				max_records: 4
				clock:       clk
			})!
			defer {
				consents.destroy()
			}
			mut pol := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
				version:           'v1'
				rules:             [
					privacy.FieldRule{
						field_name:     'region'
						classification: .public_data
						transform:      .pass_through
					},
				]
				default_transform: .drop
				max_fields:        4
			})!
			defer {
				pol.destroy()
			}
			mut red, rref := make_priv_drift_redactor()!
			defer {
				red.destroy()
			}
			mut rec := privacy.redact_record([
				privacy.RecordField{
					name:  'region'
					value: 'eu'
				},
			], &pol, rref, []u8{})!
			defer {
				rec.destroy()
			}
			if _ := privacy.authorize_export(privacy.DataFlowRule{
				source_zone:        'internal'
				dest_zone:          'partner'
				max_classification: .pii
				clearance:          .restricted_partner
				required_purpose:   'analytics'
			}, 'internal', 'partner', &rec, 'sub-1', mut consents)
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'priv_consent_missing_not_found' {
			mut mc, clk := make_priv_drift_clock()!
			defer {
				mc.destroy()
			}
			mut consents := privacy.new_consent_store(privacy.ConsentStoreConfig{
				max_records: 4
				clock:       clk
			})!
			defer {
				consents.destroy()
			}
			if _ := consents.check('sub-missing', 'analytics') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'priv_consent_revoke' {
			mut mc, clk := make_priv_drift_clock()!
			defer {
				mc.destroy()
			}
			mut consents := privacy.new_consent_store(privacy.ConsentStoreConfig{
				max_records: 4
				clock:       clk
			})!
			defer {
				consents.destroy()
			}
			consents.grant('sub-1', 'analytics', 1_700_010_000)!
			consents.check('sub-1', 'analytics')!
			bool_out = true
			consents.revoke('sub-1', 'analytics')!
			if _ := consents.check('sub-1', 'analytics') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'priv_retention_deletion_receipt' {
			mut mc, clk := make_priv_drift_clock()!
			defer {
				mc.destroy()
			}
			mut reg := privacy.new_retention_registry(privacy.RetentionConfig{
				max_records: 4
				clock:       clk
			})!
			defer {
				reg.destroy()
			}
			dig := inspect.sha256_bytes('payload'.bytes())
			reg.register('rec-1', dig, 30)!
			mc.advance(31 * time.second)!
			bool_out = reg.is_expired('rec-1')!
			mut rcpt := reg.mark_deleted('rec-1')!
			defer {
				rcpt.destroy()
			}
			bool_sec = privacy.verify_deletion_receipt(&rcpt)
		}
		'priv_classify_schema' {
			mut pol := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
				version:           'v1'
				rules:             [
					privacy.FieldRule{
						field_name:     'email'
						classification: .pii
						transform:      .pseudonymize
					},
				]
				default_transform: .redact
				max_fields:        4
			})!
			defer {
				pol.destroy()
			}
			mut s := schema.new_schema('user', schema.SchemaVersion{ major: 1, minor: 0, patch: 0 },
				[
					schema.FieldSpec{
						id:          1
						name:        'email'
						kind:        .string_t
						requirement: .required
					},
					schema.FieldSpec{
						id:          2
						name:        'extra'
						kind:        .string_t
						requirement: .optional
					},
				], schema.SchemaLimits{
					max_fields:     4
					max_name_bytes: 64
				})!
			defer {
				s.destroy()
			}
			cls := privacy.classify_schema(&s, &pol)!
			defer {
				unsafe { cls.free() }
			}
			int_out = i64(cls.len)
			if cls.len == 2 {
				text_out = '${cls_to_str(cls[0])},${cls_to_str(cls[1])}'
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
	obs_map['int_output'] = json2.Any(int_out)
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

fn test_security_privacy_contract() ! {
	cases := [
		'redact-record-pseudonymizes-and-keeps-is-anonymized-false',
		'policy-pass-through-default-rejected-fail-closed',
		'export-pseudonymized-to-public-denied',
		'export-without-required-consent-denied',
		'consent-store-missing-returns-not-found',
		'consent-grant-check-and-permanent-revocation',
		'retention-expiry-and-verifiable-deletion-receipt',
		'classify-schema-defaults-unlisted-fields-confidential',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-privacy'
		test:     'tools.drift.tests.security_privacy_drift_test#test_security_privacy_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_priv_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
