module privacy

import base.clock
import base.errors
import codec.schema
import inspect
import observe
import time

fn make_priv_clock() !(clock.ManualClock, observe.ClockRef) {
	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	return mc, clk
}

fn make_priv_redactor() !(observe.Redactor, observe.RedactorRef) {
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

fn test_policy_validation_and_redact_record() ! {
	// Pass-through default must fail closed.
	if mut bad := new_privacy_policy(PrivacyPolicyConfig{
		version:           'v1'
		rules:             []
		default_transform: .pass_through
		max_fields:        4
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	rules := [
		FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pseudonymize
		},
		FieldRule{
			field_name:     'ssn'
			classification: .sensitive_pii
			transform:      .drop
		},
		FieldRule{
			field_name:     'region'
			classification: .public_data
			transform:      .pass_through
		},
	]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           '2026.1'
		rules:             rules
		default_transform: .redact
		max_fields:        8
	})!
	defer {
		pol.destroy()
	}
	assert pol.is_valid()
	assert pol.version() == '2026.1'

	mut red, rref := make_priv_redactor()!
	defer {
		red.destroy()
	}

	fields := [
		RecordField{
			name:  'email'
			value: 'alice@example.com'
		},
		RecordField{
			name:  'ssn'
			value: '123-45-6789'
		},
		RecordField{
			name:  'notes'
			value: 'raw unlisted value'
		},
		RecordField{
			name:  'region'
			value: 'eu-west'
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	salt := 'salt-v1'.bytes()
	defer {
		unsafe { salt.free() }
	}

	// Empty salt fails closed on pseudonymize.
	if mut bad_rec := redact_record(fields, &pol, rref, []u8{}) {
		bad_rec.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut rec := redact_record(fields, &pol, rref, salt)!
	defer {
		rec.destroy()
	}
	assert rec.is_valid()
	assert rec.fields.len == 3
	assert rec.fields[0].name == 'email'
	assert rec.fields[0].value.starts_with('pseudo:')
	assert rec.fields[1].name == 'notes'
	assert rec.fields[1].value == '[REDACTED]'
	assert rec.fields[2].name == 'region'
	assert rec.fields[2].value == 'eu-west'
	assert rec.max_classification == .pii
	assert rec.contains_pseudonymized
	assert !rec.is_anonymized
	assert !pseudonymization_is_anonymization()
	assert !is_universal_redaction()
}

fn test_classify_schema_defaults_unlisted_confidential() ! {
	rules := [
		FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pseudonymize
		},
	]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'v1'
		rules:             rules
		default_transform: .redact
		max_fields:        8
	})!
	defer {
		pol.destroy()
	}

	specs := [
		schema.FieldSpec{
			id:          1
			name:        'email'
			kind:        .string_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'payload'
			kind:        .string_t
			requirement: .optional
		},
	]
	defer {
		unsafe { (&array(&specs)).free() }
	}
	mut s := schema.new_schema('user_event', schema.SchemaVersion{ major: 1, minor: 0, patch: 0 },
		specs, schema.SchemaLimits{
			max_fields:     8
			max_name_bytes: 64
		})!
	defer {
		s.destroy()
	}

	cls := classify_schema(&s, &pol)!
	defer {
		unsafe { cls.free() }
	}
	assert cls.len == 2
	assert cls[0] == .pii
	assert cls[1] == .confidential
}

fn test_consent_store_lifecycle_and_export_gate() ! {
	mut mc, clk := make_priv_clock()!
	defer {
		mc.destroy()
	}
	mut consents := new_consent_store(ConsentStoreConfig{
		max_records: 2
		clock:       clk
	})!
	defer {
		consents.destroy()
	}

	if _ := consents.check('sub-1', 'analytics') {
		assert false
	} else {
		assert errors.code_of(err) == err_consent_missing
		assert errors.category_of(err) == .not_found
		errors.destroy_error(err)
	}

	consents.grant('sub-1', 'analytics', 1_700_000_500)!
	consents.check('sub-1', 'analytics')!

	// Advance past expiry.
	mc.advance(600 * time.second)!
	if _ := consents.check('sub-1', 'analytics') {
		assert false
	} else {
		assert errors.code_of(err) == err_retention_expired
		assert errors.category_of(err) == .timeout
		errors.destroy_error(err)
	}

	// Revoke permanently.
	consents.revoke('sub-1', 'analytics')!
	if _ := consents.check('sub-1', 'analytics') {
		assert false
	} else {
		assert errors.code_of(err) == err_consent_revoked
		assert errors.category_of(err) == .closed
		errors.destroy_error(err)
	}
	if _ := consents.grant('sub-1', 'analytics', 1_700_009_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_consent_revoked
		errors.destroy_error(err)
	}

	// Capacity exhausted without evicting revoked entry.
	consents.grant('sub-2', 'billing', 1_700_009_000)!
	if _ := consents.grant('sub-3', 'billing', 1_700_009_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Authorize export checks.
	rules := [
		FieldRule{
			field_name:     'uid'
			classification: .pii
			transform:      .pseudonymize
		},
	]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'v1'
		rules:             rules
		default_transform: .drop
		max_fields:        4
	})!
	defer {
		pol.destroy()
	}
	mut red, rref := make_priv_redactor()!
	defer {
		red.destroy()
	}
	salt := 's1'.bytes()
	defer {
		unsafe { salt.free() }
	}
	rec_fields := [RecordField{
		name:  'uid'
		value: 'u123'
	}]
	defer {
		unsafe { (&array(&rec_fields)).free() }
	}
	mut rec := redact_record(rec_fields, &pol, rref, salt)!
	defer {
		rec.destroy()
	}

	if _ := authorize_export(DataFlowRule{
		source_zone:        'eu-core'
		dest_zone:          'public-lake'
		max_classification: .pii
		clearance:          .public_export
		required_purpose:   ''
	}, 'eu-core', 'public-lake', &rec, 'sub-2', mut consents)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_export_denied
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}

	// Raw pass-through PII must also be denied on .public_export.
	raw_rules := [
		FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pass_through
		},
	]
	defer {
		unsafe { (&array(&raw_rules)).free() }
	}
	mut raw_pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'v1-raw'
		rules:             raw_rules
		default_transform: .drop
		max_fields:        4
	})!
	defer {
		raw_pol.destroy()
	}
	raw_fields := [RecordField{
		name:  'email'
		value: 'alice@example.org'
	}]
	defer {
		unsafe { (&array(&raw_fields)).free() }
	}
	mut raw_rec := redact_record(raw_fields, &raw_pol, rref, salt)!
	defer {
		raw_rec.destroy()
	}
	if _ := authorize_export(DataFlowRule{
		source_zone:        'eu-core'
		dest_zone:          'public-lake'
		max_classification: .pii
		clearance:          .public_export
		required_purpose:   ''
	}, 'eu-core', 'public-lake', &raw_rec, 'sub-2', mut consents)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_export_denied
		errors.destroy_error(err)
	}

	authorize_export(DataFlowRule{
		source_zone:        'eu-core'
		dest_zone:          'partner-eu'
		max_classification: .pii
		clearance:          .restricted_partner
		required_purpose:   'billing'
	}, 'eu-core', 'partner-eu', &rec, 'sub-2', mut consents)!
}

fn consent_worker(mut cs &ConsentStore, idx int) int {
	sub := 'worker-${idx}'
	defer {
		unsafe { sub.free() }
	}
	cs.grant(sub, 'purpose', 1_700_005_000) or {
		errors.destroy_error(err)
		return 1
	}
	cs.check(sub, 'purpose') or {
		errors.destroy_error(err)
		return 2
	}
	return 0
}

fn test_consent_store_concurrent_grants_and_checks() ! {
	mut mc, clk := make_priv_clock()!
	defer {
		mc.destroy()
	}
	mut consents := &ConsentStore{}
	consents_val := new_consent_store(ConsentStoreConfig{
		max_records: 16
		clock:       clk
	}) or {
		unsafe { free(consents) }
		return err
	}
	unsafe {
		*consents = consents_val
	}
	defer {
		consents.destroy()
		unsafe { free(consents) }
	}
	mut threads := []thread int{cap: 4}
	unsafe { threads.flags.set(.noslices) }
	defer {
		unsafe { threads.free() }
	}
	for i := 0; i < 4; i++ {
		threads << spawn consent_worker(mut consents, i)
	}
	mut results := []int{len: 4, cap: 4}
	defer {
		unsafe { results.free() }
	}
	for i := 0; i < threads.len; i++ {
		results[i] = threads[i].wait()
	}
	for res in results {
		assert res == 0
	}
}

fn test_retention_registry_and_deletion_receipt() ! {
	mut mc_val, clk := make_priv_clock()!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}
	defer {
		mc.destroy()
		unsafe { free(mc) }
	}
	mut reg := &RetentionRegistry{}
	unsafe {
		*reg = new_retention_registry(RetentionConfig{
			max_records: 4
			clock:       clk
		})!
	}
	defer {
		reg.destroy()
		unsafe { free(reg) }
	}
	payload_bytes := 'record-payload'.bytes()
	dig := inspect.sha256_bytes(payload_bytes)
	unsafe { payload_bytes.free() }
	reg.register('rec-1', dig, 60)!
	exp1 := reg.is_expired('rec-1')!
	assert !exp1

	mc.advance(61 * time.second)!
	exp2 := reg.is_expired('rec-1')!
	assert exp2

	mut rcpt := &DeletionReceipt{}
	unsafe {
		*rcpt = reg.mark_deleted('rec-1')!
	}
	defer {
		rcpt.destroy()
		unsafe { free(rcpt) }
	}
	assert verify_deletion_receipt(rcpt)

	if _ := reg.is_expired('missing-rec') {
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
}

fn test_policy_duplicate_rules_preserve_first_match_and_order() ! {
	// Duplicate field_names in unsorted order: first occurrence MUST win for both
	// redact_record and classify_schema, while pol.rules preserves original order.
	rules := [
		FieldRule{
			field_name:     'zeta'
			classification: .sensitive_pii
			transform:      .drop
		},
		FieldRule{
			field_name:     'alpha'
			classification: .pii
			transform:      .pseudonymize
		},
		FieldRule{
			field_name:     'zeta'
			classification: .public_data
			transform:      .pass_through
		},
		FieldRule{
			field_name:     'alpha'
			classification: .internal
			transform:      .redact
		},
		FieldRule{
			field_name:     'mid'
			classification: .public_data
			transform:      .pass_through
		},
		FieldRule{
			field_name:     'alpha'
			classification: .public_data
			transform:      .pass_through
		},
	]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'dup-v1'
		rules:             rules
		default_transform: .redact
		max_fields:        16
	})!
	defer {
		pol.destroy()
	}
	// pol.rules order is preserved intact; rule_order holds strictly unique sorted first-match indices.
	assert pol.rules.len == 6
	assert pol.rules[0].field_name == 'zeta'
	assert pol.rules[1].field_name == 'alpha'
	assert pol.rule_order.len == 3
	assert pol.rule_order[0] == 1 // 'alpha' -> first index 1
	assert pol.rule_order[1] == 4 // 'mid' -> index 4
	assert pol.rule_order[2] == 0 // 'zeta' -> first index 0

	mut red, rref := make_priv_redactor()!
	defer {
		red.destroy()
	}
	salt := 'dup-salt'.bytes()
	defer {
		unsafe { salt.free() }
	}
	fields := [
		RecordField{
			name:  'zeta'
			value: 'must-be-dropped'
		},
		RecordField{
			name:  'alpha'
			value: 'alice@example.org'
		},
		RecordField{
			name:  'mid'
			value: 'ok-val'
		},
		RecordField{
			name:  'unlisted'
			value: 'secret-val'
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	mut rec := redact_record(fields, &pol, rref, salt)!
	defer {
		rec.destroy()
	}
	assert rec.fields.len == 3
	assert rec.fields[0].name == 'alpha'
	assert rec.fields[0].value.starts_with('pseudo:')
	assert rec.fields[1].name == 'mid'
	assert rec.fields[1].value == 'ok-val'
	assert rec.fields[2].name == 'unlisted'
	assert rec.fields[2].value == '[REDACTED]'
	assert rec.max_classification == .pii
	assert rec.contains_pseudonymized
	assert !rec.is_anonymized

	specs := [
		schema.FieldSpec{
			id:          1
			name:        'zeta'
			kind:        .string_t
			requirement: .optional
		},
		schema.FieldSpec{
			id:          2
			name:        'alpha'
			kind:        .string_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          3
			name:        'mid'
			kind:        .string_t
			requirement: .optional
		},
		schema.FieldSpec{
			id:          4
			name:        'missing'
			kind:        .string_t
			requirement: .optional
		},
	]
	defer {
		unsafe { (&array(&specs)).free() }
	}
	mut sc := schema.new_schema('dup_evt', schema.SchemaVersion{ major: 1, minor: 0, patch: 0 },
		specs, schema.SchemaLimits{
			max_fields:     8
			max_name_bytes: 64
		})!
	defer {
		sc.destroy()
	}
	cls := classify_schema(&sc, &pol)!
	defer {
		unsafe { cls.free() }
	}
	assert cls.len == 4
	assert cls[0] == .sensitive_pii
	assert cls[1] == .pii
	assert cls[2] == .public_data
	assert cls[3] == .confidential

	// Empty policy (R = 0) works cleanly and defaults everything to confidential / default_transform.
	mut empty_pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'empty-v1'
		rules:             []FieldRule{}
		default_transform: .drop
		max_fields:        8
	})!
	assert empty_pol.rule_order.len == 0
	mut empty_rec := redact_record(fields, &empty_pol, rref, salt)!
	assert empty_rec.fields.len == 0
	assert empty_rec.max_classification == .public_data
	empty_rec.destroy()
	empty_pol.destroy()
	empty_pol.destroy()
}

fn policy_read_worker(pol &PrivacyPolicy, sc &schema.Schema, rref observe.RedactorRef, rounds int) int {
	fields := [
		RecordField{
			name:  'email'
			value: 'worker@example.org'
		},
		RecordField{
			name:  'region'
			value: 'eu'
		},
		RecordField{
			name:  'unlisted'
			value: 'raw'
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	salt := 'tsan-salt'.bytes()
	defer {
		unsafe { salt.free() }
	}
	for _ in 0 .. rounds {
		mut rec := redact_record(fields, pol, rref, salt) or {
			errors.destroy_error(err)
			return 1
		}
		ok_rec := rec.fields.len == 3 && rec.contains_pseudonymized && !rec.is_anonymized
			&& rec.max_classification == .pii
		rec.destroy()
		if !ok_rec {
			return 2
		}
		cls := classify_schema(sc, pol) or {
			errors.destroy_error(err)
			return 3
		}
		ok_cls := cls.len == 2 && cls[0] == .pii && cls[1] == .confidential
		unsafe { cls.free() }
		if !ok_cls {
			return 4
		}
	}
	return 0
}

fn test_policy_indexed_lookup_concurrent_tsan() ! {
	rules := [
		FieldRule{
			field_name:     'region'
			classification: .public_data
			transform:      .pass_through
		},
		FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pseudonymize
		},
		FieldRule{
			field_name:     'email'
			classification: .public_data
			transform:      .pass_through
		},
	]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut pol := &PrivacyPolicy{}
	pol_val := new_privacy_policy(PrivacyPolicyConfig{
		version:           'tsan-v1'
		rules:             rules
		default_transform: .redact
		max_fields:        8
	}) or {
		unsafe { free(pol) }
		return err
	}
	unsafe {
		*pol = pol_val
	}
	defer {
		pol.destroy()
		unsafe { free(pol) }
	}
	specs := [
		schema.FieldSpec{
			id:          1
			name:        'email'
			kind:        .string_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'unlisted'
			kind:        .string_t
			requirement: .optional
		},
	]
	defer {
		unsafe { (&array(&specs)).free() }
	}
	mut sc := &schema.Schema{}
	sc_val := schema.new_schema('tsan_evt', schema.SchemaVersion{ major: 1, minor: 0, patch: 0 },
		specs, schema.SchemaLimits{
			max_fields:     8
			max_name_bytes: 64
		}) or {
		unsafe { free(sc) }
		return err
	}
	unsafe {
		*sc = sc_val
	}
	defer {
		sc.destroy()
		unsafe { free(sc) }
	}
	mut red, rref := make_priv_redactor()!
	defer {
		red.destroy()
	}
	mut threads := []thread int{cap: 4}
	unsafe { threads.flags.set(.noslices) }
	defer {
		unsafe { threads.free() }
	}
	for _ in 0 .. 4 {
		threads << spawn policy_read_worker(pol, sc, rref, 16)
	}
	mut results := []int{len: 4, cap: 4}
	defer {
		unsafe { results.free() }
	}
	for i := 0; i < threads.len; i++ {
		results[i] = threads[i].wait()
	}
	for res in results {
		assert res == 0
	}
}
