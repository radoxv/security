module privacy

import base.clock
import base.errors
import codec.schema
import inspect
import observe

fn test_law_pseudonymization_never_anonymization() ! {
	mut mc := clock.new_manual_clock(clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0,
		.manual)!, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut consents := new_consent_store(ConsentStoreConfig{
		max_records: 4
		clock:       clk
	})!
	defer {
		consents.destroy()
	}
	consents.grant('s1', 'analytics', 1_700_010_000)!

	keys := ['secret']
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
	defer {
		red.destroy()
	}
	rref := red.ref()!

	rules := [
		FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pseudonymize
		},
		FieldRule{
			field_name:     'country'
			classification: .public_data
			transform:      .pass_through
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
	salt := 'salt-bytes'.bytes()
	defer {
		unsafe { salt.free() }
	}
	rec_fields := [
		RecordField{
			name:  'email'
			value: 'user@example.org'
		},
		RecordField{
			name:  'country'
			value: 'PL'
		},
	]
	defer {
		unsafe { (&array(&rec_fields)).free() }
	}
	mut rec := redact_record(rec_fields, &pol, rref, salt)!
	defer {
		rec.destroy()
	}
	assert !pseudonymization_is_anonymization()
	assert rec.contains_pseudonymized
	assert !rec.is_anonymized

	if _ := authorize_export(DataFlowRule{
		source_zone:        'internal'
		dest_zone:          'public'
		max_classification: .sensitive_pii
		clearance:          .public_export
		required_purpose:   'analytics'
	}, 'internal', 'public', &rec, 's1', mut consents)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_export_denied
		errors.destroy_error(err)
	}
}

fn test_law_consent_revocation_permanence() ! {
	mut mc := clock.new_manual_clock(clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0,
		.manual)!, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut cs := new_consent_store(ConsentStoreConfig{
		max_records: 8
		clock:       clk
	})!
	defer {
		cs.destroy()
	}
	cs.grant('user-42', 'marketing', 1_700_050_000)!
	cs.check('user-42', 'marketing')!
	cs.revoke('user-42', 'marketing')!
	for _ in 0 .. 3 {
		if _ := cs.check('user-42', 'marketing') {
			assert false
		} else {
			assert errors.code_of(err) == err_consent_revoked
			errors.destroy_error(err)
		}
		if _ := cs.grant('user-42', 'marketing', 1_700_999_000) {
			assert false
		} else {
			assert errors.code_of(err) == err_consent_revoked
			errors.destroy_error(err)
		}
	}
}

fn test_law_deletion_receipt_tamper_sensitivity() ! {
	mut mc := clock.new_manual_clock(clock.new_timestamp(1_700_000_000, 123, 0, .utc_z, 0,
		.manual)!, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg := new_retention_registry(RetentionConfig{
		max_records: 4
		clock:       clk
	})!
	defer {
		reg.destroy()
	}
	b1 := 'payload-1'.bytes()
	b2 := 'payload-2'.bytes()
	defer {
		unsafe {
			b1.free()
			b2.free()
		}
	}
	d1 := inspect.sha256_bytes(b1)
	d2 := inspect.sha256_bytes(b2)
	reg.register('rec-alpha', d1, 10)!
	mut rcpt := reg.mark_deleted('rec-alpha')!
	defer {
		rcpt.destroy()
	}
	assert verify_deletion_receipt(&rcpt)

	// Tampering record_id, data_digest, deleted_at, or receipt_digest must fail verification.
	bad_id := DeletionReceipt{
		record_id:      'rec-bravo'
		data_digest:    rcpt.data_digest
		deleted_at:     rcpt.deleted_at
		receipt_digest: rcpt.receipt_digest
		initialized:    true
	}
	assert !verify_deletion_receipt(&bad_id)

	bad_data := DeletionReceipt{
		record_id:      rcpt.record_id
		data_digest:    d2
		deleted_at:     rcpt.deleted_at
		receipt_digest: rcpt.receipt_digest
		initialized:    true
	}
	assert !verify_deletion_receipt(&bad_data)

	bad_ts := DeletionReceipt{
		record_id:      rcpt.record_id
		data_digest:    rcpt.data_digest
		deleted_at:     clock.new_timestamp(1_700_000_001, 123, 0, .utc_z, 0, .manual)!
		receipt_digest: rcpt.receipt_digest
		initialized:    true
	}
	assert !verify_deletion_receipt(&bad_ts)

	bad_rcpt := DeletionReceipt{
		record_id:      rcpt.record_id
		data_digest:    rcpt.data_digest
		deleted_at:     rcpt.deleted_at
		receipt_digest: d2
		initialized:    true
	}
	assert !verify_deletion_receipt(&bad_rcpt)
}

// Independent linear-scan first-match reference oracle for AD-07 parity verification.
fn oracle_find_rule_linear(rules []FieldRule, name string) (FieldRule, bool) {
	for r in rules {
		if r.field_name == name {
			return r, true
		}
	}
	return FieldRule{}, false
}

fn oracle_redact_record_linear(fields []RecordField, rules []FieldRule, default_transform FieldTransform, max_fields int, redactor observe.RedactorRef, salt []u8) !RedactedRecord {
	if fields.len > max_fields {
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
		rule, found := oracle_find_rule_linear(rules, f.name)
		cls := if found { rule.classification } else { DataClassification.confidential }
		xform := if found { rule.transform } else { default_transform }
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

fn oracle_classify_schema_linear(s &schema.Schema, rules []FieldRule) ![]DataClassification {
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
		rule, found := oracle_find_rule_linear(rules, fv.name)
		out << if found { rule.classification } else { DataClassification.confidential }
	}
	return out
}

fn free_test_rules(mut rules []FieldRule) {
	for i := 0; i < rules.len; i++ {
		if rules[i].field_name.len > 0 {
			unsafe { rules[i].field_name.free() }
		}
	}
	if rules.cap > 0 {
		unsafe { rules.free() }
	}
}

fn synth_rule_name(slot int) string {
	return 'f_${slot:03d}'
}

fn synth_field_value(j int) string {
	return 'v_${j}_secret'
}

fn synth_miss_name(j int) string {
	return 'miss_${j:03d}'
}

fn synth_miss_value(j int) string {
	return 'm_${j}'
}

fn synth_mid_gap_name(slot int) string {
	return 'f_${slot:03d}_gap'
}

fn run_privacy_oracle_round(r_idx int, r_count int, rref observe.RedactorRef, salt []u8) ! {
	mut rules := []FieldRule{}
	if r_count > 0 {
		rules = []FieldRule{cap: r_count}
		unsafe { rules.flags.set(.noslices) }
	}
	defer {
		free_test_rules(mut rules)
	}
	pool_size := if r_count > 6 { r_count / 2 } else { 3 }
	for i := 0; i < r_count; i++ {
		slot := ((i * 7 + 5) ^ (i >> 1)) % pool_size
		cls_k := (i * 3 + r_idx) % 5
		cls := match cls_k {
			0 { DataClassification.public_data }
			1 { DataClassification.internal }
			2 { DataClassification.confidential }
			3 { DataClassification.pii }
			else { DataClassification.sensitive_pii }
		}
		xform_k := (i * 5 + r_idx) % 4
		xform := match xform_k {
			0 { FieldTransform.pass_through }
			1 { FieldTransform.redact }
			2 { FieldTransform.pseudonymize }
			else { FieldTransform.drop }
		}
		rules << FieldRule{
			field_name:     synth_rule_name(slot)
			classification: cls
			transform:      xform
		}
	}

	def_xform := if r_idx % 2 == 0 { FieldTransform.redact } else { FieldTransform.drop }
	total_probes := pool_size + 5
	max_f := if r_count > total_probes { r_count + 32 } else { total_probes + 32 }
	mut pol := new_privacy_policy(PrivacyPolicyConfig{
		version:           'law-v1'
		rules:             rules
		default_transform: def_xform
		max_fields:        max_f
	})!
	defer {
		pol.destroy()
	}

	// Verify pol.rules order was not altered.
	assert pol.rules.len == rules.len
	for i := 0; i < rules.len; i++ {
		assert pol.rules[i].field_name == rules[i].field_name
		assert pol.rules[i].classification == rules[i].classification
		assert pol.rules[i].transform == rules[i].transform
	}

	// Probe EVERY generated distinct key plus below-min, intermediate-gap, and above-max misses.
	mut rec_fields := []RecordField{cap: total_probes}
	unsafe { rec_fields.flags.set(.noslices) }
	defer {
		for i := 0; i < rec_fields.len; i++ {
			if rec_fields[i].name.len > 0 {
				unsafe { rec_fields[i].name.free() }
			}
			if rec_fields[i].value.len > 0 {
				unsafe { rec_fields[i].value.free() }
			}
		}
		if rec_fields.cap > 0 {
			unsafe { rec_fields.free() }
		}
	}
	rec_fields << RecordField{
		name:  clone_str('a_below_min')
		value: synth_miss_value(0)
	}
	for j := 0; j < pool_size; j++ {
		rec_fields << RecordField{
			name:  synth_rule_name(j)
			value: synth_field_value(j)
		}
	}
	rec_fields << RecordField{
		name:  synth_mid_gap_name(0)
		value: synth_miss_value(1)
	}
	rec_fields << RecordField{
		name:  synth_mid_gap_name(pool_size / 2)
		value: synth_miss_value(2)
	}
	rec_fields << RecordField{
		name:  synth_miss_name(0)
		value: synth_miss_value(3)
	}
	rec_fields << RecordField{
		name:  clone_str('z_above_max')
		value: synth_miss_value(4)
	}

	// 1. Full RedactedRecord bit-for-bit parity (with salt).
	mut got_rec := redact_record(rec_fields, &pol, rref, salt)!
	defer {
		got_rec.destroy()
	}
	mut exp_rec := oracle_redact_record_linear(rec_fields, rules, def_xform, max_f, rref, salt)!
	defer {
		exp_rec.destroy()
	}
	assert got_rec.fields.len == exp_rec.fields.len
	assert got_rec.max_classification == exp_rec.max_classification
	assert got_rec.contains_pseudonymized == exp_rec.contains_pseudonymized
	assert got_rec.is_anonymized == exp_rec.is_anonymized
	for k := 0; k < got_rec.fields.len; k++ {
		assert got_rec.fields[k].name == exp_rec.fields[k].name
		assert got_rec.fields[k].value == exp_rec.fields[k].value
	}

	// 2. Empty-salt mid-record rejection parity (error code & category).
	mut got_empty_code := 0
	mut got_empty_cat := errors.Code.unknown
	if mut g2 := redact_record(rec_fields, &pol, rref, []u8{}) {
		g2.destroy()
	} else {
		got_empty_code = errors.code_of(err)
		got_empty_cat = errors.category_of(err)
		errors.destroy_error(err)
	}
	mut exp_empty_code := 0
	mut exp_empty_cat := errors.Code.unknown
	if mut e2 := oracle_redact_record_linear(rec_fields, rules, def_xform, max_f, rref, []u8{}) {
		e2.destroy()
	} else {
		exp_empty_code = errors.code_of(err)
		exp_empty_cat = errors.category_of(err)
		errors.destroy_error(err)
	}
	assert got_empty_code == exp_empty_code
	assert got_empty_cat == exp_empty_cat

	// 3. Mid-record empty field name rejection parity.
	mut bad_fields := []RecordField{cap: 3}
	unsafe { bad_fields.flags.set(.noslices) }
	defer {
		unsafe { bad_fields.free() }
	}
	bad_fields << RecordField{
		name:  rec_fields[0].name
		value: rec_fields[0].value
	}
	bad_fields << RecordField{
		name:  ''
		value: 'bad'
	}
	bad_fields << RecordField{
		name:  rec_fields[1].name
		value: rec_fields[1].value
	}
	if mut g3 := redact_record(bad_fields, &pol, rref, salt) {
		g3.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// 4. Full classify_schema parity.
	mut specs := []schema.FieldSpec{cap: rec_fields.len}
	unsafe { specs.flags.set(.noslices) }
	defer {
		unsafe { specs.free() }
	}
	for k := 0; k < rec_fields.len; k++ {
		specs << schema.FieldSpec{
			id:          u32(k + 1)
			name:        rec_fields[k].name
			kind:        .string_t
			requirement: .optional
		}
	}
	mut sc := schema.new_schema('law_evt', schema.SchemaVersion{ major: 1, minor: 0, patch: 0 },
		specs, schema.SchemaLimits{
			max_fields:     rec_fields.len + 8
			max_name_bytes: 64
		})!
	defer {
		sc.destroy()
	}
	got_cls := classify_schema(&sc, &pol)!
	defer {
		unsafe { got_cls.free() }
	}
	exp_cls := oracle_classify_schema_linear(&sc, rules)!
	defer {
		unsafe { exp_cls.free() }
	}
	assert got_cls.len == exp_cls.len
	for k := 0; k < got_cls.len; k++ {
		assert got_cls[k] == exp_cls[k]
	}
}

fn test_law_indexed_rule_lookup_matches_linear_first_match_oracle() ! {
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
	defer {
		red.destroy()
	}
	rref := red.ref()!
	salt := 'oracle-salt-v1'.bytes()
	defer {
		unsafe { salt.free() }
	}

	// Cover empty, single, mergesort run boundaries (15/16/17/31/32/33/64), and larger rule sets with duplicates.
	counts := [0, 1, 2, 15, 16, 17, 31, 32, 33, 64, 96]
	defer {
		unsafe { (&array(&counts)).free() }
	}
	for r_idx := 0; r_idx < counts.len; r_idx++ {
		run_privacy_oracle_round(r_idx, counts[r_idx], rref, salt)!
	}
}
