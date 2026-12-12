module privacy

import base.clock
import base.errors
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
