module main

import base.clock
import base.errors
import drift_v
import inspect
import observe
import security.attestation
import security.primitives
import time
import x.json2

fn att_drift_selftest(_ voidptr) ! {
	return
}

fn att_drift_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_att_drift_provider(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'drift-att-sig'
		algorithm:    alg
		verify_fn:    att_drift_verify
		self_test_fn: att_drift_selftest
	})
}

fn sign_att_endorsement(root_pub []u8, en attestation.Endorsement) ![]u8 {
	mut p := en.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	_ = primitives.hmac_sha256_into(root_pub, p, mut mac)!
	return mac
}

fn sign_att_evidence(en_pub []u8, ev attestation.AttestationEvidence) ![]u8 {
	mut p := ev.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	_ = primitives.hmac_sha256_into(en_pub, p, mut mac)!
	return mac
}

fn run_attestation_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut bool_out := false
	mut bool_sec := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	root_prov := make_att_drift_provider(.ecdsa_p256)!
	ev_prov := make_att_drift_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut bad_nonce := []u8{len: 16, cap: 16, init: u8(0x99)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	mut pcr0_bad := []u8{len: 32, cap: 32, init: u8(0xaa)}
	mut pcr1 := []u8{len: 32, cap: 32, init: u8(0x66)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe {
		root_pub.flags.set(.noslices)
		en_pub.flags.set(.noslices)
		nonce.flags.set(.noslices)
		bad_nonce.flags.set(.noslices)
		sess_raw.flags.set(.noslices)
		pcr0.flags.set(.noslices)
		pcr0_bad.flags.set(.noslices)
		pcr1.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			bad_nonce.free()
			sess_raw.free()
			pcr0.free()
			pcr0_bad.free()
			pcr1.free()
			dummy_sig.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)

	en_u := attestation.Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'TPM-CA'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1699990000
		valid_until_unix: 1700050000
		issuer_signature: dummy_sig
	}
	mut en_sig := sign_att_endorsement(root_pub, en_u)!
	defer {
		unsafe { en_sig.free() }
	}
	en := attestation.Endorsement{
		...en_u
		issuer_signature: en_sig
	}

	mut meas1 := []attestation.Measurement{cap: 1}
	mut meas2 := []attestation.Measurement{cap: 2}
	mut meas_bad := []attestation.Measurement{cap: 1}
	unsafe {
		meas1.flags.set(.noslices)
		meas2.flags.set(.noslices)
		meas_bad.flags.set(.noslices)
	}
	meas1 << attestation.Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	meas2 << attestation.Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	meas2 << attestation.Measurement{
		register_name: 'PCR1'
		alg:           .sha256
		digest_bytes:  pcr1
	}
	meas_bad << attestation.Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0_bad
	}
	defer {
		unsafe {
			meas1.free()
			meas2.free()
			meas_bad.free()
		}
	}

	ev_u := attestation.AttestationEvidence{
		platform:        .tpm2
		measurements:    meas1
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       dummy_sig
	}
	mut ev_sig := sign_att_evidence(en_pub, ev_u)!
	defer {
		unsafe { ev_sig.free() }
	}
	ev := attestation.AttestationEvidence{
		...ev_u
		signature: ev_sig
	}

	mut endorsements := []attestation.Endorsement{cap: 1}
	mut empty_endorsements := []attestation.Endorsement{}
	mut platforms := []attestation.TeePlatform{cap: 1}
	mut roots := []attestation.TrustedEndorsementRoot{cap: 1}
	unsafe {
		endorsements.flags.set(.noslices)
		platforms.flags.set(.noslices)
		roots.flags.set(.noslices)
	}
	endorsements << en
	platforms << .tpm2
	roots << attestation.TrustedEndorsementRoot{
		id:         'root-1'
		issuer:     'TPM-CA'
		platform:   .tpm2
		algorithm:  .ecdsa_p256
		public_key: root_pub
	}
	defer {
		unsafe {
			endorsements.free()
			platforms.free()
			roots.free()
		}
	}

	refs := attestation.ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       meas1
	}
	policy := attestation.AppraisalPolicy{
		policy_version:      'v1'
		allowed_platforms:   platforms
		endorsement_roots:   roots
		expected_nonce:      nonce
		expected_session:    sess
		max_age_sec:         300
		max_future_skew_sec: 30
		clock:               clk_ref
	}

	match op {
		'att_appraise_trusted' {
			mut res := attestation.appraise(ev, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
			bool_sec = res.protects_all_side_channels
		}
		'att_missing_endorsement_unknown' {
			mut res := attestation.appraise(ev, empty_endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
			bool_sec = res.is_unknown()
		}
		'att_missing_register_unknown' {
			refs_m2 := attestation.ReferenceValues{
				policy_version: 'v1'
				platform:       .tpm2
				expected:       meas2
			}
			mut res := attestation.appraise(ev, endorsements, refs_m2, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
			bool_sec = res.is_unknown()
		}
		'att_nonce_mismatch' {
			ev_nm := attestation.AttestationEvidence{
				...ev
				nonce: bad_nonce
			}
			mut res := attestation.appraise(ev_nm, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_stale_evidence' {
			ev_st := attestation.AttestationEvidence{
				...ev
				issued_at_unix: 1699999000
			}
			mut res := attestation.appraise(ev_st, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_revoked_endorsement' {
			rev_ids := ['en-1']
			defer {
				unsafe { (&array(&rev_ids)).free() }
			}
			pol_rev := attestation.AppraisalPolicy{
				...policy
				revoked_endorsement_ids: rev_ids
			}
			mut res := attestation.appraise(ev, endorsements, refs, pol_rev, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_measurement_mismatch' {
			ev_mm_u := attestation.AttestationEvidence{
				...ev_u
				measurements: meas_bad
			}
			mut mm_sig := sign_att_evidence(en_pub, ev_mm_u)!
			defer {
				unsafe { mm_sig.free() }
			}
			ev_mm := attestation.AttestationEvidence{
				...ev_mm_u
				signature: mm_sig
			}
			mut res := attestation.appraise(ev_mm, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_policy_version_mismatch' {
			refs_v2 := attestation.ReferenceValues{
				...refs
				policy_version: 'v2'
			}
			if mut res := attestation.appraise(ev, endorsements, refs_v2, policy, root_prov,
				ev_prov)
			{
				res.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'att_bad_sig_matching_measurements' {
			ev_bs := attestation.AttestationEvidence{
				...ev
				signature: dummy_sig
			}
			mut res := attestation.appraise(ev_bs, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_future_timestamp' {
			ev_ft := attestation.AttestationEvidence{
				...ev
				issued_at_unix: 1700000200
			}
			mut res := attestation.appraise(ev_ft, endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_bad_endorsement_root_sig' {
			mut bad_ens := []attestation.Endorsement{cap: 1}
			unsafe { bad_ens.flags.set(.noslices) }
			bad_ens << en_u
			defer {
				unsafe { bad_ens.free() }
			}
			mut res := attestation.appraise(ev, bad_ens, refs, policy, root_prov, ev_prov)!
			defer {
				res.destroy()
			}
			status = res.verdict.str()
			bool_out = res.is_trusted()
		}
		'att_require_trusted_unknown' {
			mut res := attestation.appraise(ev, empty_endorsements, refs, policy, root_prov,
				ev_prov)!
			defer {
				res.destroy()
			}
			if _ := res.require_trusted() {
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
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_attestation_contract() ! {
	cases := [
		'valid-evidence-appraises-trusted-and-discloses-side-channels',
		'missing-endorsement-yields-unknown-distinct-from-trusted',
		'missing-expected-register-yields-unknown',
		'nonce-mismatch-rejected',
		'stale-evidence-rejected',
		'revoked-endorsement-rejected',
		'measurement-mismatch-yields-untrusted',
		'policy-version-mismatch-fails-closed',
		'bad-evidence-signature-with-matching-measurements-untrusted',
		'future-timestamp-beyond-skew-rejected',
		'unverified-endorsement-root-signature-invalid',
		'require-trusted-fails-closed-on-unknown-verdict',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-attestation'
		test:     'tools.drift.tests.security_attestation_drift_test#test_security_attestation_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_attestation_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
