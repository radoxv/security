module attestation

import base.clock
import base.errors
import inspect
import observe
import security.primitives
import time

fn att_test_selftest(_ voidptr) ! {
	return
}

fn att_test_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_att_provider(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'test-att-sig'
		algorithm:    alg
		verify_fn:    att_test_verify
		self_test_fn: att_test_selftest
	})
}

fn sign_endorsement(root_pub []u8, en Endorsement) ![]u8 {
	mut p := en.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(root_pub, p, mut mac)!
	ok = true
	return mac
}

fn sign_evidence(en_pub []u8, ev AttestationEvidence) ![]u8 {
	mut p := ev.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(en_pub, p, mut mac)!
	ok = true
	return mac
}

fn test_attestation_trusted_and_canonical_order() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	root_prov := make_att_provider(.ecdsa_p256)!
	ev_prov := make_att_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut mrtd := []u8{len: 48, cap: 48, init: u8(0x55)}
	mut rtmr0 := []u8{len: 48, cap: 48, init: u8(0x66)}
	unsafe {
		root_pub.flags.set(.noslices)
		en_pub.flags.set(.noslices)
		nonce.flags.set(.noslices)
		sess_raw.flags.set(.noslices)
		mrtd.flags.set(.noslices)
		rtmr0.flags.set(.noslices)
	}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			sess_raw.free()
			mrtd.free()
			rtmr0.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)

	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe { dummy_sig.flags.set(.noslices) }
	defer {
		unsafe { dummy_sig.free() }
	}

	en_unsigned := Endorsement{
		id:               'en-1'
		root_id:          'root-intel'
		issuer:           'Intel-CA'
		platform:         .intel_tdx
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1699990000
		valid_until_unix: 1700010000
		issuer_signature: dummy_sig
	}
	mut en_sig := sign_endorsement(root_pub, en_unsigned)!
	defer {
		unsafe { en_sig.free() }
	}
	en := Endorsement{
		...en_unsigned
		issuer_signature: en_sig
	}

	mut meas_a := []Measurement{cap: 2}
	mut meas_b := []Measurement{cap: 2}
	unsafe {
		meas_a.flags.set(.noslices)
		meas_b.flags.set(.noslices)
	}
	meas_a << Measurement{
		register_name: 'RTMR0'
		alg:           .sha384
		digest_bytes:  rtmr0
	}
	meas_a << Measurement{
		register_name: 'MRTD'
		alg:           .sha384
		digest_bytes:  mrtd
	}
	meas_b << Measurement{
		register_name: 'MRTD'
		alg:           .sha384
		digest_bytes:  mrtd
	}
	meas_b << Measurement{
		register_name: 'RTMR0'
		alg:           .sha384
		digest_bytes:  rtmr0
	}
	defer {
		unsafe {
			meas_a.free()
			meas_b.free()
		}
	}

	ev_a := AttestationEvidence{
		platform:        .intel_tdx
		measurements:    meas_a
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       dummy_sig
	}
	ev_b := AttestationEvidence{
		...ev_a
		measurements: meas_b
	}
	mut ca := ev_a.canonical_payload()!
	mut cb := ev_b.canonical_payload()!
	defer {
		unsafe {
			ca.free()
			cb.free()
		}
	}
	assert ca == cb

	mut ev_sig := sign_evidence(en_pub, ev_a)!
	defer {
		unsafe { ev_sig.free() }
	}
	ev := AttestationEvidence{
		...ev_a
		signature: ev_sig
	}

	mut endorsements := []Endorsement{cap: 1}
	mut platforms := []TeePlatform{cap: 1}
	mut roots := []TrustedEndorsementRoot{cap: 1}
	unsafe {
		endorsements.flags.set(.noslices)
		platforms.flags.set(.noslices)
		roots.flags.set(.noslices)
	}
	endorsements << en
	platforms << .intel_tdx
	roots << TrustedEndorsementRoot{
		id:         'root-intel'
		issuer:     'Intel-CA'
		platform:   .intel_tdx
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

	refs := ReferenceValues{
		policy_version: 'v1'
		platform:       .intel_tdx
		expected:       meas_b
	}
	policy := AppraisalPolicy{
		policy_version:      'v1'
		allowed_platforms:   platforms
		endorsement_roots:   roots
		expected_nonce:      nonce
		expected_session:    sess
		max_age_sec:         300
		max_future_skew_sec: 30
		clock:               clk_ref
	}

	mut res := appraise(ev, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		res.destroy()
	}
	assert res.is_trusted()
	assert !res.is_unknown()
	assert !res.protects_all_side_channels
	assert res.matched_measurements == 2
	assert res.total_expected == 2
	res.require_trusted()!
}

fn test_attestation_unknown_and_rejections() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	root_prov := make_att_provider(.ecdsa_p256)!
	ev_prov := make_att_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut bad_nonce := []u8{len: 16, cap: 16, init: u8(0x99)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe {
		root_pub.flags.set(.noslices)
		en_pub.flags.set(.noslices)
		nonce.flags.set(.noslices)
		bad_nonce.flags.set(.noslices)
		sess_raw.flags.set(.noslices)
		pcr0.flags.set(.noslices)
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
			dummy_sig.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)

	en_u := Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'TPM-CA'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1699990000
		valid_until_unix: 1700010000
		issuer_signature: dummy_sig
	}
	mut en_sig := sign_endorsement(root_pub, en_u)!
	defer {
		unsafe { en_sig.free() }
	}
	en := Endorsement{
		...en_u
		issuer_signature: en_sig
	}

	mut meas := []Measurement{cap: 1}
	unsafe { meas.flags.set(.noslices) }
	meas << Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	defer {
		unsafe { meas.free() }
	}

	ev_u := AttestationEvidence{
		platform:        .tpm2
		measurements:    meas
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       dummy_sig
	}
	mut ev_sig := sign_evidence(en_pub, ev_u)!
	defer {
		unsafe { ev_sig.free() }
	}
	ev := AttestationEvidence{
		...ev_u
		signature: ev_sig
	}

	mut endorsements := []Endorsement{cap: 1}
	mut empty_endorsements := []Endorsement{}
	mut platforms := []TeePlatform{cap: 1}
	mut roots := []TrustedEndorsementRoot{cap: 1}
	unsafe {
		endorsements.flags.set(.noslices)
		platforms.flags.set(.noslices)
		roots.flags.set(.noslices)
	}
	endorsements << en
	platforms << .tpm2
	roots << TrustedEndorsementRoot{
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
	refs := ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       meas
	}
	policy := AppraisalPolicy{
		policy_version:      'v1'
		allowed_platforms:   platforms
		endorsement_roots:   roots
		expected_nonce:      nonce
		expected_session:    sess
		max_age_sec:         300
		max_future_skew_sec: 30
		clock:               clk_ref
	}

	mut r_unk := appraise(ev, empty_endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_unk.destroy()
	}
	assert r_unk.is_unknown() && !r_unk.is_trusted()
	if _ := r_unk.require_trusted() {
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_verdict
		errors.destroy_error(err)
	}

	ev_bad_nonce := AttestationEvidence{
		...ev
		nonce: bad_nonce
	}
	mut r_nm := appraise(ev_bad_nonce, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_nm.destroy()
	}
	assert r_nm.verdict == .nonce_mismatch
}

fn test_attestation_future_skew_overflow_and_tamper_resistance() ! {
	// Pre-1970 wall clock (now = -10) with issued_at_unix = max_i64 must return .future_timestamp without signed overflow UB.
	wall_neg := clock.new_timestamp(-10, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall_neg, 1_000)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	root_prov := make_att_provider(.ecdsa_p256)!
	ev_prov := make_att_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe {
		root_pub.flags.set(.noslices)
		en_pub.flags.set(.noslices)
		nonce.flags.set(.noslices)
		sess_raw.flags.set(.noslices)
		pcr0.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			sess_raw.free()
			pcr0.free()
			dummy_sig.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)
	mut meas := []Measurement{cap: 1}
	unsafe { meas.flags.set(.noslices) }
	meas << Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	defer {
		unsafe { meas.free() }
	}
	en_u := Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'TPM-CA'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1
		valid_until_unix: 1700010000
		issuer_signature: dummy_sig
	}
	mut en_sig := sign_endorsement(root_pub, en_u)!
	defer {
		unsafe { en_sig.free() }
	}
	en := Endorsement{
		...en_u
		issuer_signature: en_sig
	}
	ev_u := AttestationEvidence{
		platform:        .tpm2
		measurements:    meas
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  max_i64
		endorsement_id:  'en-1'
		signature:       dummy_sig
	}
	mut ev_sig := sign_evidence(en_pub, ev_u)!
	defer {
		unsafe { ev_sig.free() }
	}
	ev_future := AttestationEvidence{
		...ev_u
		signature: ev_sig
	}
	mut endorsements := []Endorsement{cap: 1}
	mut platforms := []TeePlatform{cap: 1}
	mut roots := []TrustedEndorsementRoot{cap: 1}
	unsafe {
		endorsements.flags.set(.noslices)
		platforms.flags.set(.noslices)
		roots.flags.set(.noslices)
	}
	endorsements << en
	platforms << .tpm2
	roots << TrustedEndorsementRoot{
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
	refs := ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       meas
	}
	policy := AppraisalPolicy{
		policy_version:      'v1'
		allowed_platforms:   platforms
		endorsement_roots:   roots
		expected_nonce:      nonce
		expected_session:    sess
		max_age_sec:         300
		max_future_skew_sec: 30
		clock:               clk_ref
	}
	mut res := appraise(ev_future, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		res.destroy()
	}
	assert res.verdict == .future_timestamp
	assert !res.is_trusted()
	if _ := res.require_trusted() {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_or_future
		errors.destroy_error(err)
	}

	// Tamper resistance under normal wall clock: endorsement sig, revocation, evidence sig, and measurement digest.
	mc.set_wall(clock.from_v_time(time.unix(1_700_000_100), .manual)!)!
	ev_ok_u := AttestationEvidence{
		...ev_u
		issued_at_unix: 1_700_000_050
	}
	mut ev_ok_sig := sign_evidence(en_pub, ev_ok_u)!
	defer {
		unsafe { ev_ok_sig.free() }
	}
	ev_ok := AttestationEvidence{
		...ev_ok_u
		signature: ev_ok_sig
	}
	mut r_ok := appraise(ev_ok, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_ok.destroy()
	}
	assert r_ok.is_trusted()

	// 1. Tampered endorsement signature -> .endorsement_invalid
	mut bad_en_sig := []u8{len: en_sig.len, cap: en_sig.len}
	unsafe { bad_en_sig.flags.set(.noslices) }
	defer {
		unsafe { bad_en_sig.free() }
	}
	for i := 0; i < en_sig.len; i++ {
		bad_en_sig[i] = en_sig[i]
	}
	bad_en_sig[0] ^= u8(0x01)
	mut bad_endorsements := []Endorsement{cap: 1}
	unsafe { bad_endorsements.flags.set(.noslices) }
	bad_endorsements << Endorsement{
		...en
		issuer_signature: bad_en_sig
	}
	defer {
		unsafe { bad_endorsements.free() }
	}
	mut r_bad_en := appraise(ev_ok, bad_endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_bad_en.destroy()
	}
	assert r_bad_en.verdict == .endorsement_invalid
	if _ := r_bad_en.require_trusted() {
		assert false
	} else {
		assert errors.code_of(err) == err_endorsement_invalid
		errors.destroy_error(err)
	}

	// 2. Revoked endorsement -> .endorsement_invalid
	revoked := ['en-1']
	defer {
		unsafe { (&array(&revoked)).free() }
	}
	pol_rev := AppraisalPolicy{
		...policy
		revoked_endorsement_ids: revoked
	}
	mut r_rev := appraise(ev_ok, endorsements, refs, pol_rev, root_prov, ev_prov)!
	defer {
		r_rev.destroy()
	}
	assert r_rev.verdict == .endorsement_invalid

	// 3. Tampered evidence signature -> .untrusted
	mut bad_ev_sig := []u8{len: ev_ok_sig.len, cap: ev_ok_sig.len}
	unsafe { bad_ev_sig.flags.set(.noslices) }
	defer {
		unsafe { bad_ev_sig.free() }
	}
	for i := 0; i < ev_ok_sig.len; i++ {
		bad_ev_sig[i] = ev_ok_sig[i]
	}
	bad_ev_sig[0] ^= u8(0x80)
	ev_bad_sig := AttestationEvidence{
		...ev_ok
		signature: bad_ev_sig
	}
	mut r_bad_sig := appraise(ev_bad_sig, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_bad_sig.destroy()
	}
	assert r_bad_sig.verdict == .untrusted
	if _ := r_bad_sig.require_trusted() {
		assert false
	} else {
		assert errors.code_of(err) == err_untrusted
		errors.destroy_error(err)
	}

	// 4. Signed evidence with tampered measurement digest -> .untrusted
	mut bad_pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	unsafe { bad_pcr0.flags.set(.noslices) }
	defer {
		unsafe { bad_pcr0.free() }
	}
	bad_pcr0[31] ^= u8(0x01)
	mut bad_meas := []Measurement{cap: 1}
	unsafe { bad_meas.flags.set(.noslices) }
	bad_meas << Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  bad_pcr0
	}
	defer {
		unsafe { bad_meas.free() }
	}
	ev_bad_meas_u := AttestationEvidence{
		...ev_ok_u
		measurements: bad_meas
	}
	mut ev_bad_meas_sig := sign_evidence(en_pub, ev_bad_meas_u)!
	defer {
		unsafe { ev_bad_meas_sig.free() }
	}
	ev_bad_meas := AttestationEvidence{
		...ev_bad_meas_u
		signature: ev_bad_meas_sig
	}
	mut r_bad_meas := appraise(ev_bad_meas, endorsements, refs, policy, root_prov, ev_prov)!
	defer {
		r_bad_meas.destroy()
	}
	assert r_bad_meas.verdict == .untrusted && r_bad_meas.matched_measurements == 0
}
