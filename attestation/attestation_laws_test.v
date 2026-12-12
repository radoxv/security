module attestation

import base.clock
import base.errors
import inspect
import observe
import security.primitives
import time

fn law_att_selftest(_ voidptr) ! {
	return
}

fn law_att_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn sign_law_att_hmac(key []u8, msg []u8) ![]u8 {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(key, msg, mut mac)!
	ok = true
	return mac
}

fn law_att_provider(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'law-att-sig'
		algorithm:    alg
		verify_fn:    law_att_verify
		self_test_fn: law_att_selftest
	})
}

fn test_law_unknown_not_trusted_and_freshness_nonce() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	root_prov := law_att_provider(.ecdsa_p256)!
	ev_prov := law_att_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut nonce2 := []u8{len: 16, cap: 16, init: u8(0x34)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	mut pcr1 := []u8{len: 32, cap: 32, init: u8(0x66)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe {
		root_pub.flags.set(.noslices)
		en_pub.flags.set(.noslices)
		nonce.flags.set(.noslices)
		nonce2.flags.set(.noslices)
		sess_raw.flags.set(.noslices)
		pcr0.flags.set(.noslices)
		pcr1.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			nonce2.free()
			sess_raw.free()
			pcr0.free()
			pcr1.free()
			dummy_sig.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)

	en_u := Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'CA'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1699990000
		valid_until_unix: 1700050000
		issuer_signature: dummy_sig
	}
	mut en_p := en_u.canonical_payload()!
	mut en_sig := sign_law_att_hmac(root_pub, en_p)!
	defer {
		unsafe {
			en_p.free()
			en_sig.free()
		}
	}
	en := Endorsement{
		...en_u
		issuer_signature: en_sig
	}

	mut meas1 := []Measurement{cap: 1}
	mut meas2 := []Measurement{cap: 2}
	unsafe {
		meas1.flags.set(.noslices)
		meas2.flags.set(.noslices)
	}
	meas1 << Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	meas2 << Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	meas2 << Measurement{
		register_name: 'PCR1'
		alg:           .sha256
		digest_bytes:  pcr1
	}
	defer {
		unsafe {
			meas1.free()
			meas2.free()
		}
	}

	ev_u := AttestationEvidence{
		platform:        .tpm2
		measurements:    meas1
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       dummy_sig
	}
	mut ev_p := ev_u.canonical_payload()!
	mut ev_sig := sign_law_att_hmac(en_pub, ev_p)!
	defer {
		unsafe {
			ev_p.free()
			ev_sig.free()
		}
	}
	ev := AttestationEvidence{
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
		issuer:     'CA'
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

	refs_missing := ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       meas2
	}
	refs_ok := ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       meas1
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

	// Missing expected register -> .unknown
	mut r1 := appraise(ev, endorsements, refs_missing, policy, root_prov, ev_prov)!
	defer {
		r1.destroy()
	}
	assert r1.is_unknown() && !r1.is_trusted()

	// Replay with different expected nonce -> .nonce_mismatch
	policy_n2 := AppraisalPolicy{
		...policy
		expected_nonce: nonce2
	}
	mut r2 := appraise(ev, endorsements, refs_ok, policy_n2, root_prov, ev_prov)!
	defer {
		r2.destroy()
	}
	assert r2.verdict == .nonce_mismatch

	// Advance clock past max_age_sec -> .stale
	mc.advance(500 * time.second)!
	mut r3 := appraise(ev, endorsements, refs_ok, policy, root_prov, ev_prov)!
	defer {
		r3.destroy()
	}
	assert r3.verdict == .stale

	if _ := r3.require_trusted() {
		assert false
	} else {
		errors.destroy_error(err)
	}
}
