module identity

import base.clock
import base.errors
import observe
import security.primitives
import time

fn make_test_hmac_key() !primitives.Key {
	raw := []u8{len: 32, init: u8(0x42 + index)}
	defer {
		unsafe { raw.free() }
	}
	return primitives.new_key(primitives.KeyConfig{
		key_id:      'kid-hs256-1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw)
}

fn helper_sig_self_test(self voidptr) ! {
	_ = self
}

fn helper_sig_verify_ok(self voidptr, public_key []u8, message []u8, signature []u8) !bool {
	_ = self
	_ = public_key
	_ = message
	return signature.len == 4 && signature[0] == `s` && signature[1] == `i`
		&& signature[2] == `g` && signature[3] == `1`
}

fn test_base64url_and_peek_header() ! {
	mut h := peek_header('eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJhIn0.sig', 4096)!
	defer {
		h.destroy()
	}
	assert h.alg == .hs256
	assert h.key_id == 'k1'
	h.destroy()

	// alg=none rejected
	if _ := peek_header('eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.', 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_alg_rejected
		errors.destroy_error(err)
	}

	// padding '=' rejected
	if _ := peek_header('eyJhbGciOiJIUzI1NiJ9=.eyJzdWIiOiJhIn0.sig', 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// mod 4 == 1 rejected
	if _ := peek_header('abcde.eyJzdWIiOiJhIn0.sig', 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// non-canonical trailing bits rejected ('ab' -> 2 chars, rem=2, low 4 bits of 'b' must be 0)
	if _ := peek_header('ab.eyJzdWIiOiJhIn0.sig', 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
}

fn test_hs256_sign_verify_and_errors() ! {
	mut key := make_test_hmac_key()!
	defer {
		key.destroy()
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	issuers := ['https://idp.acme.test']
	algs := [TokenAlg.hs256, TokenAlg.external_ed25519]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
	}
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 10
		max_token_bytes:    4096
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	defer {
		v.destroy()
	}

	roles := ['reader', 'writer']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-1'
		nonce:    'n-123'
		exp_unix: 1700000100
		has_nbf:  true
		nbf_unix: 1699999990
		has_iat:  true
		iat_unix: 1700000000
		roles:    roles
	}, &key, 4096)!
	defer {
		unsafe { tok.free() }
	}

	mut claims := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'n-123')!
	defer {
		claims.destroy()
	}
	assert claims.is_valid()
	assert claims.sub == 'alice'
	assert claims.roles.len == 2

	mut id := claims.to_identity()!
	defer {
		id.destroy()
	}
	assert id.is_valid()
	assert id.issuer() == 'https://idp.acme.test'
	assert id.subject() == 'alice'
	assert id.tenant_id() == 'acme'

	mut p := id.to_principal()!
	defer {
		p.destroy()
	}
	assert p.subject == 'alice'

	// Wrong nonce
	if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'wrong-nonce') {
		assert false
	} else {
		assert errors.code_of(err) == err_nonce_mismatch
		errors.destroy_error(err)
	}

	// Wrong issuer
	if _ := v.verify_hs256(tok, 'https://other.test', &key, 'n-123') {
		assert false
	} else {
		assert errors.code_of(err) == err_issuer_mismatch
		errors.destroy_error(err)
	}

	// Expired at skew boundary: exp=1700000100, skew=10 -> at 1700000110 it is expired
	mc.set_wall(clock.from_v_time(time.unix(1700000110), .manual)!)!
	if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'n-123') {
		assert false
	} else {
		assert errors.code_of(err) == err_token_expired
		errors.destroy_error(err)
	}
}

fn test_verify_with_provider_and_session_store() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	issuers := ['https://idp.acme.test']
	algs := [TokenAlg.external_ed25519]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
	}
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 0
		max_token_bytes:    4096
		require_nonce:      false
		require_jti:        false
		clock:              clk
	})!
	defer {
		v.destroy()
	}
	prov := primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'test-ed25519'
		algorithm:    .ed25519
		self_test_fn: helper_sig_self_test
		verify_fn:    helper_sig_verify_ok
	})!
	pub_k := [u8(1), 2, 3, 4]
	defer {
		unsafe { pub_k.free() }
	}
	tkey := TrustedIssuerKey{
		issuer:     'https://idp.acme.test'
		key_id:     'ed-1'
		alg:        .external_ed25519
		public_key: pub_k
	}
	// {"alg":"EdDSA","kid":"ed-1"} -> eyJhbGciOiJFZERTQSIsImtpZCI6ImVkLTEifQ
	// {"sub":"bob","iss":"https://idp.acme.test","aud":"api.acme.test","tenant":"acme","exp":1700000100}
	// -> eyJzdWIiOiJib2IiLCJpc3MiOiJodHRwczovL2lkcC5hY21lLnRlc3QiLCJhdWQiOiJhcGkuYWNtZS50ZXN0IiwidGVuYW50IjoiYWNtZSIsImV4cCI6MTcwMDAwMDEwMH0
	// "sig1" -> c2lnMQ
	tok := 'eyJhbGciOiJFZERTQSIsImtpZCI6ImVkLTEifQ.eyJzdWIiOiJib2IiLCJpc3MiOiJodHRwczovL2lkcC5hY21lLnRlc3QiLCJhdWQiOiJhcGkuYWNtZS50ZXN0IiwidGVuYW50IjoiYWNtZSIsImV4cCI6MTcwMDAwMDEwMH0.c2lnMQ'
	mut claims := v.verify_with_provider(tok, tkey, '', prov)!
	defer {
		claims.destroy()
	}
	assert claims.sub == 'bob'

	mut store := new_session_store(SessionStoreConfig{
		max_sessions:    2
		default_ttl_sec: 60
		clock:           clk
		entropy:         primitives.system_entropy()
	})!
	defer {
		store.destroy()
	}
	sid1 := store.create(&claims, 60)!
	defer {
		unsafe { sid1.free() }
	}
	assert sid1.len == 32
	assert store.status(sid1)! == .active
	mut sid_id := store.require_active(sid1)!
	defer {
		sid_id.destroy()
	}
	assert sid_id.subject() == 'bob'

	store.revoke(sid1)!
	assert store.status(sid1)! == .revoked
	if _ := store.require_active(sid1) {
		assert false
	} else {
		assert errors.code_of(err) == err_session_revoked
		errors.destroy_error(err)
	}

	sid2 := store.create(&claims, 60)!
	defer {
		unsafe { sid2.free() }
	}
	// Capacity exhausted (revoked sid1 is never evicted while sid2 is active)
	if _ := store.create(&claims, 60) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Advancing past sid2 expiry reclaims sid2 while preserving revoked sid1 permanently.
	mc.advance(61 * time.second)!
	sid3 := store.create(&claims, 60)!
	defer {
		unsafe { sid3.free() }
	}
	assert store.status(sid1)! == .revoked
	assert store.status(sid3)! == .active
}

fn test_hs256_exact_exp_zero_skew_and_retired_key_verify_only() ! {
	wall := clock.new_timestamp(1_700_000_100, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	raw := []u8{len: 32, cap: 32, init: u8(0x7c)}
	defer {
		unsafe { raw.free() }
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'rot-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		key.destroy()
	}

	// Sign two tokens while key is .active: one expiring at exact now (1_700_000_100), one later (1_700_000_200).
	tok_exact_exp := sign_hs256_token(ClaimsInput{
		key_id:   'rot-k1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-exp'
		exp_unix: 1_700_000_100
	}, &key, 1024)!
	defer {
		unsafe { tok_exact_exp.free() }
	}
	tok_valid := sign_hs256_token(ClaimsInput{
		key_id:   'rot-k1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-ok'
		exp_unix: 1_700_000_200
	}, &key, 1024)!
	defer {
		unsafe { tok_valid.free() }
	}

	// Retire key: signing new tokens MUST fail, while verifying previously signed tokens MUST succeed.
	key.retire()!
	if s_bad := sign_hs256_token(ClaimsInput{
		key_id:   'rot-k1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-new'
		exp_unix: 1_700_000_300
	}, &key, 1024)
	{
		unsafe { s_bad.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	iss := ['https://idp.acme.test']
	algs := [TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&iss)).free()
			algs.free()
		}
	}
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    iss
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 0
		max_token_bytes:    1024
		require_nonce:      false
		require_jti:        true
		clock:              clk
	})!
	defer {
		v.destroy()
	}

	// Exclusive expiry at skew == 0: now == exp MUST be rejected with err_token_expired.
	if mut c_exp := v.verify_hs256(tok_exact_exp, 'https://idp.acme.test', &key, '') {
		c_exp.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_token_expired
		errors.destroy_error(err)
	}

	// Retired key still verifies valid non-expired token.
	mut c_ok := v.verify_hs256(tok_valid, 'https://idp.acme.test', &key, '')!
	defer {
		c_ok.destroy()
	}
	assert c_ok.sub == 'alice'
}

struct SessionWorkerArgs {
mut:
	store  &SessionStore = unsafe { nil }
	claims &Claims       = unsafe { nil }
	iters  int
	ok     bool
}

fn session_store_worker(args &SessionWorkerArgs) {
	mut a := unsafe { args }
	for i := 0; i < a.iters; i++ {
		sid := a.store.create(a.claims, 60) or {
			errors.destroy_error(err)
			return
		}
		st1 := a.store.status(sid) or {
			unsafe { sid.free() }
			errors.destroy_error(err)
			return
		}
		if st1 != .active {
			unsafe { sid.free() }
			return
		}
		mut id := a.store.require_active(sid) or {
			unsafe { sid.free() }
			errors.destroy_error(err)
			return
		}
		valid_sub := id.subject() == 'alice'
		id.destroy()
		if !valid_sub {
			unsafe { sid.free() }
			return
		}
		a.store.revoke(sid) or {
			unsafe { sid.free() }
			errors.destroy_error(err)
			return
		}
		st2 := a.store.status(sid) or {
			unsafe { sid.free() }
			errors.destroy_error(err)
			return
		}
		unsafe { sid.free() }
		if st2 != .revoked {
			return
		}
	}
	a.ok = true
}

fn test_session_store_concurrent_create_check_revoke_tsan() ! {
	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut key := make_test_hmac_key()!
	defer {
		key.destroy()
	}
	tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-sess-conc'
		exp_unix: 1_700_000_500
	}, &key, 1024)!
	defer {
		unsafe { tok.free() }
	}
	iss := ['https://idp.acme.test']
	algs := [TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&iss)).free()
			algs.free()
		}
	}
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    iss
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 10
		max_token_bytes:    1024
		require_nonce:      false
		require_jti:        true
		clock:              clk
	})!
	defer {
		v.destroy()
	}
	mut claims := &Claims{}
	claims_val := v.verify_hs256(tok, 'https://idp.acme.test', &key, '') or {
		unsafe { free(claims) }
		return err
	}
	unsafe {
		*claims = claims_val
	}
	defer {
		claims.destroy()
		unsafe { free(claims) }
	}

	mut store := &SessionStore{}
	store_val := new_session_store(SessionStoreConfig{
		max_sessions:    64
		default_ttl_sec: 60
		clock:           clk
		entropy:         primitives.system_entropy()
	}) or {
		unsafe { free(store) }
		return err
	}
	unsafe {
		*store = store_val
	}
	defer {
		store.destroy()
		unsafe { free(store) }
	}

	mut w0 := &SessionWorkerArgs{
		store:  store
		claims: claims
		iters:  12
	}
	mut w1 := &SessionWorkerArgs{
		store:  store
		claims: claims
		iters:  12
	}
	mut w2 := &SessionWorkerArgs{
		store:  store
		claims: claims
		iters:  12
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn session_store_worker(w0)
	t1 := spawn session_store_worker(w1)
	t2 := spawn session_store_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
}

fn fixed_entropy_fill(mut dst []u8, _ voidptr) ! {
	for i := 0; i < dst.len; i++ {
		dst[i] = u8(0xab)
	}
}

fn sign_raw_hs256_payload(hdr_json string, pay_json string, key &primitives.Key) !string {
	hdr_bytes := unsafe { hdr_json.str.vbytes(hdr_json.len) }
	pay_bytes := unsafe { pay_json.str.vbytes(pay_json.len) }
	hdr_b64 := b64url_encode(hdr_bytes)
	pay_b64 := b64url_encode(pay_bytes)
	defer {
		unsafe {
			hdr_b64.free()
			pay_b64.free()
		}
	}
	si_len := hdr_b64.len + 1 + pay_b64.len
	mut si := []u8{len: si_len, cap: si_len}
	defer {
		unsafe { si.free() }
	}
	for i := 0; i < hdr_b64.len; i++ {
		si[i] = hdr_b64[i]
	}
	si[hdr_b64.len] = `.`
	for i := 0; i < pay_b64.len; i++ {
		si[hdr_b64.len + 1 + i] = pay_b64[i]
	}
	mut mac := []u8{len: primitives.sha256_bytes, cap: primitives.sha256_bytes}
	defer {
		unsafe { mac.free() }
	}
	primitives.hmac_sha256_with_key_into(key, si, true, mut mac)!
	sig_b64 := b64url_encode(mac)
	defer {
		unsafe { sig_b64.free() }
	}
	total_len := si_len + 1 + sig_b64.len
	mut out := []u8{len: total_len, cap: total_len}
	defer {
		unsafe { out.free() }
	}
	for i := 0; i < si_len; i++ {
		out[i] = si[i]
	}
	out[si_len] = `.`
	for i := 0; i < sig_b64.len; i++ {
		out[si_len + 1 + i] = sig_b64[i]
	}
	return out.bytestr()
}

fn test_jwt_hardening_skew_overflow_nbf_gt_exp_large_payload_and_session_collision() ! {
	mut key := make_test_hmac_key()!
	defer {
		key.destroy()
	}
	// Pre-1970 wall clock (now = -10) with nbf = max_i64 must reject without signed i64 overflow UB.
	wall_neg := clock.new_timestamp(-10, 0, 0, .utc_z, 0, .manual)!
	mut mc_neg := clock.new_manual_clock(wall_neg, 1_000)!
	defer {
		mc_neg.destroy()
	}
	clk_neg := observe.manual_clock_ref(mc_neg)!
	iss := ['https://idp.acme.test']
	algs := [TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&iss)).free()
			algs.free()
		}
	}
	mut v_neg := new_token_verifier(VerifierConfig{
		allowed_issuers:    iss
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 30
		max_token_bytes:    4096
		require_nonce:      false
		require_jti:        false
		clock:              clk_neg
	})!
	defer {
		v_neg.destroy()
	}
	tok_nbf_max := sign_raw_hs256_payload('{"alg":"HS256","typ":"JWT"}', '{"sub":"alice","iss":"https://idp.acme.test","aud":"api.acme.test","tenant":"acme","exp":9223372036854775807,"nbf":9223372036854775807}',
		&key)!
	defer {
		unsafe { tok_nbf_max.free() }
	}
	if mut c := v_neg.verify_hs256(tok_nbf_max, 'https://idp.acme.test', &key, '') {
		c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_token_not_yet_valid
		errors.destroy_error(err)
	}

	// Contradictory token with nbf > exp must be rejected even when within clock skew.
	wall := clock.new_timestamp(1_700_000_050, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    iss
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 120
		max_token_bytes:    4096
		require_nonce:      false
		require_jti:        false
		clock:              clk
	})!
	defer {
		v.destroy()
	}
	tok_nbf_gt_exp := sign_raw_hs256_payload('{"alg":"HS256","typ":"JWT"}', '{"sub":"alice","iss":"https://idp.acme.test","aud":"api.acme.test","tenant":"acme","exp":1700000000,"nbf":1700000100}',
		&key)!
	defer {
		unsafe { tok_nbf_gt_exp.free() }
	}
	if mut c := v.verify_hs256(tok_nbf_gt_exp, 'https://idp.acme.test', &key, '') {
		c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// Empty role element inside JWT payload roles array must be rejected fail-closed.
	tok_empty_role := sign_raw_hs256_payload('{"alg":"HS256","typ":"JWT"}', '{"sub":"alice","iss":"https://idp.acme.test","aud":"api.acme.test","tenant":"acme","exp":1700000500,"roles":[""]}',
		&key)!
	defer {
		unsafe { tok_empty_role.free() }
	}
	if mut c := v.verify_hs256(tok_empty_role, 'https://idp.acme.test', &key, '') {
		c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// Signing-side empty role in ClaimsInput.roles must be rejected fail-closed.
	empty_roles := ['']
	defer {
		unsafe { (&array(&empty_roles)).free() }
	}
	if bad_tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		exp_unix: 1_700_000_500
		roles:    empty_roles
	}, &key, 4096)
	{
		unsafe { bad_tok.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// Small max_bytes maps header and payload encoder limits to err_limit_exceeded.
	if bad_tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		exp_unix: 1_700_000_500
	}, &key, 16)
	{
		unsafe { bad_tok.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if bad_tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		exp_unix: 1_700_000_500
	}, &key, 80)
	{
		unsafe { bad_tok.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Invalid UTF-8 claim string maps encoder error to err_invalid_token.
	bad_utf8_bytes := [u8(0xff), u8(0xfe)]
	bad_utf8 := bad_utf8_bytes.bytestr()
	defer {
		unsafe {
			bad_utf8_bytes.free()
			bad_utf8.free()
		}
	}
	if bad_tok := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      bad_utf8
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		exp_unix: 1_700_000_500
	}, &key, 4096)
	{
		unsafe { bad_tok.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}

	// Valid JWT payload > 512 bytes (well within max_bytes = 4096) must sign and verify cleanly.
	mut big_roles := []string{cap: 40}
	unsafe { big_roles.flags.set(.noslices) }
	defer {
		unsafe { (&array(&big_roles)).free() }
	}
	for i := 0; i < 40; i++ {
		big_roles << 'department-engineering-role-entry'
	}
	tok_big := sign_hs256_token(ClaimsInput{
		key_id:   'kid-hs256-1'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		exp_unix: 1_700_000_500
		roles:    big_roles
	}, &key, 4096)!
	defer {
		unsafe { tok_big.free() }
	}
	mut c_big := v.verify_hs256(tok_big, 'https://idp.acme.test', &key, '')!
	defer {
		c_big.destroy()
	}
	assert c_big.roles.len == 40

	// SessionStore must fail closed with err_entropy_unavailable on ID collision AND preserve
	// existing expired sessions untouched when create() fails on a full store (error-atomicity).
	const_ent := primitives.custom_entropy(fixed_entropy_fill, unsafe { nil })!
	mut store := new_session_store(SessionStoreConfig{
		max_sessions:    1
		default_ttl_sec: 10
		clock:           clk
		entropy:         const_ent
	})!
	defer {
		store.destroy()
	}
	sid_first := store.create(&c_big, 10)!
	defer {
		unsafe { sid_first.free() }
	}
	assert store.status(sid_first)! == .active
	// Advance clock so sid_first is expired and store is at capacity (1/1).
	mc.advance(20 * time.second)!
	assert store.status(sid_first)! == .expired
	if sid_dup := store.create(&c_big, 60) {
		unsafe { sid_dup.free() }
		assert false
	} else {
		assert errors.code_of(err) == primitives.err_entropy_unavailable
		errors.destroy_error(err)
	}
	// Error-atomicity: failed create() must NOT have evicted sid_first.
	assert store.status(sid_first)! == .expired
}
