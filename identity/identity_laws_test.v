module identity

import base.clock
import base.errors
import observe
import security.primitives
import time

fn test_law_hs256_tamper_and_alg_confusion_immunity() ! {
	raw := []u8{len: 32, init: u8(0x71 + index)}
	defer {
		unsafe { raw.free() }
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'law-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		key.destroy()
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	issuers := ['https://idp.law.test']
	algs := [TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
	}
	mut v := new_token_verifier(VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'api.law.test'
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
	tok := sign_hs256_token(ClaimsInput{
		key_id:   'law-k1'
		sub:      'user-1'
		iss:      'https://idp.law.test'
		aud:      'api.law.test'
		tenant:   't1'
		exp_unix: 1700000600
	}, &key, 4096)!
	defer {
		unsafe { tok.free() }
	}

	// Single-byte tamper across header/payload/signature must always fail closed
	mut buf := tok.bytes()
	defer {
		unsafe { buf.free() }
	}
	positions := [2, tok.len / 2, tok.len - 2]
	defer {
		unsafe { (&array(&positions)).free() }
	}
	for pos in positions {
		orig := buf[pos]
		buf[pos] = if orig == `A` { `B` } else { `A` }
		tampered := buf.bytestr()
		if _ := v.verify_hs256(tampered, 'https://idp.law.test', &key, '') {
			assert false
		} else {
			code := errors.code_of(err)
			assert code == err_signature_invalid || code == err_invalid_token
				|| code == err_alg_rejected
			errors.destroy_error(err)
		}
		unsafe { tampered.free() }
		buf[pos] = orig
	}

	// alg=none and disallowed algs rejected
	if _ := v.verify_hs256('eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0.', 'https://idp.law.test',
		&key, '') {
		assert false
	} else {
		assert errors.code_of(err) == err_alg_rejected
		errors.destroy_error(err)
	}
}

fn test_law_revocation_permanence() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut store := new_session_store(SessionStoreConfig{
		max_sessions:    4
		default_ttl_sec: 120
		clock:           clk
		entropy:         primitives.system_entropy()
	})!
	defer {
		store.destroy()
	}
	c := Claims{
		sub:         'alice'
		iss:         'https://idp.law.test'
		aud:         'api.law.test'
		tenant:      't1'
		exp_unix:    1700001000
		initialized: true
	}
	sid := store.create(&c, 120)!
	defer {
		unsafe { sid.free() }
	}
	store.revoke(sid)!
	assert store.status(sid)! == .revoked
	// Even if clock advances past expiry, revoked remains .revoked
	mc.set_wall(clock.from_v_time(time.unix(1700002000), .manual)!)!
	assert store.status(sid)! == .revoked
}
