module main

import base.clock
import base.errors
import drift_v
import observe
import security.identity
import security.primitives
import time
import x.json2

fn make_id_drift_hmac_key() !primitives.Key {
	raw := []u8{len: 32, init: u8(0x31 + index)}
	defer {
		unsafe { raw.free() }
	}
	return primitives.new_key(primitives.KeyConfig{
		key_id:      'kid-drift-1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw)
}

fn id_drift_sig_self_test(self voidptr) ! {
	_ = self
}

fn id_drift_sig_verify(self voidptr, public_key []u8, message []u8, signature []u8) !bool {
	_ = self
	_ = public_key
	_ = message
	return signature.len == 4 && signature[0] == `s` && signature[1] == `i`
		&& signature[2] == `g` && signature[3] == `1`
}

fn make_id_drift_verifier(clk observe.ClockRef) !identity.TokenVerifier {
	issuers := ['https://idp.acme.test']
	algs := [identity.TokenAlg.hs256, identity.TokenAlg.external_ed25519]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
	}
	return identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'api.acme.test'
		allowed_algs:       algs
		max_clock_skew_sec: 10
		max_token_bytes:    4096
		require_nonce:      true
		require_jti:        false
		clock:              clk
	})
}

fn run_identity_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	match op {
		'id_hs256_roundtrip' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			mut claims := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1')!
			defer {
				claims.destroy()
			}
			mut id := claims.to_identity()!
			defer {
				id.destroy()
			}
			mut p := id.to_principal()!
			defer {
				p.destroy()
			}
			text_out = '${id.issuer()}|${id.subject()}|${id.tenant_id()}'
			bool_out = p.issuer == 'https://idp.acme.test' && p.subject == 'alice'
				&& p.tenant_id == 'acme'
		}
		'id_reject_alg_none' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.'
			if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_tampered_sig' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			mut b := tok.bytes()
			defer {
				unsafe { b.free() }
			}
			b[b.len - 2] = if b[b.len - 2] == `A` { `B` } else { `A` }
			tampered := b.bytestr()
			defer {
				unsafe { tampered.free() }
			}
			if _ := v.verify_hs256(tampered, 'https://idp.acme.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_wrong_issuer' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			if _ := v.verify_hs256(tok, 'https://evil.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_wrong_audience' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'other.aud.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_expired' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000050
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			mc.set_wall(clock.from_v_time(time.unix(1700000060), .manual)!)!
			if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_nonce_mismatch' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-2') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_session_revoke_and_expiry' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000500
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			mut claims := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1')!
			defer {
				claims.destroy()
			}
			mut store := identity.new_session_store(identity.SessionStoreConfig{
				max_sessions:    4
				default_ttl_sec: 100
				clock:           clk
				entropy:         primitives.system_entropy()
			})!
			defer {
				store.destroy()
			}
			sid_exp := store.create(&claims, 10)!
			defer {
				unsafe { sid_exp.free() }
			}
			sid_rev := store.create(&claims, 100)!
			defer {
				unsafe { sid_rev.free() }
			}
			store.revoke(sid_rev)!
			mc.set_wall(clock.from_v_time(time.unix(1700000020), .manual)!)!
			bool_out = store.status(sid_exp)! == .expired
			bool_sec = store.status(sid_rev)! == .revoked
			status = 'revoked'
			if _ := store.require_active(sid_rev) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_reject_not_yet_valid' {
			mut key := make_id_drift_hmac_key()!
			defer {
				key.destroy()
			}
			mut v := make_id_drift_verifier(clk)!
			defer {
				v.destroy()
			}
			tok := identity.sign_hs256_token(identity.ClaimsInput{
				key_id:   'kid-drift-1'
				sub:      'alice'
				iss:      'https://idp.acme.test'
				aud:      'api.acme.test'
				tenant:   'acme'
				nonce:    'nonce-1'
				exp_unix: 1700000500
				has_nbf:  true
				nbf_unix: 1700000100
			}, &key, 4096)!
			defer {
				unsafe { tok.free() }
			}
			if _ := v.verify_hs256(tok, 'https://idp.acme.test', &key, 'nonce-1') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'id_verify_with_provider_issuer_bound' {
			issuers := ['https://idp.acme.test']
			algs := [identity.TokenAlg.external_ed25519]
			defer {
				unsafe {
					(&array(&issuers)).free()
					(&array(&algs)).free()
				}
			}
			mut v := identity.new_token_verifier(identity.VerifierConfig{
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
				name:         'drift-ed25519'
				algorithm:    .ed25519
				self_test_fn: id_drift_sig_self_test
				verify_fn:    id_drift_sig_verify
			})!
			pub_k := [u8(1), 2, 3, 4]
			defer {
				unsafe { pub_k.free() }
			}
			tkey := identity.TrustedIssuerKey{
				issuer:     'https://idp.acme.test'
				key_id:     'ed-1'
				alg:        .external_ed25519
				public_key: pub_k
			}
			tok := 'eyJhbGciOiJFZERTQSIsImtpZCI6ImVkLTEifQ.eyJzdWIiOiJib2IiLCJpc3MiOiJodHRwczovL2lkcC5hY21lLnRlc3QiLCJhdWQiOiJhcGkuYWNtZS50ZXN0IiwidGVuYW50IjoiYWNtZSIsImV4cCI6MTcwMDAwMDEwMH0.c2lnMQ'
			mut claims := v.verify_with_provider(tok, tkey, '', prov)!
			defer {
				claims.destroy()
			}
			mut id := claims.to_identity()!
			defer {
				id.destroy()
			}
			text_out = '${id.issuer()}|${id.subject()}'
			bool_out = id.is_valid()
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
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_identity_contract() ! {
	cases := [
		'hs256-sign-verify-and-identity-mapping',
		'jwt-alg-none-rejected',
		'jwt-tampered-signature-rejected',
		'jwt-issuer-mismatch-rejected',
		'jwt-audience-mismatch-rejected',
		'jwt-expired-token-rejected',
		'jwt-nonce-mismatch-rejected',
		'session-store-expiry-and-permanent-revocation',
		'jwt-not-yet-valid-rejected',
		'jwt-external-provider-verifies-issuer-bound-key',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-identity'
		test:     'tools.drift.tests.security_identity_drift_test#test_security_identity_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_identity_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
