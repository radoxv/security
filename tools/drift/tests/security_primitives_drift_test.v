module main

import base.errors
import drift_v
import security.primitives
import x.json2

fn bytes_to_hex(b []u8) string {
	mut out := []u8{len: b.len * 2, cap: b.len * 2}
	defer {
		unsafe { out.free() }
	}
	digits := '0123456789abcdef'
	for i := 0; i < b.len; i++ {
		out[i * 2] = digits[b[i] >> 4]
		out[i * 2 + 1] = digits[b[i] & 0x0f]
	}
	return out.bytestr()
}

fn drift_fail_entropy(mut dst []u8, user_data voidptr) ! {
	_ = dst
	_ = user_data
	return errors.new_literal(primitives.err_entropy_unavailable, .unavailable, 'injected failure')
}

fn drift_aead_self_test(self voidptr) ! {
	_ = self
}

fn drift_aead_seal(self voidptr, key []u8, nonce []u8, plaintext []u8, aad []u8, mut dst []u8) !int {
	_ = self
	for i := 0; i < plaintext.len; i++ {
		dst[i] = plaintext[i] ^ key[i % key.len] ^ nonce[i % nonce.len]
	}
	mut tag := u8(0xa5)
	for b in key {
		tag ^= b
	}
	for b in nonce {
		tag ^= b
	}
	for b in aad {
		tag ^= b
	}
	for b in plaintext {
		tag ^= b
	}
	for i := 0; i < 16; i++ {
		dst[plaintext.len + i] = tag ^ u8(i)
	}
	return plaintext.len + 16
}

fn drift_aead_open(self voidptr, key []u8, nonce []u8, ciphertext []u8, aad []u8, mut dst []u8) !int {
	_ = self
	pt_len := ciphertext.len - 16
	for i := 0; i < pt_len; i++ {
		dst[i] = ciphertext[i] ^ key[i % key.len] ^ nonce[i % nonce.len]
	}
	mut tag := u8(0xa5)
	for b in key {
		tag ^= b
	}
	for b in nonce {
		tag ^= b
	}
	for b in aad {
		tag ^= b
	}
	for i := 0; i < pt_len; i++ {
		tag ^= dst[i]
	}
	for i := 0; i < 16; i++ {
		if ciphertext[pt_len + i] != (tag ^ u8(i)) {
			return errors.new_literal(primitives.err_auth_failed, .corrupt, 'bad tag')
		}
	}
	return pt_len
}

fn drift_sig_self_test(self voidptr) ! {
	_ = self
}

fn drift_sig_verify(self voidptr, public_key []u8, message []u8, signature []u8) !bool {
	_ = self
	_ = public_key
	_ = message
	_ = signature
	return true
}

fn run_primitives_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	match op {
		'prim_sig_provider_reject_short_slh_dsa' {
			p := primitives.open_signature_provider(primitives.SignatureProviderRef{
				name:         'mock-slh-dsa'
				algorithm:    .slh_dsa_sha2_128f
				verify_fn:    fn (_ voidptr, _ []u8, _ []u8, _ []u8) !bool {
					return true
				}
				self_test_fn: drift_aead_self_test
			})!
			pk := []u8{len: 32}
			sig := [u8(0x5a)]
			defer {
				unsafe {
					pk.free()
					sig.free()
				}
			}
			if _ := p.verify(pk, []u8{}, sig) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prim_zeroize_borrowed_view' {
			mut buf := [u8(0xa5), 0xa5, 0xa5, 0xa5]
			defer {
				unsafe { buf.free() }
			}
			mut view := unsafe { buf[1..3] }
			// Also model a borrowed header with spare backed capacity.
			unsafe { view.cap = buf.cap - 1 }
			primitives.zeroize_bytes(mut view)
			hex_out = buf.hex()
		}
		'prim_builtin_kat' {
			primitives.run_builtin_kat()!
			bool_out = primitives.is_fips_validated_module()
			bool_sec = primitives.has_builtin_production_aead()
		}
		'prim_sha512_sha384_abc' {
			arg := ctx.when_str(case_id, 'text_arg')!
			arg_bytes := arg.bytes()
			defer {
				unsafe { arg_bytes.free() }
			}
			mut d512 := []u8{len: primitives.sha512_bytes, cap: primitives.sha512_bytes}
			defer {
				unsafe { d512.free() }
			}
			_ = primitives.sha512_into(arg_bytes, mut d512)!
			hex_out = bytes_to_hex(d512)

			mut d384 := []u8{len: primitives.sha384_bytes, cap: primitives.sha384_bytes}
			defer {
				unsafe { d384.free() }
			}
			_ = primitives.sha384_into(arg_bytes, mut d384)!
			text_out = bytes_to_hex(d384)
		}
		'prim_hmac_hkdf_kat' {
			hkey := 'Jefe'.bytes()
			hdata := 'what do ya want for nothing?'.bytes()
			defer {
				unsafe {
					hkey.free()
					hdata.free()
				}
			}
			mut hout := []u8{len: primitives.hmac_sha256_bytes, cap: primitives.hmac_sha256_bytes}
			defer {
				unsafe { hout.free() }
			}
			_ = primitives.hmac_sha256_into(hkey, hdata, mut hout)!
			hex_out = bytes_to_hex(hout)

			ikm := [u8(0x0b), 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
				0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b]!
			salt := [u8(0x00), 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
				0x0c]!
			info := [u8(0xf0), 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9]!
			mut okm := []u8{len: 42, cap: 42}
			defer {
				unsafe { okm.free() }
			}
			_ = primitives.hkdf_sha256_into(salt[..], ikm[..], info[..], mut okm)!
			text_out = bytes_to_hex(okm)
		}
		'prim_legacy_alg_rejected' {
			if _ := primitives.validate_algorithm(.legacy_md5, .standard_approved_only) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prim_nonce_guard_lifecycle' {
			lim := u64(ctx.when_int(case_id, 'int_limit')!)
			mut g := primitives.new_nonce_guard(primitives.NonceGuardConfig{
				key_id: 'k-drift'
				policy: primitives.NoncePolicy{
					mode:            .monotonic_counter_96
					max_messages:    lim
					rekey_threshold: lim
				}
			})!
			defer {
				g.destroy()
			}
			mut n1 := []u8{len: 12, cap: 12}
			mut n2 := []u8{len: 12, cap: 12}
			defer {
				unsafe {
					n1.free()
					n2.free()
				}
			}
			_ = g.next_nonce_into(mut n1)!
			_ = g.next_nonce_into(mut n2)!
			bool_out = g.needs_rekey()
			bool_sec = !primitives.constant_time_equal(n1, n2)
			if _ := g.next_nonce_into(mut n1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(g.issued_count())
		}
		'prim_random_nonce_birthday_cap' {
			if _ := primitives.new_nonce_guard(primitives.NonceGuardConfig{
				key_id:  'k-bday'
				policy:  primitives.NoncePolicy{
					mode:            .random_96_bounded
					max_messages:    primitives.random_nonce_96_max_messages + 1
					rekey_threshold: 1
				}
				entropy: primitives.system_entropy()
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prim_entropy_failure' {
			src := primitives.custom_entropy(drift_fail_entropy, unsafe { nil })!
			mut dst := []u8{len: 16, cap: 16}
			defer {
				unsafe { dst.free() }
			}
			if _ := src.fill_into(mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prim_aead_provider_seal_open' {
			prov := primitives.open_aead_provider(primitives.AeadProviderRef{
				name:         'drift-aead'
				algorithm:    .aes_256_gcm
				tag_bytes:    16
				nonce_bytes:  12
				seal_fn:      drift_aead_seal
				open_fn:      drift_aead_open
				self_test_fn: drift_aead_self_test
			})!
			raw := []u8{len: 32, init: u8(0x22)}
			defer {
				unsafe { raw.free() }
			}
			mut k := primitives.new_key(primitives.KeyConfig{
				key_id:      'ak1'
				algorithm:   .aes_256_gcm
				usage:       .aead_seal_open
				policy_mode: .standard_approved_only
			}, raw)!
			defer {
				k.destroy()
			}
			nonce := []u8{len: 12, init: u8(0x01)}
			pt := 'secret-msg'.bytes()
			aad := 'aad'.bytes()
			mut ct := []u8{len: pt.len + 16, cap: pt.len + 16}
			mut out := []u8{len: pt.len, cap: pt.len}
			defer {
				unsafe {
					nonce.free()
					pt.free()
					aad.free()
					ct.free()
					out.free()
				}
			}
			n := prov.seal_into(&k, nonce, pt, aad, mut ct)!
			m := prov.open_into(&k, nonce, ct, aad, mut out)!
			bool_out = n == pt.len + 16 && m == pt.len
			bool_sec = primitives.constant_time_equal(out, pt)
		}
		'prim_aead_retired_key_seal' {
			prov := primitives.open_aead_provider(primitives.AeadProviderRef{
				name:         'drift-aead'
				algorithm:    .aes_256_gcm
				tag_bytes:    16
				nonce_bytes:  12
				seal_fn:      drift_aead_seal
				open_fn:      drift_aead_open
				self_test_fn: drift_aead_self_test
			})!
			raw := []u8{len: 32, init: u8(0x22)}
			defer {
				unsafe { raw.free() }
			}
			mut k := primitives.new_key(primitives.KeyConfig{
				key_id:      'ak-ret'
				algorithm:   .aes_256_gcm
				usage:       .aead_seal_open
				policy_mode: .standard_approved_only
			}, raw)!
			defer {
				k.destroy()
			}
			k.retire()!
			nonce := []u8{len: 12, init: u8(0x01)}
			pt := 'hi'.bytes()
			mut ct := []u8{len: pt.len + 16, cap: pt.len + 16}
			defer {
				unsafe {
					nonce.free()
					pt.free()
					ct.free()
				}
			}
			if _ := prov.seal_into(&k, nonce, pt, []u8{}, mut ct) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prim_sha512_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := primitives.sha512_into([]u8{}, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'prim_aead_open_auth_failed_atomic' {
			prov := primitives.open_aead_provider(primitives.AeadProviderRef{
				name:         'drift-aead'
				algorithm:    .aes_256_gcm
				tag_bytes:    16
				nonce_bytes:  12
				seal_fn:      drift_aead_seal
				open_fn:      drift_aead_open
				self_test_fn: drift_aead_self_test
			})!
			raw := []u8{len: 32, init: u8(0x22)}
			defer {
				unsafe { raw.free() }
			}
			mut k := primitives.new_key(primitives.KeyConfig{
				key_id:      'ak-auth'
				algorithm:   .aes_256_gcm
				usage:       .aead_seal_open
				policy_mode: .standard_approved_only
			}, raw)!
			defer {
				k.destroy()
			}
			nonce := []u8{len: 12, init: u8(0x01)}
			pt := 'secret-msg'.bytes()
			mut ct := []u8{len: pt.len + 16, cap: pt.len + 16}
			mut dst := []u8{len: pt.len, init: u8(0x7e)}
			defer {
				unsafe {
					nonce.free()
					pt.free()
					ct.free()
					dst.free()
				}
			}
			_ = prov.seal_into(&k, nonce, pt, []u8{}, mut ct)!
			ct[0] ^= 0xff
			if _ := prov.open_into(&k, nonce, ct, []u8{}, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x7e) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'prim_sig_provider_reject_sha256' {
			if _ := primitives.open_signature_provider(primitives.SignatureProviderRef{
				name:         'bad-sig'
				algorithm:    .sha256
				verify_fn:    drift_sig_verify
				self_test_fn: drift_sig_self_test
			})
			{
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

fn test_security_primitives_contract() ! {
	cases := [
		'builtin-kat-passes-and-discloses-honest-boundaries',
		'sha512-and-sha384-nist-abc-vectors',
		'hmac-sha256-rfc4231-case2-and-hkdf-rfc5869-case1',
		'legacy-broken-algorithm-rejected-under-standard-policy',
		'nonce-guard-monotonic-rekey-and-exhaustion-atomic',
		'random-nonce-birthday-bound-enforced',
		'entropy-custom-failure-fails-closed',
		'aead-provider-enforces-key-state-and-auth-before-open',
		'aead-provider-rejects-retired-key-for-seal',
		'sha512-into-undersized-buffer-atomic',
		'aead-auth-failure-keeps-dst-untouched',
		'signature-provider-rejects-non-signature-algorithm',
		'zeroize-bytes-does-not-write-outside-borrowed-view',
		'generic-signature-provider-rejects-short-slh-dsa-signature',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-primitives'
		test:     'tools.drift.tests.security_primitives_drift_test#test_security_primitives_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_primitives_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
