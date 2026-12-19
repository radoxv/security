module main

import base.errors
import drift_v
import memory
import security.pqc
import security.primitives
import x.json2

fn drift_kem_self_test(_ voidptr) ! {}

fn drift_kem_encap(_ voidptr, alg pqc.PqcAlgorithm, pk []u8, mut ct []u8, mut ss []u8) ! {
	for i := 0; i < ct.len; i++ {
		ct[i] = u8((int(pk[i % pk.len]) + i) & 0xff)
	}
	for i := 0; i < ss.len; i++ {
		ss[i] = u8((int(alg) + i) & 0xff)
	}
}

fn drift_kem_decap(_ voidptr, alg pqc.PqcAlgorithm, _ []u8, _ []u8, mut dst []u8) ! {
	for i := 0; i < dst.len; i++ {
		dst[i] = u8((int(alg) + i) & 0xff)
	}
}

fn drift_sig_self_test(_ voidptr) ! {}

fn drift_sig_verify(_ voidptr, _ pqc.PqcAlgorithm, _ []u8, _ []u8, _ []u8) !bool {
	return true
}

fn drift_sig_write_short(_ voidptr, _ pqc.PqcAlgorithm, _ []u8, _ []u8, mut dst []u8) !int {
	dst[0] = 0x5a
	return dst.len - 1
}

fn run_pqc_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'pqc_slh_dsa_short_sign' {
			supported := [pqc.PqcAlgorithm.slh_dsa_sha2_128f]
			raw := []u8{len: 64, init: u8(0x5a)}
			mut dst := []u8{len: 17089, init: u8(0xa5)}
			defer {
				unsafe {
					supported.free()
					raw.free()
					dst.free()
				}
			}
			mut key := primitives.new_key(primitives.KeyConfig{
				key_id:      'slh-dsa-drift'
				algorithm:   .slh_dsa_sha2_128f
				usage:       .sign_verify
				policy_mode: .standard_approved_only
			}, raw)!
			defer {
				key.destroy()
			}
			provider := pqc.open_pqc_signature_provider(pqc.PqcSignatureProviderRef{
				capabilities: pqc.ProviderCapabilities{
					provider_name:    'mock-slh-dsa'
					provider_version: '1'
					supported:        supported
				}
				sign_fn:      drift_sig_write_short
				verify_fn:    drift_sig_verify
				self_test_fn: drift_sig_self_test
			})!
			if _ := provider.sign_into(.slh_dsa_sha2_128f, &key, []u8{}, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = dst.all(it == 0xa5)
		}
		'pqc_key_container_v1_header' {
			pk := []u8{len: 32}
			mut buf := []u8{len: 44}
			defer {
				unsafe {
					pk.free()
					buf.free()
				}
			}
			_ = pqc.encode_key_container_into(.slh_dsa_sha2_128f, pk, mut buf)!
			hex_out = buf[..12].hex()
		}
		'pqc_params_ml_kem_768_and_ml_dsa_65' {
			pkem := pqc.params_for(.ml_kem_768)!
			psig := pqc.params_for(.ml_dsa_65)!
			int_out = i64(pkem.public_key_bytes)
			int_sec = i64(psig.ciphertext_or_sig_bytes)
			bool_out = pkem.is_kem && !psig.is_kem && pkem.shared_secret_bytes == 32
		}
		'pqc_key_container_roundtrip' {
			p := pqc.params_for(.ml_kem_768)!
			mut pk := []u8{len: p.public_key_bytes, init: u8(0x5a)}
			defer {
				unsafe { pk.free() }
			}
			mut buf := []u8{len: pqc.key_container_header_bytes + p.public_key_bytes}
			defer {
				unsafe { buf.free() }
			}
			_ = pqc.encode_key_container_into(.ml_kem_768, pk, mut buf)!
			allowed := [pqc.PqcAlgorithm.ml_kem_768]
			defer {
				unsafe { allowed.free() }
			}
			mut parsed := pqc.parse_key_container(buf, allowed, 4096)!
			defer {
				parsed.destroy()
			}
			int_out = i64(parsed.key_view().len)
			bool_out = parsed.is_valid() && parsed.algorithm() == .ml_kem_768
		}
		'pqc_key_container_disallowed_alg' {
			p := pqc.params_for(.ml_kem_768)!
			mut pk := []u8{len: p.public_key_bytes, init: u8(0x5a)}
			defer {
				unsafe { pk.free() }
			}
			mut buf := []u8{len: pqc.key_container_header_bytes + p.public_key_bytes}
			defer {
				unsafe { buf.free() }
			}
			_ = pqc.encode_key_container_into(.ml_kem_768, pk, mut buf)!
			allowed := [pqc.PqcAlgorithm.ml_kem_512]
			defer {
				unsafe { allowed.free() }
			}
			if mut parsed := pqc.parse_key_container(buf, allowed, 4096) {
				parsed.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pqc_key_container_corrupt' {
			bad := [u8(`B`), `A`, `D`, `0`, 0, 1, 0, 2, 0, 0, 0, 0]
			defer {
				unsafe { bad.free() }
			}
			allowed := [pqc.PqcAlgorithm.ml_kem_768]
			defer {
				unsafe { allowed.free() }
			}
			if mut parsed := pqc.parse_key_container(bad, allowed, 4096) {
				parsed.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pqc_hybrid_select_mutual' {
			pref := [pqc.HybridSuite.x25519_ml_kem_768, .secp256r1_ml_kem_768]
			defer {
				unsafe { pref.free() }
			}
			pol := pqc.HybridPolicy{
				purpose:          .kem
				preferred:        pref
				downgrade_policy: .forbid_classical_fallback
				min_nist_level:   3
			}
			peer := [pqc.HybridSuite.secp256r1_ml_kem_768, .x25519_ml_kem_768]
			defer {
				unsafe { peer.free() }
			}
			neg := pol.select_suite(peer, false)!
			text_out = neg.suite.str().clone()
		}
		'pqc_hybrid_reject_downgrade' {
			pref := [pqc.HybridSuite.x25519_ml_kem_768]
			defer {
				unsafe { pref.free() }
			}
			pol := pqc.HybridPolicy{
				purpose:          .kem
				preferred:        pref
				downgrade_policy: .forbid_classical_fallback
				min_nist_level:   3
			}
			empty_peer := []pqc.HybridSuite{}
			if _ := pol.select_suite(empty_peer, true) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pqc_kem_provider_roundtrip' {
			supp := [pqc.PqcAlgorithm.ml_kem_768]
			defer {
				unsafe { supp.free() }
			}
			prov := pqc.open_kem_provider(pqc.KemProviderRef{
				capabilities: pqc.ProviderCapabilities{
					provider_name:    'mock-kem'
					provider_version: '1.0'
					supported:        supp
				}
				encap_fn:     drift_kem_encap
				decap_fn:     drift_kem_decap
				self_test_fn: drift_kem_self_test
			})!
			p := pqc.params_for(.ml_kem_768)!
			mut pk := []u8{len: p.public_key_bytes, init: u8(0x11)}
			defer {
				unsafe { pk.free() }
			}
			mut enc := prov.encapsulate(.ml_kem_768, pk)!
			defer {
				enc.destroy()
			}
			mut sk := []u8{len: p.secret_key_bytes, init: u8(0x22)}
			defer {
				memory.zeroize_bytes(mut sk)
				unsafe { sk.free() }
			}
			mut key := primitives.new_key(primitives.KeyConfig{
				key_id:      'kem-drift-1'
				algorithm:   .ml_kem_768
				usage:       .kem_encap_decap
				policy_mode: .standard_approved_only
			}, sk)!
			defer {
				key.destroy()
			}
			mut ss := []u8{len: 32}
			defer {
				unsafe { ss.free() }
			}
			n := prov.decapsulate_into(.ml_kem_768, &key, enc.ciphertext_view(), mut ss)!
			bool_out = n == 32 && ss == enc.shared_secret_view()
			bool_sec = prov.capabilities().is_certified_by_library()
		}
		'pqc_sig_wrong_size' {
			supp := [pqc.PqcAlgorithm.ml_dsa_65]
			defer {
				unsafe { supp.free() }
			}
			prov := pqc.open_pqc_signature_provider(pqc.PqcSignatureProviderRef{
				capabilities: pqc.ProviderCapabilities{
					provider_name:    'mock-sig'
					provider_version: '1.0'
					supported:        supp
				}
				verify_fn:    drift_sig_verify
				self_test_fn: drift_sig_self_test
			})!
			p := pqc.params_for(.ml_dsa_65)!
			mut pk := []u8{len: p.public_key_bytes, init: u8(0x33)}
			defer {
				unsafe { pk.free() }
			}
			msg := 'msg'.bytes()
			defer {
				unsafe { msg.free() }
			}
			mut bad_sig := []u8{len: p.ciphertext_or_sig_bytes - 1}
			defer {
				unsafe { bad_sig.free() }
			}
			if _ := prov.verify(.ml_dsa_65, pk, msg, bad_sig) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pqc_key_container_trailing_garbage' {
			p := pqc.params_for(.ml_kem_768)!
			mut pk := []u8{len: p.public_key_bytes, init: u8(0x5a)}
			defer {
				unsafe { pk.free() }
			}
			mut buf := []u8{len: pqc.key_container_header_bytes + p.public_key_bytes + 1}
			defer {
				unsafe { buf.free() }
			}
			_ = pqc.encode_key_container_into(.ml_kem_768, pk, mut buf)!
			buf[buf.len - 1] = 0x99
			allowed := [pqc.PqcAlgorithm.ml_kem_768]
			defer {
				unsafe { allowed.free() }
			}
			if mut parsed := pqc.parse_key_container(buf, allowed, 4096) {
				parsed.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pqc_hybrid_explicit_transition' {
			pref := [pqc.HybridSuite.x25519_ml_kem_768]
			defer {
				unsafe { pref.free() }
			}
			pol := pqc.HybridPolicy{
				purpose:          .kem
				preferred:        pref
				downgrade_policy: .allow_explicit_transition
				min_nist_level:   3
			}
			empty_peer := []pqc.HybridSuite{}
			neg := pol.select_suite(empty_peer, true)!
			bool_out = neg.is_classical_transition && neg.suite == .unset
			bool_sec = neg.nist_level != 0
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
			if hex_out != '' {
				hex_out.free()
			}
			if text_out != '' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_pqc_contract() ! {
	cases := [
		'fips-203-204-205-exact-parameter-sizes',
		'key-container-roundtrip-and-allowlist-enforcement',
		'key-container-disallowed-algorithm-rejected',
		'key-container-truncated-or-bad-magic-rejected',
		'hybrid-policy-selects-preferred-mutual-suite',
		'hybrid-policy-rejects-classical-only-downgrade',
		'kem-provider-enforces-exact-fips-sizes-and-honest-caps',
		'pqc-signature-provider-rejects-wrong-sig-size',
		'key-container-trailing-bytes-rejected',
		'hybrid-policy-explicit-transition-returns-structured-flag',
		'slh-dsa-signing-rejects-short-provider-output-atomically',
		'pqck-v1-slh-dsa-128f-header-is-stable',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-pqc'
		test:     'tools.drift.tests.security_pqc_drift_test#test_security_pqc_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_pqc_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
