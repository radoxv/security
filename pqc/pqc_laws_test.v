module pqc

import base.errors

fn test_law_fips_exact_size_perturbation_fails_closed() {
	algs := [
		PqcAlgorithm.ml_kem_512,
		.ml_kem_768,
		.ml_kem_1024,
		.ml_dsa_44,
		.ml_dsa_65,
		.ml_dsa_87,
		.slh_dsa_sha2_128s,
		.slh_dsa_sha2_128f,
		.slh_dsa_sha2_192s,
		.slh_dsa_sha2_256s,
	]
	defer {
		unsafe { algs.free() }
	}
	for alg in algs {
		p := params_for(alg)!
		mut dst := []u8{len: key_container_header_bytes + p.public_key_bytes + 4}
		mut pk_short := []u8{len: p.public_key_bytes - 1, init: u8(1)}
		mut pk_long := []u8{len: p.public_key_bytes + 1, init: u8(1)}
		if _ := encode_key_container_into(alg, pk_short, mut dst) {
			assert false
		} else {
			assert errors.code_of(err) == err_size_mismatch
			errors.destroy_error(err)
		}
		if _ := encode_key_container_into(alg, pk_long, mut dst) {
			assert false
		} else {
			assert errors.code_of(err) == err_size_mismatch
			errors.destroy_error(err)
		}
		unsafe {
			pk_short.free()
			pk_long.free()
			dst.free()
		}
	}
}

fn test_law_key_container_roundtrip_and_tamper_oracle() {
	algs := [
		PqcAlgorithm.ml_kem_512,
		.ml_kem_768,
		.ml_kem_1024,
		.ml_dsa_44,
		.ml_dsa_65,
		.ml_dsa_87,
		.slh_dsa_sha2_128s,
		.slh_dsa_sha2_128f,
		.slh_dsa_sha2_192s,
		.slh_dsa_sha2_256s,
	]
	defer {
		unsafe { algs.free() }
	}
	for code_idx, alg in algs {
		p := params_for(alg)!
		mut pk := []u8{len: p.public_key_bytes}
		for i := 0; i < pk.len; i++ {
			pk[i] = u8((i * 13 + int(alg)) & 0xff)
		}
		mut buf := []u8{len: key_container_header_bytes + p.public_key_bytes}
		n := encode_key_container_into(alg, pk, mut buf)!
		assert n == buf.len
		header := [u8(`P`), `Q`, `C`, `K`, 0, 1, 0, u8(code_idx + 1), 0, 0, u8(pk.len >> 8),
			u8(pk.len)]!
		for j, b in header {
			assert buf[j] == b
		}

		mut parsed := parse_key_container(buf, algs, 8192)!
		assert parsed.algorithm() == alg
		assert parsed.key_view() == pk
		parsed.destroy()

		// Corrupting any header byte [0..11] must fail closed
		for hi := 0; hi < key_container_header_bytes; hi++ {
			orig := buf[hi]
			buf[hi] ^= 0x01
			if mut bad := parse_key_container(buf, algs, 8192) {
				bad.destroy()
				assert false
			} else {
				errors.destroy_error(err)
			}
			buf[hi] = orig
		}
		unsafe {
			pk.free()
			buf.free()
		}
	}
}

fn test_law_hybrid_anti_downgrade_oracle() {
	kem_pref := [HybridSuite.secp384r1_ml_kem_1024, .x25519_ml_kem_768]
	defer {
		unsafe { kem_pref.free() }
	}
	pol := HybridPolicy{
		purpose:          .kem
		preferred:        kem_pref
		downgrade_policy: .forbid_classical_fallback
		min_nist_level:   3
	}
	sig_only := [HybridSuite.ed25519_ml_dsa_65]
	defer {
		unsafe { sig_only.free() }
	}
	if _ := pol.select_suite(sig_only, true) {
		assert false
	} else {
		assert errors.code_of(err) == err_downgrade_rejected
		errors.destroy_error(err)
	}
	if _ := pol.select_suite(sig_only, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_algorithm
		errors.destroy_error(err)
	}
}
