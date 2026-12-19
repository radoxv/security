module pqc

import base.errors
import memory
import security.primitives

fn fake_kem_self_test(_ voidptr) ! {}

fn fake_kem_self_test_fail(_ voidptr) ! {
	return error('kat failed')
}

fn fake_kem_encap(_ voidptr, alg PqcAlgorithm, pk []u8, mut ct []u8, mut ss []u8) ! {
	for i := 0; i < ct.len; i++ {
		ct[i] = u8((int(pk[i % pk.len]) + i) & 0xff)
	}
	for i := 0; i < ss.len; i++ {
		ss[i] = u8((int(alg) + i) & 0xff)
	}
}

fn fake_kem_decap(_ voidptr, alg PqcAlgorithm, _ []u8, _ []u8, mut dst []u8) ! {
	for i := 0; i < dst.len; i++ {
		dst[i] = u8((int(alg) + i) & 0xff)
	}
}

fn fake_sig_self_test(_ voidptr) ! {}

fn fake_sig_sign(_ voidptr, alg PqcAlgorithm, _ []u8, msg []u8, mut dst []u8) !int {
	p := params_for(alg)!
	for i := 0; i < p.ciphertext_or_sig_bytes; i++ {
		m := if msg.len > 0 { msg[i % msg.len] } else { u8(0) }
		dst[i] = u8((int(m) ^ int(alg) ^ i) & 0xff)
	}
	return p.ciphertext_or_sig_bytes
}

fn fake_sig_verify(_ voidptr, alg PqcAlgorithm, _ []u8, msg []u8, sig []u8) !bool {
	p := params_for(alg)!
	if sig.len != p.ciphertext_or_sig_bytes {
		return false
	}
	for i := 0; i < sig.len; i++ {
		m := if msg.len > 0 { msg[i % msg.len] } else { u8(0) }
		expected := u8((int(m) ^ int(alg) ^ i) & 0xff)
		if sig[i] != expected {
			return false
		}
	}
	return true
}

fn make_kem_provider() !([]PqcAlgorithm, KemProvider) {
	mut ok := false
	supp := [PqcAlgorithm.ml_kem_512, .ml_kem_768, .ml_kem_1024]
	defer {
		if !ok {
			unsafe { supp.free() }
		}
	}
	prov := open_kem_provider(KemProviderRef{
		capabilities: ProviderCapabilities{
			provider_name:    'mock-kem'
			provider_version: '1.0'
			supported:        supp
		}
		encap_fn:     fake_kem_encap
		decap_fn:     fake_kem_decap
		self_test_fn: fake_kem_self_test
	})!
	ok = true
	return supp, prov
}

fn make_sig_provider() !([]PqcAlgorithm, PqcSignatureProvider) {
	mut ok := false
	supp := [PqcAlgorithm.ml_dsa_44, .ml_dsa_65, .ml_dsa_87, .slh_dsa_sha2_128s]
	defer {
		if !ok {
			unsafe { supp.free() }
		}
	}
	prov := open_pqc_signature_provider(PqcSignatureProviderRef{
		capabilities: ProviderCapabilities{
			provider_name:    'mock-sig'
			provider_version: '1.0'
			supported:        supp
		}
		sign_fn:      fake_sig_sign
		verify_fn:    fake_sig_verify
		self_test_fn: fake_sig_self_test
	})!
	ok = true
	return supp, prov
}

fn test_params_for_nist_tables() {
	p768 := params_for(.ml_kem_768)!
	assert p768.is_kem
	assert p768.public_key_bytes == 1184
	assert p768.secret_key_bytes == 2400
	assert p768.ciphertext_or_sig_bytes == 1088
	assert p768.shared_secret_bytes == 32
	assert p768.nist_level == 3

	p65 := params_for(.ml_dsa_65)!
	assert !p65.is_kem
	assert p65.public_key_bytes == 1952
	assert p65.secret_key_bytes == 4032
	assert p65.ciphertext_or_sig_bytes == 3309
	assert p65.nist_level == 3

	if _ := params_for(.unset) {
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_algorithm
		errors.destroy_error(err)
	}
}

struct SlhDsaSignatureCase {
	alg       PqcAlgorithm
	id        primitives.AlgorithmId
	name      string
	pk_bytes  int
	sk_bytes  int
	sig_bytes int
}

struct SlhDsaSignStub {
	c SlhDsaSignatureCase
mut:
	reported int
	calls    int
	fail     bool
	shrink   bool
}

fn slh_dsa_sign_stub(self voidptr, alg PqcAlgorithm, sk []u8, message []u8, mut dst []u8) !int {
	mut stub := unsafe { &SlhDsaSignStub(self) }
	assert alg == stub.c.alg
	assert sk.len == stub.c.sk_bytes
	assert sk[0] == 0x5a
	assert dst.len == stub.c.sig_bytes
	stub.calls++
	_ = fake_sig_sign(self, alg, sk, message, mut dst)!
	if stub.fail {
		return error('injected sign failure')
	}
	if stub.shrink {
		_ = dst.pop_left()
	}
	return stub.reported
}

fn check_slh_dsa_signature(c SlhDsaSignatureCase) ! {
	assert pqc_to_algorithm_id(c.alg) == c.id
	assert primitives.algorithm_name(c.id) == c.name
	assert primitives.is_pqc(c.id)
	assert primitives.is_signature_algorithm(c.id)
	cfg := primitives.KeyConfig{
		key_id:      'slh-dsa-test'
		algorithm:   c.id
		usage:       .sign_verify
		policy_mode: .standard_approved_only
	}
	supported := [c.alg]
	sk := []u8{len: c.sk_bytes + 1, init: u8(0x5a)}
	pk := []u8{len: c.pk_bytes + 1}
	mut dst := []u8{len: c.sig_bytes + 1, init: u8(0xa5)}
	mut short_dst := []u8{len: c.sig_bytes - 1, init: u8(0xa5)}
	message := [u8(0x42)]
	bad_lengths := [c.sk_bytes - 1, c.sk_bytes + 1]!
	reported_sizes := [-1, 0, c.sig_bytes - 1, c.sig_bytes + 1]!
	defer {
		unsafe {
			supported.free()
			sk.free()
			pk.free()
			dst.free()
			short_dst.free()
			message.free()
		}
	}
	mut stub := &SlhDsaSignStub{
		c:        c
		reported: c.sig_bytes
	}
	defer {
		unsafe { free(stub) }
	}
	provider := open_pqc_signature_provider(PqcSignatureProviderRef{
		self:         voidptr(stub)
		capabilities: ProviderCapabilities{
			provider_name:    'slh-dsa-test'
			provider_version: '1'
			supported:        supported
		}
		sign_fn:      slh_dsa_sign_stub
		verify_fn:    fake_sig_verify
		self_test_fn: fake_sig_self_test
	})!
	for size in bad_lengths {
		if mut invalid_key := primitives.new_key(cfg, sk[..size]) {
			invalid_key.destroy()
			assert false
		} else {
			assert errors.code_of(err) == primitives.err_invalid_input
			errors.destroy_error(err)
		}
	}
	mut key := primitives.new_key(cfg, sk[..c.sk_bytes])!
	defer {
		key.destroy()
	}
	if _ := provider.sign_into(c.alg, &key, message, mut short_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	assert stub.calls == 0
	for b in short_dst {
		assert b == 0xa5
	}
	for i, written in reported_sizes {
		stub.reported = written
		if _ := provider.sign_into(c.alg, &key, message, mut dst) {
			assert false
		} else {
			assert errors.code_of(err) == err_size_mismatch
			errors.destroy_error(err)
		}
		assert stub.calls == i + 1
		for b in dst {
			assert b == 0xa5
		}
	}
	stub.fail = true
	stub.reported = c.sig_bytes
	if _ := provider.sign_into(c.alg, &key, message, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_unavailable
		errors.destroy_error(err)
	}
	assert stub.calls == reported_sizes.len + 1
	for b in dst {
		assert b == 0xa5
	}
	stub.fail = false
	stub.shrink = true
	if _ := provider.sign_into(c.alg, &key, message, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_size_mismatch
		errors.destroy_error(err)
	}
	assert dst.all(it == 0xa5)
	stub.shrink = false
	n := provider.sign_into(c.alg, &key, message, mut dst)!
	assert n == c.sig_bytes
	assert dst[n] == 0xa5
	provider.verify(c.alg, pk[..c.pk_bytes], message, dst[..n])!
	for wrong_size in [n - 1, n + 1]! {
		if _ := provider.verify(c.alg, pk[..c.pk_bytes], message, dst[..wrong_size]) {
			assert false
		} else {
			assert errors.code_of(err) == err_size_mismatch
			errors.destroy_error(err)
		}
	}
	for wrong_size in [c.pk_bytes - 1, c.pk_bytes + 1]! {
		if _ := provider.verify(c.alg, pk[..wrong_size], message, dst[..n]) {
			assert false
		} else {
			assert errors.code_of(err) == err_size_mismatch
			errors.destroy_error(err)
		}
	}
}

fn test_all_declared_slh_dsa_sets_sign_and_verify_exact_sizes() ! {
	cases := [
		SlhDsaSignatureCase{.slh_dsa_sha2_128s, .slh_dsa_sha2_128s, 'slh-dsa-sha2-128s', 32, 64, 7856},
		SlhDsaSignatureCase{.slh_dsa_sha2_128f, .slh_dsa_sha2_128f, 'slh-dsa-sha2-128f', 32, 64, 17088},
		SlhDsaSignatureCase{.slh_dsa_sha2_192s, .slh_dsa_sha2_192s, 'slh-dsa-sha2-192s', 48, 96, 16224},
		SlhDsaSignatureCase{.slh_dsa_sha2_256s, .slh_dsa_sha2_256s, 'slh-dsa-sha2-256s', 64, 128, 29792},
	]!
	for c in cases {
		check_slh_dsa_signature(c)!
	}
}

fn test_key_container_roundtrip_and_rejections() {
	p := params_for(.ml_kem_768)!
	mut pk := []u8{len: p.public_key_bytes, init: u8(0x42)}
	defer {
		unsafe { pk.free() }
	}
	mut buf := []u8{len: key_container_header_bytes + p.public_key_bytes}
	defer {
		unsafe { buf.free() }
	}
	n := encode_key_container_into(.ml_kem_768, pk, mut buf)!
	assert n == key_container_header_bytes + p.public_key_bytes

	// Undersized dst leaves buffer untouched
	mut small := []u8{len: n - 1, init: u8(0xaa)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_key_container_into(.ml_kem_768, pk, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0xaa)
	}

	// Parse valid
	allowed := [PqcAlgorithm.ml_kem_768]
	defer {
		unsafe { allowed.free() }
	}
	mut parsed := parse_key_container(buf, allowed, 4096)!
	defer {
		parsed.destroy()
	}
	assert parsed.is_valid()
	assert parsed.algorithm() == .ml_kem_768
	assert parsed.key_view().len == p.public_key_bytes
	assert parsed.digest().is_valid()

	// Disallowed alg
	only_512 := [PqcAlgorithm.ml_kem_512]
	defer {
		unsafe { only_512.free() }
	}
	if _ := parse_key_container(buf, only_512, 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_algorithm
		errors.destroy_error(err)
	}

	// Trailing garbage
	mut trailing := []u8{len: buf.len + 1}
	defer {
		unsafe { trailing.free() }
	}
	for i := 0; i < buf.len; i++ {
		trailing[i] = buf[i]
	}
	trailing[buf.len] = 0xff
	if _ := parse_key_container(trailing, allowed, 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_container_corrupt
		errors.destroy_error(err)
	}

	// Bad magic
	buf[0] = `X`
	if _ := parse_key_container(buf, allowed, 4096) {
		assert false
	} else {
		assert errors.code_of(err) == err_container_corrupt
		errors.destroy_error(err)
	}
}

fn test_kem_provider_roundtrip_and_errors() {
	bad_supp := [PqcAlgorithm.ml_kem_768]
	defer {
		unsafe { bad_supp.free() }
	}
	if _ := open_kem_provider(KemProviderRef{
		capabilities: ProviderCapabilities{
			provider_name:    'bad'
			provider_version: '1.0'
			supported:        bad_supp
		}
		encap_fn:     fake_kem_encap
		decap_fn:     fake_kem_decap
		self_test_fn: fake_kem_self_test_fail
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_kat_failed
		errors.destroy_error(err)
	}

	supp, prov := make_kem_provider()!
	defer {
		unsafe { supp.free() }
	}
	assert prov.is_valid()
	assert !prov.capabilities().is_certified_by_library()
	assert prov.capabilities().supports(.ml_kem_768)

	p := params_for(.ml_kem_768)!
	mut pk := []u8{len: p.public_key_bytes, init: u8(0x11)}
	defer {
		unsafe { pk.free() }
	}
	mut encap := prov.encapsulate(.ml_kem_768, pk)!
	defer {
		encap.destroy()
	}
	assert encap.is_valid()
	assert encap.ciphertext_view().len == p.ciphertext_or_sig_bytes
	assert encap.shared_secret_view().len == 32

	mut sk_bytes := []u8{len: p.secret_key_bytes, init: u8(0x22)}
	defer {
		memory.zeroize_bytes(mut sk_bytes)
		unsafe { sk_bytes.free() }
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'kem-1'
		algorithm:   .ml_kem_768
		usage:       .kem_encap_decap
		policy_mode: .standard_approved_only
	}, sk_bytes)!
	defer {
		key.destroy()
	}
	mut ss_out := []u8{len: 32}
	defer {
		unsafe { ss_out.free() }
	}
	written := prov.decapsulate_into(.ml_kem_768, &key, encap.ciphertext_view(), mut ss_out)!
	assert written == 32
	assert ss_out == encap.shared_secret_view()
}

fn test_pqc_signature_provider_roundtrip_and_errors() {
	supp, prov := make_sig_provider()!
	defer {
		unsafe { supp.free() }
	}
	p := params_for(.ml_dsa_65)!
	mut sk_bytes := []u8{len: p.secret_key_bytes, init: u8(0x33)}
	defer {
		memory.zeroize_bytes(mut sk_bytes)
		unsafe { sk_bytes.free() }
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'sig-1'
		algorithm:   .ml_dsa_65
		usage:       .sign_verify
		policy_mode: .standard_approved_only
	}, sk_bytes)!
	defer {
		key.destroy()
	}
	mut pk := []u8{len: p.public_key_bytes, init: u8(0x44)}
	defer {
		unsafe { pk.free() }
	}
	msg := 'hello-pqc'.bytes()
	defer {
		unsafe { msg.free() }
	}
	mut sig := []u8{len: p.ciphertext_or_sig_bytes}
	defer {
		unsafe { sig.free() }
	}
	n := prov.sign_into(.ml_dsa_65, &key, msg, mut sig)!
	assert n == p.ciphertext_or_sig_bytes
	prov.verify(.ml_dsa_65, pk, msg, sig)!

	// Wrong sig size
	mut short_sig := []u8{len: p.ciphertext_or_sig_bytes - 1}
	defer {
		unsafe { short_sig.free() }
	}
	if _ := prov.verify(.ml_dsa_65, pk, msg, short_sig) {
		assert false
	} else {
		assert errors.code_of(err) == err_size_mismatch
		errors.destroy_error(err)
	}

	// Tampered sig
	sig[0] ^= 0xff
	if _ := prov.verify(.ml_dsa_65, pk, msg, sig) {
		assert false
	} else {
		assert errors.code_of(err) == err_verify_failed
		errors.destroy_error(err)
	}
}

fn test_hybrid_policy_selection_and_anti_downgrade() {
	pref := [HybridSuite.x25519_ml_kem_768, .secp256r1_ml_kem_768]
	defer {
		unsafe { pref.free() }
	}
	pol := HybridPolicy{
		purpose:          .kem
		preferred:        pref
		downgrade_policy: .forbid_classical_fallback
		min_nist_level:   3
	}
	peer := [HybridSuite.secp256r1_ml_kem_768, .x25519_ml_kem_768]
	defer {
		unsafe { peer.free() }
	}
	neg := pol.select_suite(peer, true)!
	assert neg.suite == .x25519_ml_kem_768
	assert !neg.is_classical_transition
	assert neg.nist_level == 3

	empty_peer := []HybridSuite{}
	if _ := pol.select_suite(empty_peer, true) {
		assert false
	} else {
		assert errors.code_of(err) == err_downgrade_rejected
		errors.destroy_error(err)
	}

	pol_trans := HybridPolicy{
		purpose:          .kem
		preferred:        pref
		downgrade_policy: .allow_explicit_transition
		min_nist_level:   3
	}
	neg2 := pol_trans.select_suite(empty_peer, true)!
	assert neg2.suite == .unset
	assert neg2.is_classical_transition
}
