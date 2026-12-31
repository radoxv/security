module primitives

import base.errors
import sync

fn to_hex_lower(b []u8) string {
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

fn test_epistemic_and_builtin_kat() ! {
	assert !is_fips_validated_module()
	assert !has_builtin_production_aead()
	run_builtin_kat()!
}

fn test_algorithm_policy_and_predicates() ! {
	validate_algorithm(.aes_256_gcm, .standard_approved_only)!
	validate_algorithm(.ml_kem_768, .standard_approved_only)!
	validate_algorithm(.legacy_md5, .allow_legacy_audit_only)!
	assert is_legacy_broken(.legacy_md5)
	assert is_legacy_broken(.legacy_sha1)
	assert is_legacy_broken(.legacy_rc4)
	assert is_pqc(.ml_kem_768)
	assert is_pqc(.ml_dsa_65)
	assert is_kem_algorithm(.ml_kem_512)
	assert is_valid_key_usage_for_algorithm(.aes_256_gcm, .aead_seal_open)
	assert !is_valid_key_usage_for_algorithm(.aes_256_gcm, .sign_verify)
	assert algorithm_name(.chacha20_poly1305) == 'chacha20-poly1305'

	if _ := validate_algorithm(.legacy_sha1, .standard_approved_only) {
		assert false
	} else {
		assert errors.code_of(err) == err_algorithm_forbidden
		errors.destroy_error(err)
	}
	if _ := validate_algorithm(.unset, .standard_approved_only) {
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_algorithm
		errors.destroy_error(err)
	}
}

fn test_sha384_sha512_vectors_and_buffer_atomicity() ! {
	abc := 'abc'.bytes()
	defer {
		unsafe { abc.free() }
	}
	mut d384 := []u8{len: sha384_bytes, cap: sha384_bytes}
	defer {
		unsafe { d384.free() }
	}
	assert sha384_into(abc, mut d384)! == 48
	h384 := to_hex_lower(d384)
	defer {
		unsafe { h384.free() }
	}
	assert h384 == 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'

	mut d512 := []u8{len: sha512_bytes, cap: sha512_bytes}
	defer {
		unsafe { d512.free() }
	}
	assert sha512_into(abc, mut d512)! == 64
	h512 := to_hex_lower(d512)
	defer {
		unsafe { h512.free() }
	}
	assert h512 == 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'

	// Undersized dst atomic
	mut small := []u8{len: 63, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := sha512_into(abc, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}
}

fn failing_entropy_fn(mut dst []u8, user_data voidptr) ! {
	dst[0] = 0x11
	_ = user_data
	return errors.new_literal(err_entropy_unavailable, .unavailable, 'injected entropy failure')
}

fn test_entropy_source_system_and_custom_failure() ! {
	sys := system_entropy()
	assert sys.is_valid()
	mut buf := []u8{len: 16, cap: 16}
	defer {
		unsafe { buf.free() }
	}
	sys.fill_into(mut buf)!

	bad_src := custom_entropy(failing_entropy_fn, unsafe { nil })!
	mut dst := []u8{len: 16, init: u8(0x3c)}
	defer {
		unsafe { dst.free() }
	}
	if _ := bad_src.fill_into(mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_entropy_unavailable
		errors.destroy_error(err)
	}
	for b in dst {
		assert b == u8(0x3c)
	}
}

fn test_random_nonce_failure_preserves_destination_and_issue_count() ! {
	mut guard := new_nonce_guard(NonceGuardConfig{
		key_id:  'random-nonce'
		policy:  NoncePolicy{
			mode:            .random_96_bounded
			max_messages:    2
			rekey_threshold: 1
		}
		entropy: custom_entropy(failing_entropy_fn, unsafe { nil })!
	})!
	defer {
		guard.destroy()
	}
	mut dst := []u8{len: nonce_96_bytes, init: u8(0xa5)}
	defer {
		unsafe { dst.free() }
	}
	if _ := guard.next_nonce_into(mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_entropy_unavailable
		errors.destroy_error(err)
	}
	assert dst.all(it == 0xa5)
	assert guard.issued_count() == 0
}

struct PersistState {
mut:
	calls int
	last  u64
	fail  bool
}

fn mock_persist_fn(key_id string, next_counter u64, user_data voidptr) ! {
	_ = key_id
	mut st := unsafe { &PersistState(user_data) }
	if st.fail {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'disk full')
	}
	st.calls++
	st.last = next_counter
}

fn test_nonce_guard_lifecycle_persistence_and_exhaustion() ! {
	mut pst := PersistState{}
	mut g := new_nonce_guard(NonceGuardConfig{
		key_id:        'k1'
		policy:        NoncePolicy{
			mode:                      .monotonic_counter_96
			max_messages:              2
			rekey_threshold:           1
			require_crash_persistence: true
		}
		prefix_u32:    0x01020304
		start_counter: 10
		persist_fn:    mock_persist_fn
		persist_data:  &pst
	})!
	defer {
		g.destroy()
		g.destroy()
	}
	assert !g.needs_rekey()

	mut n1 := []u8{len: 12, cap: 12}
	defer {
		unsafe { n1.free() }
	}
	assert g.next_nonce_into(mut n1)! == 12
	assert g.issued_count() == 1
	assert g.needs_rekey()
	assert pst.calls == 1 && pst.last == 11
	assert n1[0] == 0x01 && n1[3] == 0x04 && n1[11] == 10

	// Inject persistence failure: must fail atomically without incrementing counter/issued or touching dst
	pst.fail = true
	mut n_fail := []u8{len: 12, init: u8(0x77)}
	defer {
		unsafe { n_fail.free() }
	}
	if _ := g.next_nonce_into(mut n_fail) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_unavailable
		errors.destroy_error(err)
	}
	assert g.issued_count() == 1
	for b in n_fail {
		assert b == u8(0x77)
	}

	pst.fail = false
	assert g.next_nonce_into(mut n1)! == 12
	assert g.issued_count() == 2
	assert n1[11] == 11

	// Exhausted: fails atomically
	mut n_ex := []u8{len: 12, init: u8(0xaa)}
	defer {
		unsafe { n_ex.free() }
	}
	if _ := g.next_nonce_into(mut n_ex) {
		assert false
	} else {
		assert errors.code_of(err) == err_nonce_exhausted
		errors.destroy_error(err)
	}
	assert g.issued_count() == 2
	for b in n_ex {
		assert b == u8(0xaa)
	}

	// Random 96-bit birthday bound cap
	if _ := new_nonce_guard(NonceGuardConfig{
		key_id:  'k-rand'
		policy:  NoncePolicy{
			mode:            .random_96_bounded
			max_messages:    random_nonce_96_max_messages + 1
			rekey_threshold: 1
		}
		entropy: system_entropy()
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

struct NonceWorkerCtx {
mut:
	guard &NonceGuard
	wg    &sync.WaitGroup
	ok    bool
}

fn nonce_worker(ctx_raw voidptr) {
	mut ctx := unsafe { &NonceWorkerCtx(ctx_raw) }
	defer {
		ctx.wg.done()
	}
	mut buf := []u8{len: 12, cap: 12}
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < 25; i++ {
		_ = ctx.guard.next_nonce_into(mut buf) or {
			errors.destroy_error(err)
			return
		}
	}
	ctx.ok = true
}

fn test_nonce_guard_concurrency() ! {
	mut g_ptr := unsafe { &NonceGuard(malloc(sizeof(NonceGuard))) }
	defer {
		unsafe { free(g_ptr) }
	}
	unsafe {
		*g_ptr = new_nonce_guard(NonceGuardConfig{
			key_id: 'k-conc'
			policy: NoncePolicy{
				mode:            .monotonic_counter_96
				max_messages:    100
				rekey_threshold: 80
			}
		})!
	}
	defer {
		g_ptr.destroy()
	}
	mut wg := sync.new_waitgroup()
	defer {
		unsafe { free(wg) }
	}
	wg.add(4)
	mut ctxs := []NonceWorkerCtx{cap: 4}
	unsafe { ctxs.flags.set(.noslices) }
	for _ in 0 .. 4 {
		ctxs << NonceWorkerCtx{
			guard: g_ptr
			wg:    wg
		}
	}
	defer {
		unsafe { ctxs.free() }
	}
	t1 := spawn nonce_worker(unsafe { voidptr(&ctxs[0]) })
	t2 := spawn nonce_worker(unsafe { voidptr(&ctxs[1]) })
	t3 := spawn nonce_worker(unsafe { voidptr(&ctxs[2]) })
	t4 := spawn nonce_worker(unsafe { voidptr(&ctxs[3]) })
	t1.wait()
	t2.wait()
	t3.wait()
	t4.wait()
	assert ctxs[0].ok && ctxs[1].ok && ctxs[2].ok && ctxs[3].ok
	assert g_ptr.issued_count() == 100
}

fn mock_aead_self_test(self voidptr) ! {
	_ = self
}

fn mock_aead_self_test_fail(self voidptr) ! {
	_ = self
	return errors.new_literal(err_kat_failed, .corrupt, 'kat fail')
}

fn mock_aead_seal(self voidptr, key []u8, nonce []u8, plaintext []u8, aad []u8, mut dst []u8) !int {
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

fn mock_aead_open(self voidptr, key []u8, nonce []u8, ciphertext []u8, aad []u8, mut dst []u8) !int {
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
			return errors.new_literal(err_auth_failed, .corrupt, 'bad tag')
		}
	}
	return pt_len
}

fn mock_sig_self_test(self voidptr) ! {
	_ = self
}

fn mock_sig_sign(self voidptr, secret_key []u8, message []u8, mut dst []u8) !int {
	_ = self
	mut acc := u8(0x55)
	for b in secret_key {
		acc ^= b
	}
	for b in message {
		acc ^= b
	}
	for i := 0; i < 32; i++ {
		dst[i] = acc ^ u8(i)
	}
	return 32
}

fn mock_sig_verify(self voidptr, public_key []u8, message []u8, signature []u8) !bool {
	_ = self
	if signature.len != 32 || public_key.len == 0 {
		return false
	}
	mut acc := u8(0x55)
	for b in public_key {
		acc ^= b
	}
	for b in message {
		acc ^= b
	}
	for i := 0; i < 32; i++ {
		if signature[i] != (acc ^ u8(i)) {
			return false
		}
	}
	return true
}

fn test_key_and_aead_and_signature_providers() ! {
	// Self-test gate failure
	if _ := open_aead_provider(AeadProviderRef{
		name:         'bad'
		algorithm:    .aes_256_gcm
		tag_bytes:    16
		nonce_bytes:  12
		seal_fn:      mock_aead_seal
		open_fn:      mock_aead_open
		self_test_fn: mock_aead_self_test_fail
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_kat_failed
		errors.destroy_error(err)
	}

	aead := open_aead_provider(AeadProviderRef{
		name:         'mock-aes'
		algorithm:    .aes_256_gcm
		tag_bytes:    16
		nonce_bytes:  12
		seal_fn:      mock_aead_seal
		open_fn:      mock_aead_open
		self_test_fn: mock_aead_self_test
	})!
	assert aead.is_valid()
	assert aead.algorithm() == .aes_256_gcm

	raw := []u8{len: 32, init: u8(0x11)}
	defer {
		unsafe { raw.free() }
	}
	mut key := new_key(KeyConfig{
		key_id:      'aead-k1'
		algorithm:   .aes_256_gcm
		usage:       .aead_seal_open
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		key.destroy()
		key.destroy()
	}

	mut guard := new_nonce_guard(NonceGuardConfig{
		key_id: 'aead-k1'
		policy: NoncePolicy{
			mode:            .monotonic_counter_96
			max_messages:    4
			rekey_threshold: 3
		}
	})!
	defer {
		guard.destroy()
	}

	pt := 'hello-aead'.bytes()
	defer {
		unsafe { pt.free() }
	}
	aad := 'aad'.bytes()
	defer {
		unsafe { aad.free() }
	}
	mut nonce := []u8{len: 12, cap: 12}
	defer {
		unsafe { nonce.free() }
	}
	mut ct := []u8{len: pt.len + 16, cap: pt.len + 16}
	defer {
		unsafe { ct.free() }
	}
	n_sealed := aead.seal_with_guard_into(&key, mut guard, pt, aad, mut nonce, mut ct)!
	assert n_sealed == pt.len + 16

	mut pt_out := []u8{len: pt.len, cap: pt.len}
	defer {
		unsafe { pt_out.free() }
	}
	n_open := aead.open_into(&key, nonce, ct, aad, mut pt_out)!
	assert n_open == pt.len
	assert constant_time_equal(pt_out, pt)

	// Tamper ciphertext -> err_auth_failed, dst untouched
	ct[0] ^= 0xff
	mut pt_bad := []u8{len: pt.len, init: u8(0x42)}
	defer {
		unsafe { pt_bad.free() }
	}
	if _ := aead.open_into(&key, nonce, ct, aad, mut pt_bad) {
		assert false
	} else {
		assert errors.code_of(err) == err_auth_failed
		errors.destroy_error(err)
	}
	for b in pt_bad {
		assert b == u8(0x42)
	}

	// Retire key -> open still works on un-tampered ct, seal fails with err_key_state
	ct[0] ^= 0xff
	key.mark_rotate_pending()!
	key.retire()!
	assert key.state() == .retired
	assert aead.open_into(&key, nonce, ct, aad, mut pt_out)! == pt.len
	if _ := aead.seal_into(&key, nonce, pt, aad, mut ct) {
		assert false
	} else {
		assert errors.code_of(err) == err_key_state
		errors.destroy_error(err)
	}

	// SignatureProvider rejects non-signature algorithm
	if _ := open_signature_provider(SignatureProviderRef{
		name:         'bad-sig'
		algorithm:    .sha256
		sign_fn:      mock_sig_sign
		verify_fn:    mock_sig_verify
		self_test_fn: mock_sig_self_test
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_algorithm
		errors.destroy_error(err)
	}

	sigp := open_signature_provider(SignatureProviderRef{
		name:         'mock-ed25519'
		algorithm:    .ed25519
		sign_fn:      mock_sig_sign
		verify_fn:    mock_sig_verify
		self_test_fn: mock_sig_self_test
	})!
	mut skey := new_key(KeyConfig{
		key_id:      'sig-k1'
		algorithm:   .ed25519
		usage:       .sign_verify
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		skey.destroy()
	}
	mut sig := []u8{len: 32, cap: 32}
	defer {
		unsafe { sig.free() }
	}
	assert sigp.sign_into(&skey, pt, mut sig)! == 32
	sigp.verify(raw, pt, sig)!
	sig[0] ^= 0x01
	if _ := sigp.verify(raw, pt, sig) {
		assert false
	} else {
		assert errors.code_of(err) == err_auth_failed
		errors.destroy_error(err)
	}
}

fn mock_persist_fail(_ string, _ u64, _ voidptr) ! {
	return errors.new_literal(err_provider_unavailable, .unavailable, 'disk full')
}

fn test_generic_signature_provider_enforces_slh_dsa_sizes() ! {
	raw := []u8{len: 64, init: u8(0x11)}
	mut dst := []u8{len: 17088, init: u8(0xa5)}
	short_sig := []u8{len: 1}
	defer {
		unsafe {
			raw.free()
			dst.free()
			short_sig.free()
		}
	}
	mut key := new_key(KeyConfig{
		key_id:      'slh-dsa'
		algorithm:   .slh_dsa_sha2_128f
		usage:       .sign_verify
		policy_mode: .standard_approved_only
	}, raw)!
	defer {
		key.destroy()
	}
	p := open_signature_provider(SignatureProviderRef{
		name:         'mock-slh-dsa'
		algorithm:    .slh_dsa_sha2_128f
		sign_fn:      fn (_ voidptr, _ []u8, _ []u8, mut output []u8) !int {
			output[0] = 0x11
			return 1
		}
		verify_fn:    fn (_ voidptr, _ []u8, _ []u8, _ []u8) !bool {
			return true
		}
		self_test_fn: mock_sig_self_test
	})!
	if _ := p.sign_into(&key, []u8{}, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_unavailable
		errors.destroy_error(err)
	}
	assert dst.all(it == 0xa5)
	if _ := p.verify(raw[..32], []u8{}, short_sig) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	p.verify(raw[..32], []u8{}, dst)!
}

fn test_borrowed_wipe_does_not_touch_spare_capacity() {
	mut backing := []u8{len: 4, init: u8(0xa5)}
	defer {
		unsafe { backing.free() }
	}
	mut view := unsafe { backing[1..3] }
	unsafe { view.cap = backing.cap - 1 }
	zeroize_bytes(mut view)
	assert backing[0] == 0xa5 && backing[1] == 0 && backing[2] == 0 && backing[3] == 0xa5
	unsafe { view.len = 0 }
	zeroize_bytes(mut view)
	assert backing[3] == 0xa5
}

fn test_nonce_guard_max_u64_and_persist_failure_rollback() ! {
	// Single-message guard starting at max_u64 must issue final nonce without u64 wraparound and then exhaust.
	mut g := new_nonce_guard(NonceGuardConfig{
		key_id:        'k-max'
		prefix_u32:    u32(0x11223344)
		start_counter: max_u64
		policy:        NoncePolicy{
			mode:            .monotonic_counter_96
			max_messages:    1
			rekey_threshold: 1
		}
	})!
	defer {
		g.destroy()
	}
	mut n := []u8{len: 12, cap: 12, init: u8(0xaa)}
	defer {
		unsafe { n.free() }
	}
	assert g.next_nonce_into(mut n)! == 12
	assert n[0] == 0x11 && n[3] == 0x44 && n[4] == 0xff && n[11] == 0xff
	assert g.issued_count() == 1
	assert g.needs_rekey()

	mut sentinel := []u8{len: 12, cap: 12, init: u8(0x55)}
	defer {
		unsafe { sentinel.free() }
	}
	if _ := g.next_nonce_into(mut sentinel) {
		assert false
	} else {
		assert errors.code_of(err) == err_nonce_exhausted
		errors.destroy_error(err)
	}
	for b in sentinel {
		assert b == 0x55
	}

	// Failing persist_fn must leave issued_count() == 0 and dst untouched.
	mut gp := new_nonce_guard(NonceGuardConfig{
		key_id:        'k-persist'
		prefix_u32:    1
		start_counter: 0
		persist_fn:    mock_persist_fail
		policy:        NoncePolicy{
			mode:                      .monotonic_counter_96
			max_messages:              4
			rekey_threshold:           2
			require_crash_persistence: true
		}
	})!
	defer {
		gp.destroy()
	}
	if _ := gp.next_nonce_into(mut sentinel) {
		assert false
	} else {
		errors.destroy_error(err)
	}
	assert gp.issued_count() == 0
	for b in sentinel {
		assert b == 0x55
	}
}

fn test_nonce_guard_persisted_max_u64_rejected_and_hkdf_max_boundary() ! {
	// Crash-persisted NonceGuard MUST reject counter ranges reaching max_u64 because
	// next_counter = cur + 1 cannot be represented without clamping to cur (nonce reuse on crash).
	mut pst := PersistState{}
	if mut bad_g := new_nonce_guard(NonceGuardConfig{
		key_id:        'k-max-persist'
		prefix_u32:    u32(0x01020304)
		start_counter: max_u64
		persist_fn:    mock_persist_fn
		persist_data:  &pst
		policy:        NoncePolicy{
			mode:                      .monotonic_counter_96
			max_messages:              1
			rekey_threshold:           1
			require_crash_persistence: true
		}
	})
	{
		bad_g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad_g2 := new_nonce_guard(NonceGuardConfig{
		key_id:        'k-max-persist-2'
		prefix_u32:    u32(0x01020304)
		start_counter: max_u64 - u64(1)
		persist_fn:    mock_persist_fn
		persist_data:  &pst
		policy:        NoncePolicy{
			mode:            .monotonic_counter_96
			max_messages:    2
			rekey_threshold: 1
		}
	})
	{
		bad_g2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	// start_counter = max_u64 - 1, max_messages = 1 has next_counter = max_u64 > cur, so it succeeds.
	mut ok_g := new_nonce_guard(NonceGuardConfig{
		key_id:        'k-max-minus-1'
		prefix_u32:    u32(0x01020304)
		start_counter: max_u64 - u64(1)
		persist_fn:    mock_persist_fn
		persist_data:  &pst
		policy:        NoncePolicy{
			mode:                      .monotonic_counter_96
			max_messages:              1
			rekey_threshold:           1
			require_crash_persistence: true
		}
	})!
	defer {
		ok_g.destroy()
	}
	mut nonce_buf := []u8{len: 12, cap: 12}
	defer {
		unsafe { nonce_buf.free() }
	}
	assert ok_g.next_nonce_into(mut nonce_buf)! == 12
	assert pst.calls == 1 && pst.last == max_u64

	// HKDF-Expand exact maximum length (255 * 32 = 8160) succeeds and matches independent
	// RFC 5869 block 255 T(255) = HMAC-SHA-256(PRK, T(254) || info || 0xff); 8161 fails atomically.
	prk := []u8{len: 32, cap: 32, init: u8(0x11)}
	info := [u8(0x01), 0x02]
	mut okm_max := []u8{len: hkdf_sha256_max_bytes, cap: hkdf_sha256_max_bytes}
	mut okm_over := []u8{len: hkdf_sha256_max_bytes + 1, cap: hkdf_sha256_max_bytes + 1, init: u8(0xaa)}
	defer {
		unsafe {
			prk.free()
			info.free()
			okm_max.free()
			okm_over.free()
		}
	}
	assert hkdf_sha256_expand_into(prk, info, mut okm_max)! == hkdf_sha256_max_bytes
	mut block255_in := []u8{len: 32 + info.len + 1, cap: 32 + info.len + 1}
	mut exp_t255 := []u8{len: 32, cap: 32}
	defer {
		unsafe {
			block255_in.free()
			exp_t255.free()
		}
	}
	for i := 0; i < 32; i++ {
		block255_in[i] = okm_max[253 * 32 + i]
	}
	for i := 0; i < info.len; i++ {
		block255_in[32 + i] = info[i]
	}
	block255_in[32 + info.len] = u8(255)
	assert hmac_sha256_into(prk, block255_in, mut exp_t255)! == 32
	for i := 0; i < 32; i++ {
		assert okm_max[254 * 32 + i] == exp_t255[i]
	}
	if _ := hkdf_sha256_expand_into(prk, info, mut okm_over) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	for b in okm_over {
		assert b == u8(0xaa)
	}
}

fn test_sha_ctx_zeroize_and_constant_time_equal_boundaries() ! {
	mut s256 := sha256_ctx_new()
	msg := 'secret-hmac-input'.bytes()
	defer {
		unsafe { msg.free() }
	}
	s256.update(msg)
	s256.zeroize()
	for i := 0; i < 8; i++ {
		assert s256.state[i].v == 0
	}
	for i := 0; i < 64; i++ {
		assert s256.buf[i].v == 0
	}
	assert s256.total == 0 && s256.buf_len == 0

	mut s512 := sha512_ctx_new()
	s512.update(msg)
	s512.zeroize()
	for i := 0; i < 8; i++ {
		assert s512.state[i].v == 0
	}
	for i := 0; i < 128; i++ {
		assert s512.buf[i].v == 0
	}
	assert s512.total_lo == 0 && s512.total_hi == 0 && s512.buf_len == 0

	empty_a := []u8{}
	empty_b := []u8{}
	assert constant_time_equal(empty_a, empty_b)
	assert !constant_time_equal(empty_a, msg)
	assert constant_time_equal(msg, msg)
}
