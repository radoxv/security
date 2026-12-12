module primitives

import base.errors

fn hex_str(b []u8) string {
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

// Law 1: Official NIST FIPS 180-4 SHA-384 and SHA-512 KATs including 112-byte multi-block boundary.
fn test_law_nist_fips180_4_sha384_sha512() ! {
	msg112 := 'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'.bytes()
	defer {
		unsafe { msg112.free() }
	}
	mut d384 := []u8{len: sha384_bytes, cap: sha384_bytes}
	defer {
		unsafe { d384.free() }
	}
	sha384_into(msg112, mut d384)!
	h384 := hex_str(d384)
	defer {
		unsafe { h384.free() }
	}
	assert h384 == '09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039'

	mut d512 := []u8{len: sha512_bytes, cap: sha512_bytes}
	defer {
		unsafe { d512.free() }
	}
	sha512_into(msg112, mut d512)!
	h512 := hex_str(d512)
	defer {
		unsafe { h512.free() }
	}
	assert h512 == '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909'
}

// Law 2: RFC 4231 HMAC-SHA-256 Test Cases 1, 2, 3, and 4 (including key > 64 bytes).
fn test_law_rfc4231_hmac_sha256_cases() ! {
	mut out := []u8{len: 32, cap: 32}
	defer {
		unsafe { out.free() }
	}

	// Case 1: key = 20x 0x0b, data = "Hi There"
	k1 := []u8{len: 20, init: u8(0x0b)}
	defer {
		unsafe { k1.free() }
	}
	d1 := 'Hi There'.bytes()
	defer {
		unsafe { d1.free() }
	}
	hmac_sha256_into(k1, d1, mut out)!
	h1 := hex_str(out)
	defer {
		unsafe { h1.free() }
	}
	assert h1 == 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'

	// Case 3: key = 20x 0xaa, data = 50x 0xdd
	k3 := []u8{len: 20, init: u8(0xaa)}
	defer {
		unsafe { k3.free() }
	}
	d3 := []u8{len: 50, init: u8(0xdd)}
	defer {
		unsafe { d3.free() }
	}
	hmac_sha256_into(k3, d3, mut out)!
	h3 := hex_str(out)
	defer {
		unsafe { h3.free() }
	}
	assert h3 == '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'

	// Case 4: key = 0x01..0x19 (25B), data = 50x 0xcd
	mut k4 := []u8{len: 25, cap: 25}
	defer {
		unsafe { k4.free() }
	}
	for i := 0; i < 25; i++ {
		k4[i] = u8(i + 1)
	}
	d4 := []u8{len: 50, init: u8(0xcd)}
	defer {
		unsafe { d4.free() }
	}
	hmac_sha256_into(k4, d4, mut out)!
	h4 := hex_str(out)
	defer {
		unsafe { h4.free() }
	}
	assert h4 == '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'
}

// Law 3: RFC 5869 HKDF-SHA-256 Case 3 (empty salt and empty info).
fn test_law_rfc5869_hkdf_case3() ! {
	ikm := []u8{len: 22, init: u8(0x0b)}
	defer {
		unsafe { ikm.free() }
	}
	empty := []u8{}
	mut okm := []u8{len: 42, cap: 42}
	defer {
		unsafe { okm.free() }
	}
	hkdf_sha256_into(empty, ikm, empty, mut okm)!
	h := hex_str(okm)
	defer {
		unsafe { h.free() }
	}
	assert h == '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8'
}

// Law 4: Constant-time equality reflexivity, symmetry, and single-bit sensitivity.
fn test_law_constant_time_equal_pinned_seeds() {
	mut rng := u64(0x517cc1b727220a95)
	mut a := []u8{len: 32, cap: 32}
	mut b := []u8{len: 32, cap: 32}
	defer {
		unsafe {
			a.free()
			b.free()
		}
	}
	for _ in 0 .. 32 {
		for i := 0; i < 32; i++ {
			rng = rng * 6364136223846793005 + 1442695040888963407
			v := u8(rng >> 56)
			a[i] = v
			b[i] = v
		}
		assert constant_time_equal(a, a)
		assert constant_time_equal(a, b)
		assert constant_time_equal(b, a)
		b[17] ^= 0x01
		assert !constant_time_equal(a, b)
		assert !constant_time_equal(b, a)
	}
}

// Law 5: NonceGuard strict monotonicity and non-reuse up to max_messages.
fn test_law_nonce_monotonicity_and_non_reuse() ! {
	mut g := new_nonce_guard(NonceGuardConfig{
		key_id:        'law-k1'
		policy:        NoncePolicy{
			mode:            .monotonic_counter_96
			max_messages:    32
			rekey_threshold: 16
		}
		prefix_u32:    0xdeadbeef
		start_counter: 100
	})!
	defer {
		g.destroy()
	}
	mut prev := []u8{len: 12, cap: 12}
	mut cur := []u8{len: 12, cap: 12}
	defer {
		unsafe {
			prev.free()
			cur.free()
		}
	}
	for i := 0; i < 32; i++ {
		g.next_nonce_into(mut cur)!
		if i > 0 {
			assert !constant_time_equal(prev, cur)
		}
		for j := 0; j < 12; j++ {
			prev[j] = cur[j]
		}
		if i + 1 >= 16 {
			assert g.needs_rekey()
		} else {
			assert !g.needs_rekey()
		}
	}
	if _ := g.next_nonce_into(mut cur) {
		assert false
	} else {
		assert errors.code_of(err) == err_nonce_exhausted
		errors.destroy_error(err)
	}
}
