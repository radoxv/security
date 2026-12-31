// Module primitives implements the V6 `crypto` surface without shadowing
// vlib/crypto: explicit algorithm allowlists, zero-leak FIPS 180-4 digests,
// RFC 4231 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, constant-time comparison,
// fail-closed OS CSPRNG entropy, bounded per-key NonceGuard, zeroized Key
// lifecycle, and audited external AEAD/Signature provider vtable boundaries.
module primitives

import base.errors
import crypto.rand
import crypto.subtle
import inspect
import memory
import sync

// Local stable error codes for module security.primitives (120100..120199).
pub const err_invalid_config = 120101
pub const err_uninitialized = 120102
pub const err_invalid_input = 120103
pub const err_unsupported_algorithm = 120104
pub const err_algorithm_forbidden = 120105
pub const err_buffer_too_small = 120106
pub const err_entropy_unavailable = 120107
pub const err_nonce_exhausted = 120108
pub const err_key_state = 120109
pub const err_key_usage_mismatch = 120110
pub const err_provider_unavailable = 120111
pub const err_auth_failed = 120112
pub const err_kat_failed = 120113
pub const err_limit_exceeded = 120114

// Digest and nonce byte lengths.
pub const sha256_bytes = 32
pub const sha384_bytes = 48
pub const sha512_bytes = 64
pub const hmac_sha256_bytes = 32
pub const hkdf_sha256_max_bytes = 255 * 32
pub const nonce_96_bytes = 12
pub const random_nonce_96_max_messages = u64(1) << 32

// AlgorithmId enumerates standard cryptographic algorithms and legacy audit tags.
// Zero value .unset fails closed.
pub enum AlgorithmId {
	unset
	sha256
	sha384
	sha512
	hmac_sha256
	hkdf_sha256
	aes_256_gcm
	chacha20_poly1305
	ed25519
	ecdsa_p256
	ml_kem_512
	ml_kem_768
	ml_kem_1024
	ml_dsa_44
	ml_dsa_65
	ml_dsa_87
	slh_dsa_sha2_128s
	legacy_md5
	legacy_sha1
	legacy_rc4
	slh_dsa_sha2_128f
	slh_dsa_sha2_192s
	slh_dsa_sha2_256s
	x25519
}

// AlgorithmPolicyMode controls whether legacy broken algorithms are permitted for audit tagging.
pub enum AlgorithmPolicyMode {
	unset
	standard_approved_only
	allow_legacy_audit_only
}

// KeyUsage binds a Key strictly to a single cryptographic operation class.
pub enum KeyUsage {
	unset
	aead_seal_open
	sign_verify
	kdf_derive
	hmac_auth
	kem_encap_decap
}

// KeyState tracks monotonic key lifecycle states.
pub enum KeyState {
	unset
	active
	rotate_pending
	retired
	destroyed
}

// NonceMode selects how NonceGuard produces 96-bit nonces.
pub enum NonceMode {
	unset
	monotonic_counter_96
	random_96_bounded
}

// is_fips_validated_module returns false; this library is not an independently FIPS 140-3 validated module.
pub fn is_fips_validated_module() bool {
	return false
}

// has_builtin_production_aead returns false; AEAD requires an audited AeadProviderRef.
pub fn has_builtin_production_aead() bool {
	return false
}

// is_legacy_broken reports whether id is a cryptographically broken legacy algorithm.
pub fn is_legacy_broken(id AlgorithmId) bool {
	return id == .legacy_md5 || id == .legacy_sha1 || id == .legacy_rc4
}

// is_pqc reports whether id is a NIST post-quantum algorithm.
pub fn is_pqc(id AlgorithmId) bool {
	return is_kem_algorithm(id) || is_pqc_signature_algorithm(id)
}

// is_aead_algorithm reports whether id is an approved AEAD cipher suite.
pub fn is_aead_algorithm(id AlgorithmId) bool {
	return id == .aes_256_gcm || id == .chacha20_poly1305
}

// is_signature_algorithm reports whether id is an approved digital signature algorithm.
pub fn is_signature_algorithm(id AlgorithmId) bool {
	return id == .ed25519 || id == .ecdsa_p256 || is_pqc_signature_algorithm(id)
}

fn is_pqc_signature_algorithm(id AlgorithmId) bool {
	return id == .ml_dsa_44 || id == .ml_dsa_65 || id == .ml_dsa_87 || id == .slh_dsa_sha2_128s
		|| id == .slh_dsa_sha2_128f || id == .slh_dsa_sha2_192s || id == .slh_dsa_sha2_256s
}

// slh_dsa_sha2_sizes returns the public-key bytes, signature bytes, and NIST
// category for a supported SLH-DSA-SHA2 set, or three zeros otherwise.
pub fn slh_dsa_sha2_sizes(id AlgorithmId) (int, int, int) {
	match id {
		.slh_dsa_sha2_128s { return 32, 7856, 1 }
		.slh_dsa_sha2_128f { return 32, 17088, 1 }
		.slh_dsa_sha2_192s { return 48, 16224, 3 }
		.slh_dsa_sha2_256s { return 64, 29792, 5 }
		else { return 0, 0, 0 }
	}
}

// is_kem_algorithm reports whether id is an approved post-quantum KEM algorithm.
pub fn is_kem_algorithm(id AlgorithmId) bool {
	return id == .ml_kem_512 || id == .ml_kem_768 || id == .ml_kem_1024
}

// is_valid_key_usage_for_algorithm enforces strict algorithm-to-usage binding.
pub fn is_valid_key_usage_for_algorithm(id AlgorithmId, usage KeyUsage) bool {
	return match usage {
		.aead_seal_open { is_aead_algorithm(id) }
		.sign_verify { is_signature_algorithm(id) }
		.hmac_auth { id == .hmac_sha256 }
		.kdf_derive { id == .hkdf_sha256 }
		.kem_encap_decap { is_kem_algorithm(id) }
		.unset { false }
	}
}

// validate_key_material_len enforces standard minimum/exact key byte lengths for id.
pub fn validate_key_material_len(id AlgorithmId, byte_len int) ! {
	ok := match id {
		.aes_256_gcm, .chacha20_poly1305 { byte_len == 32 }
		.hmac_sha256 { byte_len >= 32 }
		.hkdf_sha256 { byte_len >= 16 }
		.ed25519 { byte_len == 32 || byte_len == 64 }
		.ecdsa_p256 { byte_len == 32 }
		.ml_kem_512 { byte_len == 1632 }
		.ml_kem_768 { byte_len == 2400 }
		.ml_kem_1024 { byte_len == 3168 }
		.ml_dsa_44 { byte_len == 2560 }
		.ml_dsa_65 { byte_len == 4032 }
		.ml_dsa_87 { byte_len == 4896 }
		.slh_dsa_sha2_128s, .slh_dsa_sha2_128f, .slh_dsa_sha2_192s, .slh_dsa_sha2_256s {
			public_key_bytes, _, _ := slh_dsa_sha2_sizes(id)
			byte_len == 2 * public_key_bytes
		}
		.unset, .sha256, .sha384, .sha512, .legacy_md5, .legacy_sha1, .legacy_rc4, .x25519 { false }
	}
	if !ok {
		return errors.new_literal(err_invalid_input, .invalid_input, 'key material length invalid for algorithm')
	}
}

// algorithm_name returns the canonical lowercase ASCII name for id.
pub fn algorithm_name(id AlgorithmId) string {
	return match id {
		.unset { 'unset' }
		.sha256 { 'sha-256' }
		.sha384 { 'sha-384' }
		.sha512 { 'sha-512' }
		.hmac_sha256 { 'hmac-sha-256' }
		.hkdf_sha256 { 'hkdf-sha-256' }
		.aes_256_gcm { 'aes-256-gcm' }
		.chacha20_poly1305 { 'chacha20-poly1305' }
		.ed25519 { 'ed25519' }
		.ecdsa_p256 { 'ecdsa-p256' }
		.ml_kem_512 { 'ml-kem-512' }
		.ml_kem_768 { 'ml-kem-768' }
		.ml_kem_1024 { 'ml-kem-1024' }
		.ml_dsa_44 { 'ml-dsa-44' }
		.ml_dsa_65 { 'ml-dsa-65' }
		.ml_dsa_87 { 'ml-dsa-87' }
		.slh_dsa_sha2_128s { 'slh-dsa-sha2-128s' }
		.legacy_md5 { 'md5' }
		.legacy_sha1 { 'sha-1' }
		.legacy_rc4 { 'rc4' }
		.slh_dsa_sha2_128f { 'slh-dsa-sha2-128f' }
		.slh_dsa_sha2_192s { 'slh-dsa-sha2-192s' }
		.slh_dsa_sha2_256s { 'slh-dsa-sha2-256s' }
		.x25519 { 'x25519' }
	}
}

// zeroize_bytes best-effort wipes only dst.len bytes, never spare capacity.
pub fn zeroize_bytes(mut dst []u8) {
	memory.zeroize_bytes(mut dst)
}

// validate_algorithm enforces id != .unset and rejects legacy broken algorithms under .standard_approved_only.
pub fn validate_algorithm(id AlgorithmId, mode AlgorithmPolicyMode) ! {
	if mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unset algorithm policy mode')
	}
	if id == .unset {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'unset algorithm id')
	}
	if mode == .standard_approved_only && is_legacy_broken(id) {
		return errors.new_literal(err_algorithm_forbidden, .invalid_input, 'legacy broken algorithm forbidden by policy')
	}
}

// sha256 computes a FIPS 180-4 SHA-256 digest via inspect.sha256_bytes (0 heap allocations).
pub fn sha256(data []u8) inspect.Digest {
	return inspect.sha256_bytes(data)
}

// sha384_into computes FIPS 180-4 SHA-384 into dst (48 bytes), leaving dst untouched on error.
pub fn sha384_into(data []u8, mut dst []u8) !int {
	if dst.len < sha384_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 48 bytes')
	}
	mut ctx := sha384_ctx_new()
	ctx.update(data)
	ctx.finish_into(mut dst, 6)
	ctx.zeroize()
	return sha384_bytes
}

// sha512_into computes FIPS 180-4 SHA-512 into dst (64 bytes), leaving dst untouched on error.
pub fn sha512_into(data []u8, mut dst []u8) !int {
	if dst.len < sha512_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 64 bytes')
	}
	mut ctx := sha512_ctx_new()
	ctx.update(data)
	ctx.finish_into(mut dst, 8)
	ctx.zeroize()
	return sha512_bytes
}

// hmac_sha256_into computes RFC 2104 HMAC-SHA-256 into dst (32 bytes), leaving dst untouched on error.
pub fn hmac_sha256_into(key []u8, data []u8, mut dst []u8) !int {
	if dst.len < hmac_sha256_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 32 bytes')
	}
	mut key_block := [64]VolatileU8{}
	mut ipad := [64]VolatileU8{}
	mut opad := [64]VolatileU8{}
	mut inner_hash := [32]VolatileU8{}
	mut outer_hash := [32]VolatileU8{}
	if key.len > 64 {
		mut kctx := sha256_ctx_new()
		kctx.update(key)
		kctx.finish_arr(mut inner_hash)
		kctx.zeroize()
		for i := 0; i < 32; i++ {
			key_block[i].v = inner_hash[i].v
			inner_hash[i].v = 0
		}
	} else {
		for i := 0; i < key.len; i++ {
			key_block[i].v = key[i]
		}
	}
	for i := 0; i < 64; i++ {
		ipad[i].v = key_block[i].v ^ 0x36
		opad[i].v = key_block[i].v ^ 0x5c
	}
	mut ictx := sha256_ctx_new()
	ictx.update_arr64(ipad)
	ictx.update(data)
	ictx.finish_arr(mut inner_hash)
	ictx.zeroize()

	mut octx := sha256_ctx_new()
	octx.update_arr64(opad)
	octx.update_arr32(inner_hash)
	octx.finish_arr(mut outer_hash)
	octx.zeroize()

	for i := 0; i < 32; i++ {
		dst[i] = outer_hash[i].v
		outer_hash[i].v = 0
		inner_hash[i].v = 0
	}
	for i := 0; i < 64; i++ {
		key_block[i].v = 0
		ipad[i].v = 0
		opad[i].v = 0
	}
	return hmac_sha256_bytes
}

// hmac_sha256_with_key_into computes RFC 2104 HMAC-SHA-256 using an owned Key without exposing raw bytes.
// When for_signing is true, key must be .active; when false (verification), .active/.rotate_pending/.retired are accepted.
pub fn hmac_sha256_with_key_into(key &Key, data []u8, for_signing bool, mut dst []u8) !int {
	if !key.is_valid() {
		return errors.new_literal(err_key_state, .conflict, 'key is uninitialized or destroyed')
	}
	if key.usage() != .hmac_auth || key.algorithm() != .hmac_sha256 {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key not bound to hmac_sha256')
	}
	if for_signing && key.state() != .active {
		return errors.new_literal(err_key_state, .conflict, 'signing requires an active key')
	}
	return hmac_sha256_into(key.material, data, mut dst)
}

// hkdf_sha256_extract_into computes RFC 5869 HKDF-Extract(salt, ikm) into dst (32 bytes).
pub fn hkdf_sha256_extract_into(salt []u8, ikm []u8, mut dst []u8) !int {
	if dst.len < hmac_sha256_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 32 bytes')
	}
	// HMAC pads an empty key with zeros, equivalent to RFC 5869's default salt.
	return hmac_sha256_into(salt, ikm, mut dst)
}

// hkdf_sha256_expand_into computes RFC 5869 HKDF-Expand(prk, info, dst.len) into dst.
pub fn hkdf_sha256_expand_into(prk []u8, info []u8, mut dst []u8) !int {
	if prk.len < hmac_sha256_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'hkdf prk shorter than 32 bytes')
	}
	if dst.len == 0 || dst.len > hkdf_sha256_max_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid hkdf output length')
	}
	mut t_prev := [32]VolatileU8{}
	mut t_curr := [32]VolatileU8{}
	mut out_pos := 0
	mut block_idx := 1
	for out_pos < dst.len {
		hmac_sha256_expand_block(prk, t_prev, block_idx > 1, info, u8(block_idx), mut t_curr)
		remaining := dst.len - out_pos
		take := if remaining < 32 { remaining } else { 32 }
		for i := 0; i < take; i++ {
			dst[out_pos + i] = t_curr[i].v
		}
		for i := 0; i < 32; i++ {
			t_prev[i].v = t_curr[i].v
			t_curr[i].v = 0
		}
		out_pos += take
		block_idx++
	}
	for i := 0; i < 32; i++ {
		t_prev[i].v = 0
		t_curr[i].v = 0
	}
	return dst.len
}

// hkdf_sha256_into derives dst.len key bytes via RFC 5869 HKDF-SHA-256 Extract+Expand.
pub fn hkdf_sha256_into(salt []u8, ikm []u8, info []u8, mut dst []u8) !int {
	if dst.len == 0 || dst.len > hkdf_sha256_max_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid hkdf output length')
	}
	mut storage := [hmac_sha256_bytes]u8{}
	mut prk := unsafe { (&u8(&storage[0])).vbytes(storage.len) }
	defer {
		memory.zeroize_bytes(mut prk)
	}
	hkdf_sha256_extract_into(salt, ikm, mut prk)!
	hkdf_sha256_expand_into(prk, info, mut dst)!
	return dst.len
}

// constant_time_equal compares two byte slices in constant time via vlib crypto.subtle.
pub fn constant_time_equal(a []u8, b []u8) bool {
	return subtle.constant_time_compare(a, b) == 1
}

fn kat_eq_fixed32(actual [32]u8, expected [32]u8) bool {
	mut diff := u8(0)
	for i := 0; i < 32; i++ {
		diff |= actual[i] ^ expected[i]
	}
	return diff == 0
}

fn kat_eq_arr32(actual []u8, expected [32]u8) bool {
	if actual.len != 32 {
		return false
	}
	mut diff := u8(0)
	for i := 0; i < 32; i++ {
		diff |= actual[i] ^ expected[i]
	}
	return diff == 0
}

fn kat_eq_arr42(actual []u8, expected [42]u8) bool {
	if actual.len != 42 {
		return false
	}
	mut diff := u8(0)
	for i := 0; i < 42; i++ {
		diff |= actual[i] ^ expected[i]
	}
	return diff == 0
}

fn kat_eq_arr48(actual []u8, expected [48]u8) bool {
	if actual.len != 48 {
		return false
	}
	mut diff := u8(0)
	for i := 0; i < 48; i++ {
		diff |= actual[i] ^ expected[i]
	}
	return diff == 0
}

fn kat_eq_arr64(actual []u8, expected [64]u8) bool {
	if actual.len != 64 {
		return false
	}
	mut diff := u8(0)
	for i := 0; i < 64; i++ {
		diff |= actual[i] ^ expected[i]
	}
	return diff == 0
}

// run_builtin_kat executes official NIST FIPS 180-4, RFC 4231, and RFC 5869 known-answer tests.
pub fn run_builtin_kat() ! {
	abc := 'abc'.bytes()
	defer {
		unsafe { abc.free() }
	}
	empty := []u8{}

	// NIST FIPS 180-4 SHA-256 ("")
	d256_empty := sha256(empty)
	d256_empty_bytes := d256_empty.bytes()
	exp_256_empty := [
		u8(0xe3),
		0xb0,
		0xc4,
		0x42,
		0x98,
		0xfc,
		0x1c,
		0x14,
		0x9a,
		0xfb,
		0xf4,
		0xc8,
		0x99,
		0x6f,
		0xb9,
		0x24,
		0x27,
		0xae,
		0x41,
		0xe4,
		0x64,
		0x9b,
		0x93,
		0x4c,
		0xa4,
		0x95,
		0x99,
		0x1b,
		0x78,
		0x52,
		0xb8,
		0x55,
	]!
	if !kat_eq_fixed32(d256_empty_bytes, exp_256_empty) {
		return errors.new_literal(err_kat_failed, .corrupt, 'sha256 empty kat failed')
	}

	// NIST FIPS 180-4 SHA-256 ("abc")
	d256_abc := sha256(abc)
	d256_abc_bytes := d256_abc.bytes()
	exp_256_abc := [
		u8(0xba),
		0x78,
		0x16,
		0xbf,
		0x8f,
		0x01,
		0xcf,
		0xea,
		0x41,
		0x41,
		0x40,
		0xde,
		0x5d,
		0xae,
		0x22,
		0x23,
		0xb0,
		0x03,
		0x61,
		0xa3,
		0x96,
		0x17,
		0x7a,
		0x9c,
		0xb4,
		0x10,
		0xff,
		0x61,
		0xf2,
		0x00,
		0x15,
		0xad,
	]!
	if !kat_eq_fixed32(d256_abc_bytes, exp_256_abc) {
		return errors.new_literal(err_kat_failed, .corrupt, 'sha256 abc kat failed')
	}

	// NIST FIPS 180-4 SHA-384 ("abc")
	mut out384 := []u8{len: sha384_bytes, cap: sha384_bytes}
	defer {
		unsafe { out384.free() }
	}
	sha384_into(abc, mut out384) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'sha384 abc kat error')
	}
	exp_384_abc := [
		u8(0xcb),
		0x00,
		0x75,
		0x3f,
		0x45,
		0xa3,
		0x5e,
		0x8b,
		0xb5,
		0xa0,
		0x3d,
		0x69,
		0x9a,
		0xc6,
		0x50,
		0x07,
		0x27,
		0x2c,
		0x32,
		0xab,
		0x0e,
		0xde,
		0xd1,
		0x63,
		0x1a,
		0x8b,
		0x60,
		0x5a,
		0x43,
		0xff,
		0x5b,
		0xed,
		0x80,
		0x86,
		0x07,
		0x2b,
		0xa1,
		0xe7,
		0xcc,
		0x23,
		0x58,
		0xba,
		0xec,
		0xa1,
		0x34,
		0xc8,
		0x25,
		0xa7,
	]!
	if !kat_eq_arr48(out384, exp_384_abc) {
		return errors.new_literal(err_kat_failed, .corrupt, 'sha384 abc kat failed')
	}

	// NIST FIPS 180-4 SHA-512 ("abc")
	mut out512 := []u8{len: sha512_bytes, cap: sha512_bytes}
	defer {
		unsafe { out512.free() }
	}
	sha512_into(abc, mut out512) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'sha512 abc kat error')
	}
	exp_512_abc := [
		u8(0xdd),
		0xaf,
		0x35,
		0xa1,
		0x93,
		0x61,
		0x7a,
		0xba,
		0xcc,
		0x41,
		0x73,
		0x49,
		0xae,
		0x20,
		0x41,
		0x31,
		0x12,
		0xe6,
		0xfa,
		0x4e,
		0x89,
		0xa9,
		0x7e,
		0xa2,
		0x0a,
		0x9e,
		0xee,
		0xe6,
		0x4b,
		0x55,
		0xd3,
		0x9a,
		0x21,
		0x92,
		0x99,
		0x2a,
		0x27,
		0x4f,
		0xc1,
		0xa8,
		0x36,
		0xba,
		0x3c,
		0x23,
		0xa3,
		0xfe,
		0xeb,
		0xbd,
		0x45,
		0x4d,
		0x44,
		0x23,
		0x64,
		0x3c,
		0xe8,
		0x0e,
		0x2a,
		0x9a,
		0xc9,
		0x4f,
		0xa5,
		0x4c,
		0xa4,
		0x9f,
	]!
	if !kat_eq_arr64(out512, exp_512_abc) {
		return errors.new_literal(err_kat_failed, .corrupt, 'sha512 abc kat failed')
	}

	// RFC 4231 HMAC-SHA-256 Case 2: key="Jefe", data="what do ya want for nothing?"
	hmac_key := 'Jefe'.bytes()
	defer {
		unsafe { hmac_key.free() }
	}
	hmac_data := 'what do ya want for nothing?'.bytes()
	defer {
		unsafe { hmac_data.free() }
	}
	mut hmac_out := []u8{len: hmac_sha256_bytes, cap: hmac_sha256_bytes}
	defer {
		unsafe { hmac_out.free() }
	}
	hmac_sha256_into(hmac_key, hmac_data, mut hmac_out) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'hmac sha256 kat error')
	}
	exp_hmac := [
		u8(0x5b),
		0xdc,
		0xc1,
		0x46,
		0xbf,
		0x60,
		0x75,
		0x4e,
		0x6a,
		0x04,
		0x24,
		0x26,
		0x08,
		0x95,
		0x75,
		0xc7,
		0x5a,
		0x00,
		0x3f,
		0x08,
		0x9d,
		0x27,
		0x39,
		0x83,
		0x9d,
		0xec,
		0x58,
		0xb9,
		0x64,
		0xec,
		0x38,
		0x43,
	]!
	if !kat_eq_arr32(hmac_out, exp_hmac) {
		return errors.new_literal(err_kat_failed, .corrupt, 'hmac sha256 kat failed')
	}

	// RFC 5869 HKDF-SHA-256 Case 1
	ikm := []u8{len: 22, init: u8(0x0b)}
	defer {
		unsafe { ikm.free() }
	}
	mut salt := []u8{len: 13, cap: 13}
	defer {
		unsafe { salt.free() }
	}
	for i := 0; i < 13; i++ {
		salt[i] = u8(i)
	}
	mut info := []u8{len: 10, cap: 10}
	defer {
		unsafe { info.free() }
	}
	for i := 0; i < 10; i++ {
		info[i] = u8(0xf0 + i)
	}
	mut okm := []u8{len: 42, cap: 42}
	defer {
		unsafe { okm.free() }
	}
	hkdf_sha256_into(salt, ikm, info, mut okm) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'hkdf sha256 kat error')
	}
	exp_okm := [
		u8(0x3c),
		0xb2,
		0x5f,
		0x25,
		0xfa,
		0xac,
		0xd5,
		0x7a,
		0x90,
		0x43,
		0x4f,
		0x64,
		0xd0,
		0x36,
		0x2f,
		0x2a,
		0x2d,
		0x2d,
		0x0a,
		0x90,
		0xcf,
		0x1a,
		0x5a,
		0x4c,
		0x5d,
		0xb0,
		0x2d,
		0x56,
		0xec,
		0xc4,
		0xc5,
		0xbf,
		0x34,
		0x00,
		0x72,
		0x08,
		0xd5,
		0xb8,
		0x87,
		0x18,
		0x58,
		0x65,
	]!
	if !kat_eq_arr42(okm, exp_okm) {
		return errors.new_literal(err_kat_failed, .corrupt, 'hkdf sha256 kat failed')
	}
}

// EntropyFillFn fills the supplied buffer with cryptographically secure random bytes without resizing or replacing it.
pub type EntropyFillFn = fn (mut dst []u8, user_data voidptr) !

enum EntropyKind {
	unset
	os_csprng
	custom
}

// EntropySource represents a fail-closed CSPRNG handle (OS CSPRNG or explicit test callback).
pub struct EntropySource {
	kind      EntropyKind
	fill_fn   EntropyFillFn = unsafe { nil }
	user_data voidptr
}

// system_entropy returns an EntropySource backed by the OS CSPRNG (vlib crypto.rand).
pub fn system_entropy() EntropySource {
	return EntropySource{
		kind:      .os_csprng
		fill_fn:   unsafe { nil }
		user_data: unsafe { nil }
	}
}

// custom_entropy constructs an EntropySource backed by an explicit callback (user_data last).
pub fn custom_entropy(fill_fn EntropyFillFn, user_data voidptr) !EntropySource {
	if fill_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil entropy callback')
	}
	return EntropySource{
		kind:      .custom
		fill_fn:   fill_fn
		user_data: user_data
	}
}

// is_valid reports whether e is initialized.
pub fn (e EntropySource) is_valid() bool {
	if e.kind == .os_csprng {
		return true
	}
	return e.kind == .custom && e.fill_fn != unsafe { nil }
}

// fill_into fills dst with random bytes via a staged scratch buffer so dst is never partially modified on error.
pub fn (e EntropySource) fill_into(mut dst []u8) ! {
	if !e.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized entropy source')
	}
	if dst.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty entropy destination')
	}
	// vlint:allow(mem-into-direct-alloc): Stage arbitrary-length entropy so partial provider failures cannot alter dst.
	mut scratch := []u8{len: dst.len, cap: dst.len}
	defer {
		if scratch.len > 0 {
			memory.zeroize_bytes(mut scratch)
		}
		unsafe { scratch.free() }
	}
	e.fill_staged(mut scratch)!
	for i := 0; i < dst.len; i++ {
		dst[i] = scratch[i]
	}
}

fn (e EntropySource) fill_staged(mut scratch []u8) ! {
	if e.kind == .os_csprng {
		rand.read(mut scratch) or {
			errors.destroy_error(err)
			return errors.new_literal(err_entropy_unavailable, .unavailable, 'os csprng unavailable')
		}
	} else {
		e.fill_fn(mut scratch, e.user_data) or {
			errors.destroy_error(err)
			return errors.new_literal(err_entropy_unavailable, .unavailable, 'custom entropy source failed')
		}
	}
}

// PersistCounterFn durably persists the next reserved counter before NonceGuard issues a nonce.
pub type PersistCounterFn = fn (key_id string, next_counter u64, user_data voidptr) !

// NoncePolicy defines per-key nonce generation mode, hard ceiling, and rekey threshold.
// Note: .random_96_bounded is collision-bounded (<= 2^32 messages), not deterministically unique.
pub struct NoncePolicy {
pub:
	mode                      NonceMode
	max_messages              u64
	rekey_threshold           u64
	require_crash_persistence bool
}

// validate enforces explicit NonceMode, positive ceilings, rekey <= max, and random-96 birthday cap.
pub fn (p NoncePolicy) validate() ! {
	if p.mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unset nonce mode')
	}
	if p.max_messages == 0 || p.rekey_threshold == 0 || p.rekey_threshold > p.max_messages {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid nonce limits')
	}
	if p.mode == .random_96_bounded && p.max_messages > random_nonce_96_max_messages {
		return errors.new_literal(err_invalid_config, .invalid_input, 'random 96-bit nonce max_messages exceeds 2^32 birthday bound')
	}
}

// NonceGuardConfig binds a NonceGuard to a key_id, policy, entropy source, and optional durable counter hook.
pub struct NonceGuardConfig {
pub:
	key_id        string
	policy        NoncePolicy
	prefix_u32    u32
	start_counter u64
	entropy       EntropySource
	persist_fn    PersistCounterFn = unsafe { nil }
	persist_data  voidptr
}

// validate checks key_id, policy, u64 counter non-wraparound, entropy for random mode, and durable persist hook when required.
pub fn (c NonceGuardConfig) validate() ! {
	if c.key_id == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nonce guard requires non-empty key_id')
	}
	c.policy.validate()!
	if c.policy.mode == .monotonic_counter_96 {
		if c.policy.max_messages - 1 > max_u64 - c.start_counter {
			return errors.new_literal(err_invalid_config, .invalid_input, 'monotonic nonce counter range overflows u64')
		}
		if c.policy.require_crash_persistence && c.persist_fn == unsafe { nil } {
			return errors.new_literal(err_invalid_config, .invalid_input, 'crash persistence required without persist_fn callback')
		}
		// Persisted next_counter must stay strictly greater than every issued counter to prevent nonce reuse after crash recovery.
		if (c.policy.require_crash_persistence || c.persist_fn != unsafe { nil })
			&& c.policy.max_messages > max_u64 - c.start_counter {
			return errors.new_literal(err_invalid_config, .invalid_input, 'crash-persisted monotonic nonce next_counter overflows u64')
		}
	}
	if c.policy.mode == .random_96_bounded && !c.entropy.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'random nonce mode requires valid entropy source')
	}
}

// NonceGuard enforces per-key 96-bit nonce lifecycle, rekey signaling, and hard exhaustion.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct NonceGuard {
mut:
	mtx          &sync.Mutex = unsafe { nil }
	bound_key_id string
	policy       NoncePolicy
	prefix       u32
	counter      u64
	issued       u64
	entropy      EntropySource
	persist_fn   PersistCounterFn = unsafe { nil }
	persist_data voidptr
	initialized  bool
}

// new_nonce_guard constructs a validated key-bound NonceGuard.
pub fn new_nonce_guard(cfg NonceGuardConfig) !NonceGuard {
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	return NonceGuard{
		mtx:          mtx
		bound_key_id: cfg.key_id.clone()
		policy:       cfg.policy
		prefix:       cfg.prefix_u32
		counter:      cfg.start_counter
		issued:       0
		entropy:      cfg.entropy
		persist_fn:   cfg.persist_fn
		persist_data: cfg.persist_data
		initialized:  true
	}
}

// is_valid reports whether g is initialized.
pub fn (g &NonceGuard) is_valid() bool {
	return g.initialized && g.mtx != unsafe { nil }
}

// key_id returns a borrowed view of the key ID bound to g.
pub fn (g &NonceGuard) key_id() string {
	return g.bound_key_id
}

// next_nonce_into writes the next 12-byte nonce into dst atomically or fails closed on exhaustion.
pub fn (mut g NonceGuard) next_nonce_into(mut dst []u8) !int {
	if !g.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized nonce guard')
	}
	if dst.len < nonce_96_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 12 bytes')
	}
	g.mtx.lock()
	defer {
		g.mtx.unlock()
	}
	if g.issued >= g.policy.max_messages {
		return errors.new_literal(err_nonce_exhausted, .limit_exceeded, 'nonce guard exhausted')
	}
	if g.policy.mode == .monotonic_counter_96 {
		cur := g.counter
		if g.persist_fn != unsafe { nil } && cur == max_u64 {
			return errors.new_literal(err_nonce_exhausted, .limit_exceeded, 'persisted nonce counter cannot advance past max_u64')
		}
		next_c := if cur < max_u64 { cur + 1 } else { max_u64 }
		if g.persist_fn != unsafe { nil } {
			g.persist_fn(g.bound_key_id, next_c, g.persist_data) or {
				errors.destroy_error(err)
				return errors.new_literal(err_provider_unavailable, .unavailable, 'nonce counter persistence failed')
			}
		}
		dst[0] = u8(g.prefix >> 24)
		dst[1] = u8(g.prefix >> 16)
		dst[2] = u8(g.prefix >> 8)
		dst[3] = u8(g.prefix)
		dst[4] = u8(cur >> 56)
		dst[5] = u8(cur >> 48)
		dst[6] = u8(cur >> 40)
		dst[7] = u8(cur >> 32)
		dst[8] = u8(cur >> 24)
		dst[9] = u8(cur >> 16)
		dst[10] = u8(cur >> 8)
		dst[11] = u8(cur)
		g.counter = next_c
		g.issued++
		return nonce_96_bytes
	}
	mut storage := [nonce_96_bytes]u8{}
	mut tmp := unsafe { (&u8(&storage[0])).vbytes(storage.len) }
	defer {
		memory.zeroize_bytes(mut tmp)
	}
	mut staged := tmp
	unsafe { staged.flags.set(.nofree | .nogrow) }
	g.entropy.fill_staged(mut staged)!
	if staged.data != tmp.data || staged.len != tmp.len || staged.cap != tmp.cap {
		return errors.new_literal(err_entropy_unavailable, .unavailable, 'custom entropy source changed nonce buffer')
	}
	for i := 0; i < nonce_96_bytes; i++ {
		dst[i] = tmp[i]
	}
	g.issued++
	return nonce_96_bytes
}

// issued_count returns how many nonces have been issued by g under lock.
pub fn (mut g NonceGuard) issued_count() u64 {
	if !g.is_valid() {
		return 0
	}
	g.mtx.lock()
	n := g.issued
	g.mtx.unlock()
	return n
}

// needs_rekey reports under lock whether issued_count has reached rekey_threshold.
pub fn (mut g NonceGuard) needs_rekey() bool {
	if !g.is_valid() {
		return false
	}
	g.mtx.lock()
	rekey := g.issued >= g.policy.rekey_threshold
	g.mtx.unlock()
	return rekey
}

// destroy releases g's key_id and mutex idempotently under -gc none.
pub fn (mut g NonceGuard) destroy() {
	if !g.initialized {
		return
	}
	g.initialized = false
	if g.bound_key_id.len > 0 {
		unsafe { g.bound_key_id.free() }
	}
	g.bound_key_id = ''
	if g.mtx != unsafe { nil } {
		g.mtx.destroy()
		unsafe { free(g.mtx) }
		g.mtx = unsafe { nil }
	}
}

// KeyConfig declares key identity, algorithm, single usage binding, and policy mode.
pub struct KeyConfig {
pub:
	key_id      string
	algorithm   AlgorithmId
	usage       KeyUsage
	policy_mode AlgorithmPolicyMode
}

// validate enforces non-empty key_id, valid approved algorithm, and strict algorithm-to-usage binding.
pub fn (c KeyConfig) validate() ! {
	if c.key_id == '' || c.usage == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid key config')
	}
	validate_algorithm(c.algorithm, c.policy_mode)!
	if !is_valid_key_usage_for_algorithm(c.algorithm, c.usage) {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key usage incompatible with algorithm')
	}
}

// Key owns key material privately with explicit lifecycle states and best-effort memory.zeroize_bytes teardown.
// Raw key bytes are never exposed publicly; use operation-scoped helpers or audited providers.
// Single owner; call destroy() idempotently under -gc none.
pub struct Key {
mut:
	id          string
	alg         AlgorithmId
	use         KeyUsage
	st          KeyState
	material    []u8
	initialized bool
}

// new_key constructs an active Key by deep-cloning raw_bytes after checking config and exact length bounds.
pub fn new_key(cfg KeyConfig, raw_bytes []u8) !Key {
	cfg.validate()!
	validate_key_material_len(cfg.algorithm, raw_bytes.len)!
	mut mat := []u8{len: raw_bytes.len, cap: raw_bytes.len}
	unsafe { mat.flags.set(.noslices) }
	for i := 0; i < raw_bytes.len; i++ {
		mat[i] = raw_bytes[i]
	}
	return Key{
		id:          cfg.key_id.clone()
		alg:         cfg.algorithm
		use:         cfg.usage
		st:          .active
		material:    mat
		initialized: true
	}
}

// is_valid reports whether k is initialized and not destroyed.
pub fn (k &Key) is_valid() bool {
	return k.initialized && k.st != .unset && k.st != .destroyed
}

// key_id returns a borrowed view of k's identifier.
pub fn (k &Key) key_id() string {
	return k.id
}

// algorithm returns k's AlgorithmId.
pub fn (k &Key) algorithm() AlgorithmId {
	return k.alg
}

// usage returns k's bound KeyUsage.
pub fn (k &Key) usage() KeyUsage {
	return k.use
}

// state returns k's current KeyState.
pub fn (k &Key) state() KeyState {
	return k.st
}

// material_len returns the byte length of retained key material (0 when destroyed).
pub fn (k &Key) material_len() int {
	return if k.is_valid() { k.material.len } else { 0 }
}

// KeyOpFn receives a scoped read-only key byte slice inside an audited internal adapter operation.
pub type KeyOpFn = fn (secret []u8, user_data voidptr) !int

// with_key_for_usage executes op with k's secret bytes strictly after enforcing usage, algorithm, and state.
// When require_active is true, only .active keys are permitted (sealing/signing); otherwise .active/.rotate_pending/.retired.
pub fn (k &Key) with_key_for_usage(expected_alg AlgorithmId, expected_usage KeyUsage, require_active bool, op KeyOpFn, user_data voidptr) !int {
	if !k.is_valid() {
		return errors.new_literal(err_key_state, .conflict, 'key is uninitialized or destroyed')
	}
	if k.alg != expected_alg || k.use != expected_usage {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key algorithm or usage mismatch')
	}
	if require_active && k.st != .active {
		return errors.new_literal(err_key_state, .conflict, 'operation requires an active key')
	}
	if op == unsafe { nil } {
		return errors.new_literal(err_invalid_input, .invalid_input, 'nil key operation callback')
	}
	return op(k.material, user_data)
}

// mark_rotate_pending transitions an .active key to .rotate_pending.
pub fn (mut k Key) mark_rotate_pending() ! {
	if !k.is_valid() || k.st != .active {
		return errors.new_literal(err_key_state, .conflict, 'only active key can enter rotate_pending')
	}
	k.st = .rotate_pending
}

// retire transitions an .active or .rotate_pending key to .retired.
pub fn (mut k Key) retire() ! {
	if !k.is_valid() || (k.st != .active && k.st != .rotate_pending) {
		return errors.new_literal(err_key_state, .conflict, 'key cannot transition to retired')
	}
	k.st = .retired
}

// destroy zeroizes key material on a best-effort basis and frees owned buffers idempotently.
pub fn (mut k Key) destroy() {
	if !k.initialized {
		return
	}
	k.initialized = false
	k.st = .destroyed
	if k.material.cap > 0 {
		// material is exclusively owned and is never resized or sliced.
		unsafe { k.material.len = k.material.cap }
		memory.zeroize_bytes(mut k.material)
		unsafe { k.material.free() }
	}
	k.material = []u8{}
	if k.id.len > 0 {
		unsafe { k.id.free() }
	}
	k.id = ''
}

// ProviderSelfTestFn executes provider known-answer self-tests and fails closed on mismatch.
pub type ProviderSelfTestFn = fn (self voidptr) !

// AeadSealFn seals plaintext + aad under key and nonce into dst, returning written byte count.
pub type AeadSealFn = fn (self voidptr, key []u8, nonce []u8, plaintext []u8, aad []u8, mut dst []u8) !int

// AeadOpenFn verifies tag before decrypting ciphertext + aad into dst, returning plaintext byte count.
pub type AeadOpenFn = fn (self voidptr, key []u8, nonce []u8, ciphertext []u8, aad []u8, mut dst []u8) !int

// AeadProviderRef describes an audited external AEAD provider vtable prior to self-test gating.
pub struct AeadProviderRef {
pub:
	self         voidptr
	name         string
	algorithm    AlgorithmId
	tag_bytes    int
	nonce_bytes  int
	seal_fn      AeadSealFn         = unsafe { nil }
	open_fn      AeadOpenFn         = unsafe { nil }
	self_test_fn ProviderSelfTestFn = unsafe { nil }
}

// validate enforces approved AEAD algorithm, exact 12-byte nonce and 16-byte tag, and non-nil callbacks.
pub fn (p AeadProviderRef) validate() ! {
	if p.name == '' || p.seal_fn == unsafe { nil } || p.open_fn == unsafe { nil }
		|| p.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'invalid or incomplete aead provider')
	}
	if !is_aead_algorithm(p.algorithm) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'provider algorithm is not an approved aead')
	}
	if p.nonce_bytes != nonce_96_bytes || p.tag_bytes != 16 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'approved aead requires 12-byte nonce and 16-byte tag')
	}
}

// AeadProvider is a self-tested, operational handle to an audited external AEAD provider.
// Constructed solely through open_aead_provider(), guaranteeing self_test() succeeded.
pub struct AeadProvider {
	ref         AeadProviderRef
	self_tested bool
}

// open_aead_provider validates ref and runs its mandatory KAT self_test() before returning an operational handle.
pub fn open_aead_provider(ref AeadProviderRef) !AeadProvider {
	ref.validate()!
	ref.self_test_fn(ref.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'aead provider self_test failed')
	}
	return AeadProvider{
		ref:         ref
		self_tested: true
	}
}

// is_valid reports whether p passed validation and mandatory self_test().
pub fn (p AeadProvider) is_valid() bool {
	return p.self_tested && p.ref.seal_fn != unsafe { nil } && p.ref.open_fn != unsafe { nil }
}

// algorithm returns the bound AEAD AlgorithmId.
pub fn (p AeadProvider) algorithm() AlgorithmId {
	return p.ref.algorithm
}

// seal_into validates key state (.active), usage, algorithm, nonce length, and stages output atomically into dst.
pub fn (p AeadProvider) seal_into(key &Key, nonce []u8, plaintext []u8, aad []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized aead provider')
	}
	if !key.is_valid() {
		return errors.new_literal(err_key_state, .conflict, 'key is uninitialized or destroyed')
	}
	if key.usage() != .aead_seal_open || key.algorithm() != p.ref.algorithm {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key usage or algorithm mismatch')
	}
	if key.state() != .active {
		return errors.new_literal(err_key_state, .conflict, 'sealing requires an active key')
	}
	if nonce.len != p.ref.nonce_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid aead nonce length')
	}
	// Defensive overflow guard for plaintext.len + tag_bytes (unreachable to allocate on 64-bit).
	if plaintext.len > max_int - p.ref.tag_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'aead plaintext length overflows buffer bound')
	}
	expected_len := plaintext.len + p.ref.tag_bytes
	if dst.len < expected_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than ciphertext + tag')
	}
	// vlint:allow(mem-into-direct-alloc): Stage the full variable-length ciphertext before committing to dst.
	mut scratch := []u8{len: expected_len, cap: expected_len}
	defer {
		if scratch.len > 0 {
			memory.zeroize_bytes(mut scratch)
		}
		unsafe { scratch.free() }
	}
	n := p.ref.seal_fn(p.ref.self, key.material, nonce, plaintext, aad, mut scratch) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_unavailable, .unavailable, 'aead provider seal failed')
	}
	if n != expected_len {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'aead provider returned invalid sealed length')
	}
	for i := 0; i < n; i++ {
		dst[i] = scratch[i]
	}
	return n
}

// seal_with_guard_into obtains the next nonce from a key-bound NonceGuard and seals atomically into dst_nonce and dst.
pub fn (p AeadProvider) seal_with_guard_into(key &Key, mut guard NonceGuard, plaintext []u8, aad []u8, mut dst_nonce []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized aead provider')
	}
	if !key.is_valid() || !guard.is_valid() || guard.key_id() != key.key_id() {
		return errors.new_literal(err_key_usage_mismatch, .conflict, 'nonce guard key_id does not match key')
	}
	if key.usage() != .aead_seal_open || key.algorithm() != p.ref.algorithm {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key usage or algorithm mismatch')
	}
	if key.state() != .active {
		return errors.new_literal(err_key_state, .conflict, 'sealing requires an active key')
	}
	if dst_nonce.len < p.ref.nonce_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'nonce destination buffer too small')
	}
	if plaintext.len > max_int - p.ref.tag_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'aead plaintext length overflows buffer bound')
	}
	if dst.len < plaintext.len + p.ref.tag_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than ciphertext + tag')
	}
	mut storage := [nonce_96_bytes]u8{}
	mut scratch_nonce := unsafe { (&u8(&storage[0])).vbytes(storage.len) }
	defer {
		memory.zeroize_bytes(mut scratch_nonce)
	}
	guard.next_nonce_into(mut scratch_nonce)!
	p.seal_into(key, scratch_nonce, plaintext, aad, mut dst)!
	for i := 0; i < p.ref.nonce_bytes; i++ {
		dst_nonce[i] = scratch_nonce[i]
	}
	return plaintext.len + p.ref.tag_bytes
}

// open_into validates key state, usage, algorithm, nonce/tag lengths, and stages decrypted plaintext atomically (zeroizing scratch on auth failure).
pub fn (p AeadProvider) open_into(key &Key, nonce []u8, ciphertext []u8, aad []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized aead provider')
	}
	if !key.is_valid() {
		return errors.new_literal(err_key_state, .conflict, 'key is uninitialized or destroyed')
	}
	if key.usage() != .aead_seal_open || key.algorithm() != p.ref.algorithm {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key usage or algorithm mismatch')
	}
	if nonce.len != p.ref.nonce_bytes || ciphertext.len < p.ref.tag_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid aead nonce or ciphertext length')
	}
	expected_len := ciphertext.len - p.ref.tag_bytes
	if dst.len < expected_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than plaintext')
	}
	// vlint:allow(mem-into-direct-alloc): Stage variable-length plaintext to keep dst untouched on authentication failure.
	mut scratch := []u8{len: expected_len, cap: expected_len}
	defer {
		if scratch.len > 0 {
			memory.zeroize_bytes(mut scratch)
		}
		unsafe { scratch.free() }
	}
	n := p.ref.open_fn(p.ref.self, key.material, nonce, ciphertext, aad, mut scratch) or {
		errors.destroy_error(err)
		return errors.new_literal(err_auth_failed, .corrupt, 'aead authentication failed')
	}
	if n != expected_len {
		return errors.new_literal(err_auth_failed, .corrupt, 'aead authentication failed')
	}
	for i := 0; i < n; i++ {
		dst[i] = scratch[i]
	}
	return n
}

// SigSignFn signs message under secret key bytes into dst, returning signature byte length.
pub type SigSignFn = fn (self voidptr, secret_key []u8, message []u8, mut dst []u8) !int

// SigVerifyFn verifies signature over message under public_key, returning true iff valid.
pub type SigVerifyFn = fn (self voidptr, public_key []u8, message []u8, signature []u8) !bool

// SignatureProviderRef describes an audited external signature provider vtable prior to self-test gating.
pub struct SignatureProviderRef {
pub:
	self         voidptr
	name         string
	algorithm    AlgorithmId
	sign_fn      SigSignFn          = unsafe { nil }
	verify_fn    SigVerifyFn        = unsafe { nil }
	self_test_fn ProviderSelfTestFn = unsafe { nil }
}

// validate enforces a genuine signature AlgorithmId (rejecting hashes/MACs/AEADs/KEMs) and non-nil callbacks.
pub fn (p SignatureProviderRef) validate() ! {
	if p.name == '' || p.verify_fn == unsafe { nil } || p.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'invalid or incomplete signature provider')
	}
	if !is_signature_algorithm(p.algorithm) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'provider algorithm is not an approved signature algorithm')
	}
}

// SignatureProvider is a self-tested, operational handle to an audited external signature provider.
// Constructed solely through open_signature_provider(), guaranteeing self_test() succeeded.
pub struct SignatureProvider {
	ref         SignatureProviderRef
	self_tested bool
}

// open_signature_provider validates ref and runs its mandatory KAT self_test() before returning an operational handle.
pub fn open_signature_provider(ref SignatureProviderRef) !SignatureProvider {
	ref.validate()!
	ref.self_test_fn(ref.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'signature provider self_test failed')
	}
	return SignatureProvider{
		ref:         ref
		self_tested: true
	}
}

// is_valid reports whether p passed validation and mandatory self_test().
pub fn (p SignatureProvider) is_valid() bool {
	return p.self_tested && p.ref.verify_fn != unsafe { nil }
}

// algorithm returns the bound signature AlgorithmId.
pub fn (p SignatureProvider) algorithm() AlgorithmId {
	return p.ref.algorithm
}

fn (p SignatureProvider) invoke_sign(secret_key []u8, message []u8, mut dst []u8) !int {
	return p.ref.sign_fn(p.ref.self, secret_key, message, mut dst) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_unavailable, .unavailable, 'signature provider sign failed')
	}
}

// sign_into validates key state (.active), usage (.sign_verify), and algorithm, staging signature atomically into dst.
pub fn (p SignatureProvider) sign_into(key &Key, message []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	if p.ref.sign_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'signature provider has no sign callback')
	}
	if !key.is_valid() {
		return errors.new_literal(err_key_state, .conflict, 'key is uninitialized or destroyed')
	}
	if key.usage() != .sign_verify || key.algorithm() != p.ref.algorithm {
		return errors.new_literal(err_key_usage_mismatch, .invalid_input, 'key usage or algorithm mismatch')
	}
	if key.state() != .active {
		return errors.new_literal(err_key_state, .conflict, 'signing requires an active key')
	}
	_, sig_bytes, _ := slh_dsa_sha2_sizes(p.ref.algorithm)
	if dst.len == 0 || dst.len < sig_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'signature destination buffer too small')
	}
	staging_len := if sig_bytes > 0 { sig_bytes } else { dst.len }
	// vlint:allow(mem-into-direct-alloc): The provider chooses variable signature lengths; commit only validated output.
	mut scratch := []u8{len: staging_len, cap: staging_len}
	defer {
		memory.zeroize_bytes(mut scratch)
		unsafe { scratch.free() }
	}
	n := if sig_bytes > 0 {
		mut view := unsafe { scratch[..] }
		written := p.invoke_sign(key.material, message, mut view)!
		if view.data != scratch.data || view.len != scratch.len || view.cap != scratch.cap {
			return errors.new_literal(err_provider_unavailable, .unavailable, 'signature provider changed output buffer')
		}
		written
	} else {
		p.invoke_sign(key.material, message, mut scratch)!
	}
	if n <= 0 || n > staging_len || (sig_bytes > 0 && n != sig_bytes) {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'signature provider returned invalid length')
	}
	for i := 0; i < n; i++ {
		dst[i] = scratch[i]
	}
	return n
}

// verify validates inputs and verifies signature, returning err_auth_failed on mismatch (fail closed).
pub fn (p SignatureProvider) verify(public_key []u8, message []u8, signature []u8) ! {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	if public_key.len == 0 || signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty public key or signature')
	}
	pk_bytes, sig_bytes, _ := slh_dsa_sha2_sizes(p.ref.algorithm)
	if sig_bytes > 0 && (public_key.len != pk_bytes || signature.len != sig_bytes) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid slh-dsa public key or signature length')
	}
	ok := p.ref.verify_fn(p.ref.self, public_key, message, signature) or {
		errors.destroy_error(err)
		return errors.new_literal(err_auth_failed, .corrupt, 'signature verification failed')
	}
	if !ok {
		return errors.new_literal(err_auth_failed, .corrupt, 'signature verification failed')
	}
}

// Volatile element wrappers keep stack secret wipes DSE-resistant under -prod/-O2/-O3
// with zero heap allocations (avoiding V 0.5.3 address-taken memdup promotion).
struct VolatileU8 {
mut:
	volatile v u8
}

struct VolatileU32 {
mut:
	volatile v u32
}

struct VolatileU64 {
mut:
	volatile v u64
}

// Internal zero-alloc FIPS 180-4 SHA-256, SHA-384, and SHA-512 engines.

const k256 = [
	u32(0x428a2f98),
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	0x3956c25b,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	0x12835b01,
	0x243185be,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0x0fc19dc6,
	0x240ca1cc,
	0x2de92c6f,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x06ca6351,
	0x14292967,
	0x27b70a85,
	0x2e1b2138,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	0x106aa070,
	0x19a4c116,
	0x1e376c08,
	0x2748774c,
	0x34b0bcb5,
	0x391c0cb3,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2,
]!

const k512 = [
	u64(0x428a2f98d728ae22),
	0x7137449123ef65cd,
	0xb5c0fbcfec4d3b2f,
	0xe9b5dba58189dbbc,
	0x3956c25bf348b538,
	0x59f111f1b605d019,
	0x923f82a4af194f9b,
	0xab1c5ed5da6d8118,
	0xd807aa98a3030242,
	0x12835b0145706fbe,
	0x243185be4ee4b28c,
	0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f,
	0x80deb1fe3b1696b1,
	0x9bdc06a725c71235,
	0xc19bf174cf692694,
	0xe49b69c19ef14ad2,
	0xefbe4786384f25e3,
	0x0fc19dc68b8cd5b5,
	0x240ca1cc77ac9c65,
	0x2de92c6f592b0275,
	0x4a7484aa6ea6e483,
	0x5cb0a9dcbd41fbd4,
	0x76f988da831153b5,
	0x983e5152ee66dfab,
	0xa831c66d2db43210,
	0xb00327c898fb213f,
	0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2,
	0xd5a79147930aa725,
	0x06ca6351e003826f,
	0x142929670a0e6e70,
	0x27b70a8546d22ffc,
	0x2e1b21385c26c926,
	0x4d2c6dfc5ac42aed,
	0x53380d139d95b3df,
	0x650a73548baf63de,
	0x766a0abb3c77b2a8,
	0x81c2c92e47edaee6,
	0x92722c851482353b,
	0xa2bfe8a14cf10364,
	0xa81a664bbc423001,
	0xc24b8b70d0f89791,
	0xc76c51a30654be30,
	0xd192e819d6ef5218,
	0xd69906245565a910,
	0xf40e35855771202a,
	0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8,
	0x1e376c085141ab53,
	0x2748774cdf8eeb99,
	0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63,
	0x4ed8aa4ae3418acb,
	0x5b9cca4f7763e373,
	0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc,
	0x78a5636f43172f60,
	0x84c87814a1f0ab72,
	0x8cc702081a6439ec,
	0x90befffa23631e28,
	0xa4506cebde82bde9,
	0xbef9a3f7b2c67915,
	0xc67178f2e372532b,
	0xca273eceea26619c,
	0xd186b8c721c0c207,
	0xeada7dd6cde0eb1e,
	0xf57d4f7fee6ed178,
	0x06f067aa72176fba,
	0x0a637dc5a2c898a6,
	0x113f9804bef90dae,
	0x1b710b35131c471b,
	0x28db77f523047d84,
	0x32caab7b40c72493,
	0x3c9ebe0a15c9bebc,
	0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6,
	0x597f299cfc657e2a,
	0x5fcb6fab3ad6faec,
	0x6c44198c4a475817,
]!

struct Sha256Ctx {
mut:
	state   [8]VolatileU32
	total   u64
	buf     [64]VolatileU8
	buf_len int
}

fn sha256_ctx_new() Sha256Ctx {
	return Sha256Ctx{
		state: [
			VolatileU32{u32(0x6a09e667)},
			VolatileU32{u32(0xbb67ae85)},
			VolatileU32{u32(0x3c6ef372)},
			VolatileU32{u32(0xa54ff53a)},
			VolatileU32{u32(0x510e527f)},
			VolatileU32{u32(0x9b05688c)},
			VolatileU32{u32(0x1f83d9ab)},
			VolatileU32{u32(0x5be0cd19)},
		]!
	}
}

@[inline]
fn rotr32(x u32, n u32) u32 {
	return (x >> n) | (x << (32 - n))
}

fn (mut c Sha256Ctx) compress() {
	mut w := [64]VolatileU32{}
	for i := 0; i < 16; i++ {
		j := i * 4
		w[i].v = (u32(c.buf[j].v) << 24) | (u32(c.buf[j + 1].v) << 16) | (u32(c.buf[j + 2].v) << 8) | u32(c.buf[j +
			3].v)
	}
	for i := 16; i < 64; i++ {
		w15 := w[i - 15].v
		w2 := w[i - 2].v
		s0 := rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3)
		s1 := rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10)
		w[i].v = w[i - 16].v + s0 + w[i - 7].v + s1
	}
	mut a := c.state[0].v
	mut b := c.state[1].v
	mut cc := c.state[2].v
	mut d := c.state[3].v
	mut e := c.state[4].v
	mut f := c.state[5].v
	mut g := c.state[6].v
	mut h := c.state[7].v
	for i := 0; i < 64; i++ {
		s1 := rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
		ch := (e & f) ^ ((~e) & g)
		temp1 := h + s1 + ch + k256[i] + w[i].v
		s0 := rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
		maj := (a & b) ^ (a & cc) ^ (b & cc)
		temp2 := s0 + maj
		h = g
		g = f
		f = e
		e = d + temp1
		d = cc
		cc = b
		b = a
		a = temp1 + temp2
	}
	c.state[0].v += a
	c.state[1].v += b
	c.state[2].v += cc
	c.state[3].v += d
	c.state[4].v += e
	c.state[5].v += f
	c.state[6].v += g
	c.state[7].v += h
	for i := 0; i < 64; i++ {
		w[i].v = 0
	}
}

fn (mut c Sha256Ctx) update_byte(b u8) {
	c.buf[c.buf_len].v = b
	c.buf_len++
	c.total++
	if c.buf_len == 64 {
		c.compress()
		c.buf_len = 0
	}
}

fn (mut c Sha256Ctx) update(data []u8) {
	for i := 0; i < data.len; i++ {
		c.update_byte(data[i])
	}
}

fn (mut c Sha256Ctx) update_arr32(data [32]VolatileU8) {
	for i := 0; i < 32; i++ {
		c.update_byte(data[i].v)
	}
}

fn (mut c Sha256Ctx) update_arr64(data [64]VolatileU8) {
	for i := 0; i < 64; i++ {
		c.update_byte(data[i].v)
	}
}

fn (mut c Sha256Ctx) finish_arr(mut out [32]VolatileU8) {
	bit_len := c.total << 3
	c.buf[c.buf_len].v = 0x80
	c.buf_len++
	if c.buf_len > 56 {
		for c.buf_len < 64 {
			c.buf[c.buf_len].v = 0
			c.buf_len++
		}
		c.compress()
		c.buf_len = 0
	}
	for c.buf_len < 56 {
		c.buf[c.buf_len].v = 0
		c.buf_len++
	}
	c.buf[56].v = u8(bit_len >> 56)
	c.buf[57].v = u8(bit_len >> 48)
	c.buf[58].v = u8(bit_len >> 40)
	c.buf[59].v = u8(bit_len >> 32)
	c.buf[60].v = u8(bit_len >> 24)
	c.buf[61].v = u8(bit_len >> 16)
	c.buf[62].v = u8(bit_len >> 8)
	c.buf[63].v = u8(bit_len)
	c.compress()
	for i := 0; i < 8; i++ {
		w := c.state[i].v
		out[i * 4].v = u8(w >> 24)
		out[i * 4 + 1].v = u8(w >> 16)
		out[i * 4 + 2].v = u8(w >> 8)
		out[i * 4 + 3].v = u8(w)
	}
}

// Keep this wipe separately auditable in the optimized native code.
@[noinline]
fn (mut c Sha256Ctx) zeroize() {
	for i := 0; i < 8; i++ {
		c.state[i].v = 0
	}
	for i := 0; i < 64; i++ {
		c.buf[i].v = 0
	}
	c.total = 0
	c.buf_len = 0
}

fn hmac_sha256_expand_block(key []u8, t_prev [32]VolatileU8, has_prev bool, info []u8, counter u8, mut out [32]VolatileU8) {
	mut key_block := [64]VolatileU8{}
	mut ipad := [64]VolatileU8{}
	mut opad := [64]VolatileU8{}
	mut inner_hash := [32]VolatileU8{}
	if key.len > 64 {
		mut kctx := sha256_ctx_new()
		kctx.update(key)
		kctx.finish_arr(mut inner_hash)
		kctx.zeroize()
		for i := 0; i < 32; i++ {
			key_block[i].v = inner_hash[i].v
			inner_hash[i].v = 0
		}
	} else {
		for i := 0; i < key.len; i++ {
			key_block[i].v = key[i]
		}
	}
	for i := 0; i < 64; i++ {
		ipad[i].v = key_block[i].v ^ 0x36
		opad[i].v = key_block[i].v ^ 0x5c
	}
	mut ictx := sha256_ctx_new()
	ictx.update_arr64(ipad)
	if has_prev {
		ictx.update_arr32(t_prev)
	}
	ictx.update(info)
	ictx.update_byte(counter)
	ictx.finish_arr(mut inner_hash)
	ictx.zeroize()

	mut octx := sha256_ctx_new()
	octx.update_arr64(opad)
	octx.update_arr32(inner_hash)
	octx.finish_arr(mut out)
	octx.zeroize()

	for i := 0; i < 32; i++ {
		inner_hash[i].v = 0
	}
	for i := 0; i < 64; i++ {
		key_block[i].v = 0
		ipad[i].v = 0
		opad[i].v = 0
	}
}

struct Sha512Ctx {
mut:
	state    [8]VolatileU64
	total_lo u64
	total_hi u64
	buf      [128]VolatileU8
	buf_len  int
}

fn sha384_ctx_new() Sha512Ctx {
	return Sha512Ctx{
		state: [
			VolatileU64{u64(0xcbbb9d5dc1059ed8)},
			VolatileU64{u64(0x629a292a367cd507)},
			VolatileU64{u64(0x9159015a3070dd17)},
			VolatileU64{u64(0x152fecd8f70e5939)},
			VolatileU64{u64(0x67332667ffc00b31)},
			VolatileU64{u64(0x8eb44a8768581511)},
			VolatileU64{u64(0xdb0c2e0d64f98fa7)},
			VolatileU64{u64(0x47b5481dbefa4fa4)},
		]!
	}
}

fn sha512_ctx_new() Sha512Ctx {
	return Sha512Ctx{
		state: [
			VolatileU64{u64(0x6a09e667f3bcc908)},
			VolatileU64{u64(0xbb67ae8584caa73b)},
			VolatileU64{u64(0x3c6ef372fe94f82b)},
			VolatileU64{u64(0xa54ff53a5f1d36f1)},
			VolatileU64{u64(0x510e527fade682d1)},
			VolatileU64{u64(0x9b05688c2b3e6c1f)},
			VolatileU64{u64(0x1f83d9abfb41bd6b)},
			VolatileU64{u64(0x5be0cd19137e2179)},
		]!
	}
}

@[inline]
fn rotr64(x u64, n u64) u64 {
	return (x >> n) | (x << (64 - n))
}

fn (mut c Sha512Ctx) compress() {
	mut w := [80]VolatileU64{}
	for i := 0; i < 16; i++ {
		j := i * 8
		w[i].v = (u64(c.buf[j].v) << 56) | (u64(c.buf[j + 1].v) << 48) | (u64(c.buf[j + 2].v) << 40) | (u64(c.buf[j +
			3].v) << 32) | (u64(c.buf[j + 4].v) << 24) | (u64(c.buf[j + 5].v) << 16) | (u64(c.buf[j +
			6].v) << 8) | u64(c.buf[j + 7].v)
	}
	for i := 16; i < 80; i++ {
		w15 := w[i - 15].v
		w2 := w[i - 2].v
		s0 := rotr64(w15, 1) ^ rotr64(w15, 8) ^ (w15 >> 7)
		s1 := rotr64(w2, 19) ^ rotr64(w2, 61) ^ (w2 >> 6)
		w[i].v = w[i - 16].v + s0 + w[i - 7].v + s1
	}
	mut a := c.state[0].v
	mut b := c.state[1].v
	mut cc := c.state[2].v
	mut d := c.state[3].v
	mut e := c.state[4].v
	mut f := c.state[5].v
	mut g := c.state[6].v
	mut h := c.state[7].v
	for i := 0; i < 80; i++ {
		s1 := rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
		ch := (e & f) ^ ((~e) & g)
		temp1 := h + s1 + ch + k512[i] + w[i].v
		s0 := rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
		maj := (a & b) ^ (a & cc) ^ (b & cc)
		temp2 := s0 + maj
		h = g
		g = f
		f = e
		e = d + temp1
		d = cc
		cc = b
		b = a
		a = temp1 + temp2
	}
	c.state[0].v += a
	c.state[1].v += b
	c.state[2].v += cc
	c.state[3].v += d
	c.state[4].v += e
	c.state[5].v += f
	c.state[6].v += g
	c.state[7].v += h
	for i := 0; i < 80; i++ {
		w[i].v = 0
	}
}

fn (mut c Sha512Ctx) update(data []u8) {
	for i := 0; i < data.len; i++ {
		c.buf[c.buf_len].v = data[i]
		c.buf_len++
		c.total_lo++
		if c.total_lo == 0 {
			c.total_hi++
		}
		if c.buf_len == 128 {
			c.compress()
			c.buf_len = 0
		}
	}
}

fn (mut c Sha512Ctx) finish_into(mut dst []u8, num_words int) {
	bit_lo := c.total_lo << 3
	bit_hi := (c.total_hi << 3) | (c.total_lo >> 61)
	c.buf[c.buf_len].v = 0x80
	c.buf_len++
	if c.buf_len > 112 {
		for c.buf_len < 128 {
			c.buf[c.buf_len].v = 0
			c.buf_len++
		}
		c.compress()
		c.buf_len = 0
	}
	for c.buf_len < 112 {
		c.buf[c.buf_len].v = 0
		c.buf_len++
	}
	c.buf[112].v = u8(bit_hi >> 56)
	c.buf[113].v = u8(bit_hi >> 48)
	c.buf[114].v = u8(bit_hi >> 40)
	c.buf[115].v = u8(bit_hi >> 32)
	c.buf[116].v = u8(bit_hi >> 24)
	c.buf[117].v = u8(bit_hi >> 16)
	c.buf[118].v = u8(bit_hi >> 8)
	c.buf[119].v = u8(bit_hi)
	c.buf[120].v = u8(bit_lo >> 56)
	c.buf[121].v = u8(bit_lo >> 48)
	c.buf[122].v = u8(bit_lo >> 40)
	c.buf[123].v = u8(bit_lo >> 32)
	c.buf[124].v = u8(bit_lo >> 24)
	c.buf[125].v = u8(bit_lo >> 16)
	c.buf[126].v = u8(bit_lo >> 8)
	c.buf[127].v = u8(bit_lo)
	c.compress()
	for i := 0; i < num_words; i++ {
		w := c.state[i].v
		dst[i * 8] = u8(w >> 56)
		dst[i * 8 + 1] = u8(w >> 48)
		dst[i * 8 + 2] = u8(w >> 40)
		dst[i * 8 + 3] = u8(w >> 32)
		dst[i * 8 + 4] = u8(w >> 24)
		dst[i * 8 + 5] = u8(w >> 16)
		dst[i * 8 + 6] = u8(w >> 8)
		dst[i * 8 + 7] = u8(w)
	}
}

fn (mut c Sha512Ctx) zeroize() {
	for i := 0; i < 8; i++ {
		c.state[i].v = 0
	}
	for i := 0; i < 128; i++ {
		c.buf[i].v = 0
	}
	c.total_lo = 0
	c.total_hi = 0
	c.buf_len = 0
}
