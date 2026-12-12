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
	return id == .ml_kem_512 || id == .ml_kem_768 || id == .ml_kem_1024 || id == .ml_dsa_44
		|| id == .ml_dsa_65 || id == .ml_dsa_87 || id == .slh_dsa_sha2_128s
}

// is_aead_algorithm reports whether id is an approved AEAD cipher suite.
pub fn is_aead_algorithm(id AlgorithmId) bool {
	return id == .aes_256_gcm || id == .chacha20_poly1305
}

// is_signature_algorithm reports whether id is an approved digital signature algorithm.
pub fn is_signature_algorithm(id AlgorithmId) bool {
	return id == .ed25519 || id == .ecdsa_p256 || id == .ml_dsa_44 || id == .ml_dsa_65
		|| id == .ml_dsa_87 || id == .slh_dsa_sha2_128s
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
		.slh_dsa_sha2_128s { byte_len == 64 }
		else { false }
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
	}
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
	_ = data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// sha512_into computes FIPS 180-4 SHA-512 into dst (64 bytes), leaving dst untouched on error.
pub fn sha512_into(data []u8, mut dst []u8) !int {
	if dst.len < sha512_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 64 bytes')
	}
	_ = data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// hmac_sha256_into computes RFC 2104 HMAC-SHA-256 into dst (32 bytes), leaving dst untouched on error.
pub fn hmac_sha256_into(key []u8, data []u8, mut dst []u8) !int {
	if dst.len < hmac_sha256_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer smaller than 32 bytes')
	}
	_ = key
	_ = data
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = salt
	_ = ikm
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// hkdf_sha256_expand_into computes RFC 5869 HKDF-Expand(prk, info, dst.len) into dst.
pub fn hkdf_sha256_expand_into(prk []u8, info []u8, mut dst []u8) !int {
	if prk.len < hmac_sha256_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'hkdf prk shorter than 32 bytes')
	}
	if dst.len == 0 || dst.len > hkdf_sha256_max_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid hkdf output length')
	}
	_ = info
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// hkdf_sha256_into derives dst.len key bytes via RFC 5869 HKDF-SHA-256 Extract+Expand.
pub fn hkdf_sha256_into(salt []u8, ikm []u8, info []u8, mut dst []u8) !int {
	if dst.len == 0 || dst.len > hkdf_sha256_max_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid hkdf output length')
	}
	_ = salt
	_ = ikm
	_ = info
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// constant_time_equal compares two byte slices in constant time via vlib crypto.subtle.
pub fn constant_time_equal(a []u8, b []u8) bool {
	return subtle.constant_time_compare(a, b) == 1
}

// run_builtin_kat executes official NIST FIPS 180-4, RFC 4231, and RFC 5869 known-answer tests.
pub fn run_builtin_kat() ! {
	return errors.new_literal(err_kat_failed, .unsupported, 'not implemented')
}

// EntropyFillFn populates dst with cryptographically secure random bytes or fails closed.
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
	mut scratch := []u8{len: dst.len, cap: dst.len}
	defer {
		if scratch.len > 0 {
			memory.zeroize_bytes(mut scratch)
		}
		unsafe { scratch.free() }
	}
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
	for i := 0; i < dst.len; i++ {
		dst[i] = scratch[i]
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	if k.material.len > 0 {
		memory.zeroize_bytes(mut k.material)
	}
	if k.material.cap > 0 {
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
	_ = key
	_ = nonce
	_ = plaintext
	_ = aad
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// seal_with_guard_into obtains the next nonce from a key-bound NonceGuard and seals atomically into dst_nonce and dst.
pub fn (p AeadProvider) seal_with_guard_into(key &Key, mut guard NonceGuard, plaintext []u8, aad []u8, mut dst_nonce []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized aead provider')
	}
	if !key.is_valid() || !guard.is_valid() || guard.key_id() != key.key_id() {
		return errors.new_literal(err_key_usage_mismatch, .conflict, 'nonce guard key_id does not match key')
	}
	_ = plaintext
	_ = aad
	_ = dst_nonce
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_into validates key state, usage, algorithm, nonce/tag lengths, and stages decrypted plaintext atomically (zeroizing scratch on auth failure).
pub fn (p AeadProvider) open_into(key &Key, nonce []u8, ciphertext []u8, aad []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized aead provider')
	}
	_ = key
	_ = nonce
	_ = ciphertext
	_ = aad
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// sign_into validates key state (.active), usage (.sign_verify), and algorithm, staging signature atomically into dst.
pub fn (p SignatureProvider) sign_into(key &Key, message []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	if p.ref.sign_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'signature provider has no sign callback')
	}
	_ = key
	_ = message
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify validates inputs and verifies signature, returning err_auth_failed on mismatch (fail closed).
pub fn (p SignatureProvider) verify(public_key []u8, message []u8, signature []u8) ! {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	if public_key.len == 0 || signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty public key or signature')
	}
	_ = message
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}
