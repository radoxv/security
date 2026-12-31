// Module pqc implements the V6 `crypto.pqc` surface: NIST FIPS 203/204/205
// parameter validation, bounded internal key containers, anti-downgrade hybrid
// negotiation, capability discovery, and audited external PQC provider adapters.
module pqc

import base.errors
import inspect
import memory
import security.primitives

// Local stable error codes for module security.pqc (120200..120299).
pub const err_invalid_config = 120201
pub const err_uninitialized = 120202
pub const err_invalid_input = 120203
pub const err_unsupported_algorithm = 120204
pub const err_size_mismatch = 120205
pub const err_downgrade_rejected = 120206
pub const err_provider_unavailable = 120207
pub const err_verify_failed = 120208
pub const err_kat_failed = 120209
pub const err_buffer_too_small = 120210
pub const err_container_corrupt = 120211

// Internal at-rest public-key container constants ("PQCK", v1, 12-byte header).
pub const key_container_header_bytes = 12
pub const key_container_version = u16(1)

const ml_kem_shared_secret_bytes = 32
const pqc_max_signature_bytes = 29792 // SLH-DSA-SHA2-256s

// PqcAlgorithm enumerates NIST FIPS 203/204/205 standardized algorithms.
pub enum PqcAlgorithm {
	unset
	ml_kem_512
	ml_kem_768
	ml_kem_1024
	ml_dsa_44
	ml_dsa_65
	ml_dsa_87
	slh_dsa_sha2_128s
	slh_dsa_sha2_128f
	slh_dsa_sha2_192s
	slh_dsa_sha2_256s
}

// HybridPurpose separates key-establishment negotiation from signature negotiation.
pub enum HybridPurpose {
	unset
	kem
	signature
}

// HybridSuite enumerates standardized classical+PQC hybrid combinations (no ad-hoc combos).
pub enum HybridSuite {
	unset
	x25519_ml_kem_768
	secp256r1_ml_kem_768
	secp384r1_ml_kem_1024
	ed25519_ml_dsa_65
	ecdsa_p256_ml_dsa_65
}

// DowngradePolicy controls whether classical-only negotiation is rejected.
pub enum DowngradePolicy {
	unset
	forbid_classical_fallback
	allow_explicit_transition
}

// NegotiatedSuite captures the explicit result of HybridPolicy.select_suite without ambiguous .unset success.
pub struct NegotiatedSuite {
pub:
	suite                   HybridSuite
	is_classical_transition bool
	nist_level              int
}

// suite_purpose returns whether s is a KEM or signature hybrid suite.
pub fn suite_purpose(s HybridSuite) HybridPurpose {
	return match s {
		.x25519_ml_kem_768, .secp256r1_ml_kem_768, .secp384r1_ml_kem_1024 { .kem }
		.ed25519_ml_dsa_65, .ecdsa_p256_ml_dsa_65 { .signature }
		.unset { .unset }
	}
}

// suite_nist_level returns the NIST PQC security category (3 or 5) of s, or 0 for .unset.
pub fn suite_nist_level(s HybridSuite) int {
	return match s {
		.x25519_ml_kem_768, .secp256r1_ml_kem_768, .ed25519_ml_dsa_65, .ecdsa_p256_ml_dsa_65 { 3 }
		.secp384r1_ml_kem_1024 { 5 }
		.unset { 0 }
	}
}

// pqc_to_algorithm_id maps each PQC parameter set to its primitives.AlgorithmId.
pub fn pqc_to_algorithm_id(alg PqcAlgorithm) primitives.AlgorithmId {
	return match alg {
		.unset { .unset }
		.ml_kem_512 { .ml_kem_512 }
		.ml_kem_768 { .ml_kem_768 }
		.ml_kem_1024 { .ml_kem_1024 }
		.ml_dsa_44 { .ml_dsa_44 }
		.ml_dsa_65 { .ml_dsa_65 }
		.ml_dsa_87 { .ml_dsa_87 }
		.slh_dsa_sha2_128s { .slh_dsa_sha2_128s }
		.slh_dsa_sha2_128f { .slh_dsa_sha2_128f }
		.slh_dsa_sha2_192s { .slh_dsa_sha2_192s }
		.slh_dsa_sha2_256s { .slh_dsa_sha2_256s }
	}
}

// PqcParams holds exact NIST FIPS 203/204/205 byte dimensions and security level.
pub struct PqcParams {
pub:
	algorithm               PqcAlgorithm
	is_kem                  bool
	public_key_bytes        int
	secret_key_bytes        int
	ciphertext_or_sig_bytes int
	shared_secret_bytes     int
	nist_level              int
}

// params_for returns the exact official NIST FIPS 203/204/205 byte lengths for alg.
pub fn params_for(alg PqcAlgorithm) !PqcParams {
	return match alg {
		.ml_kem_512 {
			PqcParams{
				algorithm:               .ml_kem_512
				is_kem:                  true
				public_key_bytes:        800
				secret_key_bytes:        1632
				ciphertext_or_sig_bytes: 768
				shared_secret_bytes:     ml_kem_shared_secret_bytes
				nist_level:              1
			}
		}
		.ml_kem_768 {
			PqcParams{
				algorithm:               .ml_kem_768
				is_kem:                  true
				public_key_bytes:        1184
				secret_key_bytes:        2400
				ciphertext_or_sig_bytes: 1088
				shared_secret_bytes:     ml_kem_shared_secret_bytes
				nist_level:              3
			}
		}
		.ml_kem_1024 {
			PqcParams{
				algorithm:               .ml_kem_1024
				is_kem:                  true
				public_key_bytes:        1568
				secret_key_bytes:        3168
				ciphertext_or_sig_bytes: 1568
				shared_secret_bytes:     ml_kem_shared_secret_bytes
				nist_level:              5
			}
		}
		.ml_dsa_44 {
			PqcParams{
				algorithm:               .ml_dsa_44
				is_kem:                  false
				public_key_bytes:        1312
				secret_key_bytes:        2560
				ciphertext_or_sig_bytes: 2420
				shared_secret_bytes:     0
				nist_level:              2
			}
		}
		.ml_dsa_65 {
			PqcParams{
				algorithm:               .ml_dsa_65
				is_kem:                  false
				public_key_bytes:        1952
				secret_key_bytes:        4032
				ciphertext_or_sig_bytes: 3309
				shared_secret_bytes:     0
				nist_level:              3
			}
		}
		.ml_dsa_87 {
			PqcParams{
				algorithm:               .ml_dsa_87
				is_kem:                  false
				public_key_bytes:        2592
				secret_key_bytes:        4896
				ciphertext_or_sig_bytes: 4627
				shared_secret_bytes:     0
				nist_level:              5
			}
		}
		.slh_dsa_sha2_128s, .slh_dsa_sha2_128f, .slh_dsa_sha2_192s, .slh_dsa_sha2_256s {
			pk_bytes, sig_bytes, level := primitives.slh_dsa_sha2_sizes(pqc_to_algorithm_id(alg))
			PqcParams{
				algorithm:               alg
				is_kem:                  false
				public_key_bytes:        pk_bytes
				secret_key_bytes:        2 * pk_bytes
				ciphertext_or_sig_bytes: sig_bytes
				shared_secret_bytes:     0
				nist_level:              level
			}
		}
		.unset {
			errors.new_literal(err_unsupported_algorithm, .unsupported, 'unset pqc algorithm')
		}
	}
}

// ParsedKeyContainer holds an owned validated PQC public key extracted from a key container.
// Call destroy() idempotently under -gc none.
pub struct ParsedKeyContainer {
mut:
	alg         PqcAlgorithm
	key_bytes   []u8
	key_digest  inspect.Digest
	initialized bool
}

// is_valid reports whether c holds a parsed validated key.
pub fn (c &ParsedKeyContainer) is_valid() bool {
	return c.initialized && c.alg != .unset
}

// algorithm returns the parsed PqcAlgorithm.
pub fn (c &ParsedKeyContainer) algorithm() PqcAlgorithm {
	return c.alg
}

// key_view returns a non-owning view of the parsed public key bytes.
pub fn (c &ParsedKeyContainer) key_view() []u8 {
	return if c.initialized { c.key_bytes } else { []u8{} }
}

// digest returns the SHA-256 digest of the parsed key bytes.
pub fn (c &ParsedKeyContainer) digest() inspect.Digest {
	return c.key_digest
}

// destroy releases the owned key bytes idempotently under -gc none.
pub fn (mut c ParsedKeyContainer) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	if c.key_bytes.len > 0 {
		memory.zeroize_bytes(mut c.key_bytes)
	}
	if c.key_bytes.cap > 0 {
		unsafe { c.key_bytes.free() }
	}
	c.key_bytes = []u8{}
	c.alg = .unset
}

fn alg_to_wire_code(alg PqcAlgorithm) !u16 {
	return match alg {
		.ml_kem_512 { u16(1) }
		.ml_kem_768 { u16(2) }
		.ml_kem_1024 { u16(3) }
		.ml_dsa_44 { u16(4) }
		.ml_dsa_65 { u16(5) }
		.ml_dsa_87 { u16(6) }
		.slh_dsa_sha2_128s { u16(7) }
		.slh_dsa_sha2_128f { u16(8) }
		.slh_dsa_sha2_192s { u16(9) }
		.slh_dsa_sha2_256s { u16(10) }
		.unset {
			errors.new_literal(err_unsupported_algorithm, .unsupported, 'unset pqc algorithm')
		}
	}
}

fn wire_code_to_alg(code u16) !PqcAlgorithm {
	return match code {
		1 { PqcAlgorithm.ml_kem_512 }
		2 { PqcAlgorithm.ml_kem_768 }
		3 { PqcAlgorithm.ml_kem_1024 }
		4 { PqcAlgorithm.ml_dsa_44 }
		5 { PqcAlgorithm.ml_dsa_65 }
		6 { PqcAlgorithm.ml_dsa_87 }
		7 { PqcAlgorithm.slh_dsa_sha2_128s }
		8 { PqcAlgorithm.slh_dsa_sha2_128f }
		9 { PqcAlgorithm.slh_dsa_sha2_192s }
		10 { PqcAlgorithm.slh_dsa_sha2_256s }
		else {
			errors.new_literal(err_container_corrupt, .corrupt, 'unknown key container algorithm code')
		}
	}
}

// encode_key_container_into serializes an exact-length public key in internal PQCK v1 format.
pub fn encode_key_container_into(alg PqcAlgorithm, key_bytes []u8, mut dst []u8) !int {
	p := params_for(alg)!
	if key_bytes.len != p.public_key_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'public key length does not match fips params')
	}
	total := key_container_header_bytes + key_bytes.len
	if dst.len < total {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for key container')
	}
	code := alg_to_wire_code(alg)!
	dst[0] = `P`
	dst[1] = `Q`
	dst[2] = `C`
	dst[3] = `K`
	dst[4] = u8(key_container_version >> 8)
	dst[5] = u8(key_container_version & 0xff)
	dst[6] = u8(code >> 8)
	dst[7] = u8(code & 0xff)
	klen := u32(key_bytes.len)
	dst[8] = u8(klen >> 24)
	dst[9] = u8((klen >> 16) & 0xff)
	dst[10] = u8((klen >> 8) & 0xff)
	dst[11] = u8(klen & 0xff)
	for i := 0; i < key_bytes.len; i++ {
		dst[key_container_header_bytes + i] = key_bytes[i]
	}
	return total
}

// parse_key_container reads bounded internal PQCK v1 public keys with explicit algorithm and size checks.
pub fn parse_key_container(data []u8, allowed []PqcAlgorithm, max_bytes int) !ParsedKeyContainer {
	if allowed.len == 0 || max_bytes <= key_container_header_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'empty allowlist or invalid max_bytes')
	}
	if data.len < key_container_header_bytes || data.len > max_bytes {
		return errors.new_literal(err_container_corrupt, .corrupt, 'key container truncated or exceeds max_bytes')
	}
	if data[0] != `P` || data[1] != `Q` || data[2] != `C` || data[3] != `K` {
		return errors.new_literal(err_container_corrupt, .corrupt, 'invalid key container magic')
	}
	ver := (u16(data[4]) << 8) | u16(data[5])
	if ver != key_container_version {
		return errors.new_literal(err_container_corrupt, .corrupt, 'unsupported key container version')
	}
	code := (u16(data[6]) << 8) | u16(data[7])
	alg := wire_code_to_alg(code)!
	mut is_allowed := false
	for a in allowed {
		if a == alg {
			is_allowed = true
			break
		}
	}
	if !is_allowed {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'key container algorithm not in allowlist')
	}
	declared_len := (u32(data[8]) << 24) | (u32(data[9]) << 16) | (u32(data[10]) << 8) | u32(data[11])
	actual_len := data.len - key_container_header_bytes
	if u64(declared_len) != u64(actual_len) {
		return errors.new_literal(err_container_corrupt, .corrupt, 'key container payload length mismatch')
	}
	p := params_for(alg)!
	if actual_len != p.public_key_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'key container payload size does not match fips params')
	}
	key_len := actual_len
	mut cloned := []u8{len: key_len, cap: key_len}
	unsafe { cloned.flags.set(.noslices) }
	for i := 0; i < key_len; i++ {
		cloned[i] = data[key_container_header_bytes + i]
	}
	digest := inspect.sha256_bytes(cloned)
	return ParsedKeyContainer{
		alg:         alg
		key_bytes:   cloned
		key_digest:  digest
		initialized: true
	}
}

// ProviderCapabilities describes runtime-discovered PQC provider metadata without false certification.
pub struct ProviderCapabilities {
pub:
	provider_name             string
	provider_version          string
	supported                 []PqcAlgorithm
	fips_validated_externally bool
}

// validate verifies non-empty provider name/version and at least one non-unset algorithm.
pub fn (c ProviderCapabilities) validate() ! {
	if c.provider_name.len == 0 || c.provider_version.len == 0 || c.supported.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid pqc provider capabilities')
	}
	for a in c.supported {
		if a == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset algorithm in provider capabilities')
		}
	}
}

// is_certified_by_library always returns false; certification must come from an external validation record.
pub fn (c ProviderCapabilities) is_certified_by_library() bool {
	return false
}

// supports reports whether alg is advertised in c.supported.
pub fn (c ProviderCapabilities) supports(alg PqcAlgorithm) bool {
	if alg == .unset {
		return false
	}
	for a in c.supported {
		if a == alg {
			return true
		}
	}
	return false
}

// KemEncapOutput owns the ciphertext and zeroizable shared secret produced by KemProvider.encapsulate().
// Single owner; call destroy() idempotently under -gc none.
pub struct KemEncapOutput {
mut:
	alg           PqcAlgorithm
	ciphertext    []u8
	shared_secret []u8
	initialized   bool
}

// is_valid reports whether o holds initialized KEM output.
pub fn (o &KemEncapOutput) is_valid() bool {
	return o.initialized
}

// ciphertext_view returns a non-owning read-only view of the KEM ciphertext.
pub fn (o &KemEncapOutput) ciphertext_view() []u8 {
	return if o.initialized { o.ciphertext } else { []u8{} }
}

// shared_secret_view returns a non-owning read-only view of the 32-byte shared secret.
pub fn (o &KemEncapOutput) shared_secret_view() []u8 {
	return if o.initialized { o.shared_secret } else { []u8{} }
}

// destroy zeroizes shared_secret best-effort and frees both buffers idempotently under -gc none.
pub fn (mut o KemEncapOutput) destroy() {
	if !o.initialized {
		return
	}
	o.initialized = false
	if o.shared_secret.len > 0 {
		memory.zeroize_bytes(mut o.shared_secret)
	}
	if o.shared_secret.cap > 0 {
		unsafe { o.shared_secret.free() }
	}
	if o.ciphertext.cap > 0 {
		unsafe { o.ciphertext.free() }
	}
	o = KemEncapOutput{}
}

// KemEncapFn encapsulates against public_key writing ciphertext into dst_ct and shared secret into dst_ss.
pub type KemEncapFn = fn (self voidptr, alg PqcAlgorithm, public_key []u8, mut dst_ct []u8, mut dst_ss []u8) !

// KemDecapFn writes the exact shared secret into dst without resizing or replacing it.
pub type KemDecapFn = fn (self voidptr, alg PqcAlgorithm, secret_key []u8, ciphertext []u8, mut dst []u8) !

// KemProviderRef describes an audited external ML-KEM provider vtable prior to self-test gating.
pub struct KemProviderRef {
pub:
	self         voidptr
	capabilities ProviderCapabilities
	encap_fn     KemEncapFn                    = unsafe { nil }
	decap_fn     KemDecapFn                    = unsafe { nil }
	self_test_fn primitives.ProviderSelfTestFn = unsafe { nil }
}

// validate verifies capabilities and non-nil provider callbacks.
pub fn (p KemProviderRef) validate() ! {
	p.capabilities.validate()!
	if p.encap_fn == unsafe { nil } || p.decap_fn == unsafe { nil }
		|| p.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'incomplete kem provider')
	}
}

// KemProvider is a self-tested operational ML-KEM provider handle created via open_kem_provider().
pub struct KemProvider {
	ref         KemProviderRef
	self_tested bool
}

// open_kem_provider validates ref and runs its mandatory FIPS 203 KAT self_test().
pub fn open_kem_provider(ref KemProviderRef) !KemProvider {
	ref.validate()!
	ref.self_test_fn(ref.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'kem provider self_test failed')
	}
	return KemProvider{
		ref:         ref
		self_tested: true
	}
}

// is_valid reports whether p passed validation and mandatory self_test().
pub fn (p KemProvider) is_valid() bool {
	return p.self_tested && p.ref.encap_fn != unsafe { nil } && p.ref.decap_fn != unsafe { nil }
}

// capabilities returns the provider's capability descriptor (is_certified_by_library() == false).
pub fn (p KemProvider) capabilities() ProviderCapabilities {
	return p.ref.capabilities
}

struct KemDecapCtx {
	provider   KemProvider
	alg        PqcAlgorithm
	ciphertext []u8
mut:
	scratch []u8
}

fn kem_decap_op(secret_key []u8, user_data voidptr) !int {
	mut ctx := unsafe { &KemDecapCtx(user_data) }
	ctx.provider.ref.decap_fn(ctx.provider.ref.self, ctx.alg, secret_key, ctx.ciphertext, mut
		ctx.scratch)!
	return ctx.scratch.len
}

// encapsulate validates exact FIPS 203 sizes and stages output atomically into an owned KemEncapOutput.
pub fn (p KemProvider) encapsulate(alg PqcAlgorithm, public_key []u8) !KemEncapOutput {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized kem provider')
	}
	if !p.capabilities().supports(alg) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'kem algorithm not supported by provider')
	}
	params := params_for(alg)!
	if !params.is_kem {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'algorithm is not a kem')
	}
	if public_key.len != params.public_key_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'public key size does not match fips params')
	}
	mut ct := []u8{len: params.ciphertext_or_sig_bytes, cap: params.ciphertext_or_sig_bytes}
	unsafe { ct.flags.set(.noslices) }
	mut ss := []u8{len: params.shared_secret_bytes, cap: params.shared_secret_bytes}
	unsafe { ss.flags.set(.noslices) }
	p.ref.encap_fn(p.ref.self, alg, public_key, mut ct, mut ss) or {
		memory.zeroize_bytes(mut ss)
		unsafe {
			ss.free()
			ct.free()
		}
		return err
	}
	return KemEncapOutput{
		alg:           alg
		ciphertext:    ct
		shared_secret: ss
		initialized:   true
	}
}

// decapsulate_into validates key usage (.kem_encap_decap) and exact FIPS 203 sizes, staging shared secret atomically into dst.
pub fn (p KemProvider) decapsulate_into(alg PqcAlgorithm, key &primitives.Key, ciphertext []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized kem provider')
	}
	if !p.capabilities().supports(alg) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'kem algorithm not supported by provider')
	}
	params := params_for(alg)!
	if !params.is_kem {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'algorithm is not a kem')
	}
	if ciphertext.len != params.ciphertext_or_sig_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'ciphertext size does not match fips params')
	}
	if dst.len < params.shared_secret_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for shared secret')
	}
	mut storage := [ml_kem_shared_secret_bytes]u8{}
	mut scratch := unsafe { (&u8(&storage[0])).vbytes(storage.len) }
	defer {
		memory.zeroize_bytes(mut scratch)
	}
	mut ctx := KemDecapCtx{
		provider:   p
		alg:        alg
		ciphertext: ciphertext
		scratch:    scratch
	}
	unsafe { ctx.scratch.flags.set(.nofree | .nogrow) }
	ctx_ptr := unsafe { &ctx }
	written := key.with_key_for_usage(pqc_to_algorithm_id(alg), .kem_encap_decap, false,
		kem_decap_op, voidptr(ctx_ptr))!
	if written != params.shared_secret_bytes || ctx.scratch.data != scratch.data
		|| ctx.scratch.len != scratch.len || ctx.scratch.cap != scratch.cap {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'provider changed shared secret buffer')
	}
	for i := 0; i < written; i++ {
		dst[i] = scratch[i]
	}
	return params.shared_secret_bytes
}

// PqcSignFn writes the exact signature into dst without resizing or replacing it.
pub type PqcSignFn = fn (self voidptr, alg PqcAlgorithm, secret_key []u8, message []u8, mut dst []u8) !int

// PqcVerifyFn verifies canonical signature over message under alg and public_key.
pub type PqcVerifyFn = fn (self voidptr, alg PqcAlgorithm, public_key []u8, message []u8, signature []u8) !bool

// PqcSignatureProviderRef describes an audited ML-DSA / SLH-DSA provider vtable prior to self-test gating.
pub struct PqcSignatureProviderRef {
pub:
	self         voidptr
	capabilities ProviderCapabilities
	sign_fn      PqcSignFn                     = unsafe { nil }
	verify_fn    PqcVerifyFn                   = unsafe { nil }
	self_test_fn primitives.ProviderSelfTestFn = unsafe { nil }
}

// validate verifies capabilities and non-nil verify/self_test callbacks.
pub fn (p PqcSignatureProviderRef) validate() ! {
	p.capabilities.validate()!
	if p.verify_fn == unsafe { nil } || p.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'incomplete pqc signature provider')
	}
}

// PqcSignatureProvider is a self-tested operational ML-DSA/SLH-DSA provider created via open_pqc_signature_provider().
pub struct PqcSignatureProvider {
	ref         PqcSignatureProviderRef
	self_tested bool
}

// open_pqc_signature_provider validates ref and runs its mandatory FIPS 204/205 KAT self_test().
pub fn open_pqc_signature_provider(ref PqcSignatureProviderRef) !PqcSignatureProvider {
	ref.validate()!
	ref.self_test_fn(ref.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'pqc signature provider self_test failed')
	}
	return PqcSignatureProvider{
		ref:         ref
		self_tested: true
	}
}

// is_valid reports whether p passed validation and mandatory self_test().
pub fn (p PqcSignatureProvider) is_valid() bool {
	return p.self_tested && p.ref.verify_fn != unsafe { nil }
}

struct PqcSignCtx {
	provider PqcSignatureProvider
	alg      PqcAlgorithm
	message  []u8
mut:
	scratch []u8
}

fn pqc_sign_op(secret_key []u8, user_data voidptr) !int {
	mut ctx := unsafe { &PqcSignCtx(user_data) }
	return ctx.provider.ref.sign_fn(ctx.provider.ref.self, ctx.alg, secret_key, ctx.message, mut
		ctx.scratch) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_unavailable, .unavailable, 'pqc provider sign failed')
	}
}

// sign_into validates active primitives.Key (.sign_verify) and exact FIPS 204/205 sizes, staging output atomically into dst.
pub fn (p PqcSignatureProvider) sign_into(alg PqcAlgorithm, key &primitives.Key, message []u8, mut dst []u8) !int {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized pqc signature provider')
	}
	if p.ref.sign_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'pqc provider has no sign callback')
	}
	if !p.ref.capabilities.supports(alg) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'signature algorithm not supported by provider')
	}
	params := params_for(alg)!
	if params.is_kem {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'algorithm is not a signature algorithm')
	}
	if params.ciphertext_or_sig_bytes > pqc_max_signature_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'signature size exceeds staging capacity')
	}
	if dst.len < params.ciphertext_or_sig_bytes {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for signature')
	}
	mut storage := [pqc_max_signature_bytes]u8{}
	mut scratch := unsafe { (&u8(&storage[0])).vbytes(params.ciphertext_or_sig_bytes) }
	defer {
		memory.zeroize_bytes(mut scratch)
	}
	mut ctx := PqcSignCtx{
		provider: p
		alg:      alg
		message:  message
		scratch:  scratch
	}
	unsafe { ctx.scratch.flags.set(.nofree | .nogrow) }
	ctx_ptr := unsafe { &ctx }
	written := key.with_key_for_usage(pqc_to_algorithm_id(alg), .sign_verify, true, pqc_sign_op,
		voidptr(ctx_ptr))!
	if written != params.ciphertext_or_sig_bytes || ctx.scratch.data != scratch.data
		|| ctx.scratch.len != scratch.len || ctx.scratch.cap != scratch.cap {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'provider produced invalid signature length')
	}
	for i := 0; i < written; i++ {
		dst[i] = scratch[i]
	}
	return params.ciphertext_or_sig_bytes
}

// verify rejects wrong lengths with err_size_mismatch and invalid signatures with err_verify_failed.
pub fn (p PqcSignatureProvider) verify(alg PqcAlgorithm, public_key []u8, message []u8, signature []u8) ! {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized pqc signature provider')
	}
	if !p.ref.capabilities.supports(alg) {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'signature algorithm not supported by provider')
	}
	params := params_for(alg)!
	if params.is_kem {
		return errors.new_literal(err_unsupported_algorithm, .unsupported, 'algorithm is not a signature algorithm')
	}
	if public_key.len != params.public_key_bytes
		|| signature.len != params.ciphertext_or_sig_bytes {
		return errors.new_literal(err_size_mismatch, .invalid_input, 'public key or signature size does not match fips params')
	}
	ok := p.ref.verify_fn(p.ref.self, alg, public_key, message, signature) or {
		errors.destroy_error(err)
		return errors.new_literal(err_verify_failed, .corrupt, 'pqc signature verification failed')
	}
	if !ok {
		return errors.new_literal(err_verify_failed, .corrupt, 'pqc signature verification failed')
	}
}

// HybridPolicy configures purpose-specific hybrid suite preference and anti-downgrade rules.
pub struct HybridPolicy {
pub:
	purpose          HybridPurpose
	preferred        []HybridSuite
	downgrade_policy DowngradePolicy
	min_nist_level   int
}

// validate rejects .unset purpose/policy, empty preferences, purpose mismatches, or suites below min_nist_level.
pub fn (p HybridPolicy) validate() ! {
	if p.purpose == .unset || p.preferred.len == 0 || p.downgrade_policy == .unset
		|| p.min_nist_level < 1 || p.min_nist_level > 5 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid hybrid policy')
	}
	for s in p.preferred {
		if s == .unset || suite_purpose(s) != p.purpose || suite_nist_level(s) < p.min_nist_level {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid or mismatched hybrid suite in policy')
		}
	}
}

// select_suite negotiates the highest-preference mutual hybrid suite (or explicit transition) while preventing downgrades.
pub fn (p HybridPolicy) select_suite(peer_suites []HybridSuite, peer_offers_classical_only bool) !NegotiatedSuite {
	p.validate()!
	for ps in peer_suites {
		if ps == .unset {
			return errors.new_literal(err_invalid_input, .invalid_input, 'unset suite in peer_suites')
		}
	}
	for s in p.preferred {
		if suite_purpose(s) != p.purpose || suite_nist_level(s) < p.min_nist_level {
			continue
		}
		for ps in peer_suites {
			if ps == s {
				return NegotiatedSuite{
					suite:                   s
					is_classical_transition: false
					nist_level:              suite_nist_level(s)
				}
			}
		}
	}
	if peer_offers_classical_only {
		if p.downgrade_policy == .forbid_classical_fallback {
			return errors.new_literal(err_downgrade_rejected, .conflict, 'classical-only fallback rejected by hybrid policy')
		}
		return NegotiatedSuite{
			suite:                   .unset
			is_classical_transition: true
			nist_level:              0
		}
	}
	return errors.new_literal(err_unsupported_algorithm, .unsupported, 'no mutually supported hybrid suite')
}
