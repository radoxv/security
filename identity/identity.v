// Module identity implements the V6 `identity` surface: issuer-namespaced
// Identity, typed OIDC/JWT Claims, fail-closed TokenVerifier (HS256 and
// audited SignatureProviderRef rejecting alg=none and algorithm confusion),
// and revocable SessionStore.
module identity

import base.errors
import codec.json
import observe
import security
import security.primitives
import sync

// Local stable error codes for module security.identity (120500..120599).
pub const err_invalid_config = 120501
pub const err_uninitialized = 120502
pub const err_invalid_token = 120503
pub const err_alg_rejected = 120504
pub const err_signature_invalid = 120505
pub const err_issuer_mismatch = 120506
pub const err_audience_mismatch = 120507
pub const err_token_expired = 120508
pub const err_token_not_yet_valid = 120509
pub const err_nonce_mismatch = 120510
pub const err_session_revoked = 120511
pub const err_session_not_found = 120512
pub const err_limit_exceeded = 120513

// Maximum allowed clock skew tolerance (5 minutes).
pub const max_allowed_clock_skew_sec = i64(300)

// TokenAlg enumerates supported JWT signature algorithms (explicitly excludes alg=none).
pub enum TokenAlg {
	unset
	hs256
	external_ed25519
	external_es256
	external_ml_dsa_65
}

// SessionStatus reports the lifecycle state of a session in SessionStore.
pub enum SessionStatus {
	unset
	active
	expired
	revoked
}

// TokenHeader holds the parsed unverified JWT header fields used for key selection prior to verification.
// Single owner; call destroy() idempotently under -gc none.
pub struct TokenHeader {
pub:
	alg    TokenAlg
	key_id string
mut:
	owned bool
}

// destroy releases owned key_id idempotently under -gc none.
pub fn (mut h TokenHeader) destroy() {
	if !h.owned {
		return
	}
	h.owned = false
	if h.key_id.len > 0 {
		unsafe { h.key_id.free() }
	}
	h = TokenHeader{}
}

// TrustedIssuerKey binds a verification key strictly to (issuer, key_id, alg) to prevent cross-issuer confusion.
pub struct TrustedIssuerKey {
pub:
	issuer     string
	key_id     string
	alg        TokenAlg
	public_key []u8
}

// validate rejects empty issuer/key_id, .unset alg, or empty public_key (for external algorithms).
pub fn (k TrustedIssuerKey) validate() ! {
	if k.issuer == '' || k.key_id == '' || k.alg == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid trusted issuer key')
	}
	if k.alg != .hs256 && k.public_key.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'external signature key requires non-empty public_key')
	}
}

// ClaimsInput provides fields for encoding a signed JWT in sign_hs256_token.
pub struct ClaimsInput {
pub:
	key_id   string
	sub      string
	iss      string
	aud      string
	tenant   string
	jti      string
	nonce    string
	exp_unix i64
	has_nbf  bool
	nbf_unix i64
	has_iat  bool
	iat_unix i64
	roles    []string
}

// validate verifies required claims and consistent timestamps fail-closed.
pub fn (c ClaimsInput) validate() ! {
	if c.sub == '' || c.iss == '' || c.aud == '' || c.tenant == '' || c.exp_unix <= 0 {
		return errors.new_literal(err_invalid_token, .invalid_input, 'missing required jwt claims')
	}
	if c.has_nbf && c.nbf_unix > c.exp_unix {
		return errors.new_literal(err_invalid_token, .invalid_input, 'nbf exceeds exp')
	}
	for r in c.roles {
		if r == '' {
			return errors.new_literal(err_invalid_token, .invalid_input, 'empty role in jwt claims')
		}
	}
}

// Claims holds verified, owned OIDC/JWT claims. Call destroy() idempotently under -gc none.
pub struct Claims {
pub:
	key_id   string
	sub      string
	iss      string
	aud      string
	tenant   string
	jti      string
	nonce    string
	exp_unix i64
	has_nbf  bool
	nbf_unix i64
	has_iat  bool
	iat_unix i64
	roles    []string
mut:
	initialized bool
}

// is_valid reports whether c holds verified initialized claims.
pub fn (c &Claims) is_valid() bool {
	return c.initialized && c.sub.len > 0 && c.iss.len > 0 && c.aud.len > 0
}

// to_identity maps verified Claims into an issuer-namespaced Identity.
pub fn (c &Claims) to_identity() !Identity {
	if !c.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized claims')
	}
	mut roles_copy := []string{cap: c.roles.len}
	unsafe { roles_copy.flags.set(.noslices) }
	for r in c.roles {
		roles_copy << clone_str(r)
	}
	return Identity{
		iss:         clone_str(c.iss)
		sub:         clone_str(c.sub)
		tenant:      clone_str(c.tenant)
		roles:       roles_copy
		initialized: true
	}
}

// destroy releases all owned strings and roles idempotently under -gc none.
pub fn (mut c Claims) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	if c.key_id.len > 0 {
		unsafe { c.key_id.free() }
	}
	if c.sub.len > 0 {
		unsafe { c.sub.free() }
	}
	if c.iss.len > 0 {
		unsafe { c.iss.free() }
	}
	if c.aud.len > 0 {
		unsafe { c.aud.free() }
	}
	if c.tenant.len > 0 {
		unsafe { c.tenant.free() }
	}
	if c.jti.len > 0 {
		unsafe { c.jti.free() }
	}
	if c.nonce.len > 0 {
		unsafe { c.nonce.free() }
	}
	if c.roles.cap > 0 {
		unsafe { c.roles.free() }
	}
	c = Claims{}
}

// Identity represents a verified principal strictly namespaced by its issuer.
// Single owner; call destroy() idempotently under -gc none.
pub struct Identity {
mut:
	iss         string
	sub         string
	tenant      string
	roles       []string
	initialized bool
}

// is_valid reports whether id is initialized.
pub fn (id &Identity) is_valid() bool {
	return id.initialized && id.iss.len > 0 && id.sub.len > 0
}

// issuer returns a borrowed view of the issuer namespace.
pub fn (id &Identity) issuer() string {
	return id.iss
}

// subject returns a borrowed view of the subject identifier.
pub fn (id &Identity) subject() string {
	return id.sub
}

// tenant_id returns a borrowed view of the tenant identifier.
pub fn (id &Identity) tenant_id() string {
	return id.tenant
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

// to_principal returns an owned security.Principal cloned from id.
pub fn (id &Identity) to_principal() !security.Principal {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized identity')
	}
	return security.new_owned_principal(id.sub, id.iss, id.tenant, id.roles)
}

// destroy releases owned strings and roles idempotently under -gc none.
pub fn (mut id Identity) destroy() {
	if !id.initialized {
		return
	}
	id.initialized = false
	if id.iss.len > 0 {
		unsafe { id.iss.free() }
	}
	if id.sub.len > 0 {
		unsafe { id.sub.free() }
	}
	if id.tenant.len > 0 {
		unsafe { id.tenant.free() }
	}
	if id.roles.cap > 0 {
		unsafe { id.roles.free() }
	}
	id = Identity{}
}

// VerifierConfig configures explicit issuer/audience/algorithm allowlists, skew bounds, and nonce/jti policy.
pub struct VerifierConfig {
pub:
	allowed_issuers    []string
	expected_audience  string
	allowed_algs       []TokenAlg
	max_clock_skew_sec i64
	max_token_bytes    int
	require_nonce      bool
	require_jti        bool
	clock              observe.ClockRef
}

// validate enforces non-empty allowlists, bounded skew [0, 300], positive token cap, and valid clock.
pub fn (c VerifierConfig) validate() ! {
	if c.allowed_issuers.len == 0 || c.expected_audience == '' || c.allowed_algs.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'empty issuer, audience, or algorithm allowlist')
	}
	for iss in c.allowed_issuers {
		if iss == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty issuer entry')
		}
	}
	for alg in c.allowed_algs {
		if alg == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset algorithm in allowlist')
		}
	}
	if c.max_clock_skew_sec < 0 || c.max_clock_skew_sec > max_allowed_clock_skew_sec
		|| c.max_token_bytes <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid clock skew, max_token_bytes, or clock')
	}
}

// TokenVerifier performs fail-closed RFC 7515/7519 JWT/OIDC token verification.
// Single owner; call destroy() idempotently under -gc none.
pub struct TokenVerifier {
mut:
	issuers            []string
	audience           string
	algs               []TokenAlg
	max_clock_skew_sec i64
	max_token_bytes    int
	require_nonce      bool
	require_jti        bool
	clk                observe.ClockRef
	initialized        bool
}

// new_token_verifier constructs an immutable validated TokenVerifier.
pub fn new_token_verifier(cfg VerifierConfig) !TokenVerifier {
	cfg.validate()!
	mut issuers_copy := []string{cap: cfg.allowed_issuers.len}
	unsafe { issuers_copy.flags.set(.noslices) }
	for iss in cfg.allowed_issuers {
		issuers_copy << clone_str(iss)
	}
	mut algs_copy := []TokenAlg{cap: cfg.allowed_algs.len}
	unsafe { algs_copy.flags.set(.noslices) }
	for alg in cfg.allowed_algs {
		algs_copy << alg
	}
	return TokenVerifier{
		issuers:            issuers_copy
		audience:           clone_str(cfg.expected_audience)
		algs:               algs_copy
		max_clock_skew_sec: cfg.max_clock_skew_sec
		max_token_bytes:    cfg.max_token_bytes
		require_nonce:      cfg.require_nonce
		require_jti:        cfg.require_jti
		clk:                cfg.clock
		initialized:        true
	}
}

// is_valid reports whether v is initialized.
pub fn (v &TokenVerifier) is_valid() bool {
	return v.initialized
}

const b64url_alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

fn b64url_val(b u8) int {
	if b >= `A` && b <= `Z` {
		return int(b - `A`)
	}
	if b >= `a` && b <= `z` {
		return int(b - `a`) + 26
	}
	if b >= `0` && b <= `9` {
		return int(b - `0`) + 52
	}
	if b == `-` {
		return 62
	}
	if b == `_` {
		return 63
	}
	return -1
}

fn b64url_encode(src []u8) string {
	if src.len == 0 {
		return ''
	}
	full := src.len / 3
	rem := src.len % 3
	out_len := full * 4 + if rem == 1 {
		2
	} else if rem == 2 {
		3
	} else {
		0
	}
	mut out := []u8{len: out_len, cap: out_len}
	defer {
		unsafe { out.free() }
	}
	mut si := 0
	mut di := 0
	for _ in 0 .. full {
		v := (u32(src[si]) << 16) | (u32(src[si + 1]) << 8) | u32(src[si + 2])
		out[di] = b64url_alphabet[(v >> 18) & 0x3f]
		out[di + 1] = b64url_alphabet[(v >> 12) & 0x3f]
		out[di + 2] = b64url_alphabet[(v >> 6) & 0x3f]
		out[di + 3] = b64url_alphabet[v & 0x3f]
		si += 3
		di += 4
	}
	if rem == 1 {
		v := u32(src[si])
		out[di] = b64url_alphabet[(v >> 2) & 0x3f]
		out[di + 1] = b64url_alphabet[(v & 0x03) << 4]
	} else if rem == 2 {
		v := (u32(src[si]) << 8) | u32(src[si + 1])
		out[di] = b64url_alphabet[(v >> 10) & 0x3f]
		out[di + 1] = b64url_alphabet[(v >> 4) & 0x3f]
		out[di + 2] = b64url_alphabet[(v & 0x0f) << 2]
	}
	return out.bytestr()
}

fn b64url_decode_bytes(src []u8) ![]u8 {
	if src.len == 0 {
		return []u8{}
	}
	rem := src.len % 4
	if rem == 1 {
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid base64url length')
	}
	for i := 0; i < src.len; i++ {
		if b64url_val(src[i]) < 0 {
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid base64url character')
		}
	}
	if rem == 2 {
		v1 := b64url_val(src[src.len - 1])
		if (v1 & 0x0f) != 0 {
			return errors.new_literal(err_invalid_token, .invalid_input, 'non-canonical base64url trailing bits')
		}
	} else if rem == 3 {
		v2 := b64url_val(src[src.len - 1])
		if (v2 & 0x03) != 0 {
			return errors.new_literal(err_invalid_token, .invalid_input, 'non-canonical base64url trailing bits')
		}
	}
	full := src.len / 4
	out_len := full * 3 + if rem == 2 {
		1
	} else if rem == 3 {
		2
	} else {
		0
	}
	mut out := []u8{len: out_len, cap: out_len}
	mut si := 0
	mut di := 0
	for _ in 0 .. full {
		v0 := u32(b64url_val(src[si]))
		v1 := u32(b64url_val(src[si + 1]))
		v2 := u32(b64url_val(src[si + 2]))
		v3 := u32(b64url_val(src[si + 3]))
		w := (v0 << 18) | (v1 << 12) | (v2 << 6) | v3
		out[di] = u8((w >> 16) & 0xff)
		out[di + 1] = u8((w >> 8) & 0xff)
		out[di + 2] = u8(w & 0xff)
		si += 4
		di += 3
	}
	if rem == 2 {
		v0 := u32(b64url_val(src[si]))
		v1 := u32(b64url_val(src[si + 1]))
		out[di] = u8((v0 << 2) | (v1 >> 4))
	} else if rem == 3 {
		v0 := u32(b64url_val(src[si]))
		v1 := u32(b64url_val(src[si + 1]))
		v2 := u32(b64url_val(src[si + 2]))
		w := (v0 << 10) | (v1 << 4) | (v2 >> 2)
		out[di] = u8((w >> 8) & 0xff)
		out[di + 1] = u8(w & 0xff)
	}
	return out
}

fn jwt_json_limits(max_bytes int) json.JsonLimits {
	mb := u64(max_bytes)
	return json.JsonLimits{
		max_bytes:        mb
		max_depth:        16
		max_tokens:       if max_bytes < 256 { 256 } else { max_bytes }
		max_string_bytes: mb
		max_members:      64
	}
}

fn split_jwt_dots(token_bytes []u8) !(int, int) {
	mut dot1 := -1
	mut dot2 := -1
	for i := 0; i < token_bytes.len; i++ {
		if token_bytes[i] == `.` {
			if dot1 < 0 {
				dot1 = i
			} else if dot2 < 0 {
				dot2 = i
			} else {
				return errors.new_literal(err_invalid_token, .invalid_input, 'jwt must have exactly 3 segments')
			}
		}
	}
	if dot1 <= 0 || dot2 <= dot1 + 1 {
		return errors.new_literal(err_invalid_token, .invalid_input, 'malformed jwt segments')
	}
	return dot1, dot2
}

fn alg_to_primitive(alg TokenAlg) primitives.AlgorithmId {
	return match alg {
		.hs256 { .hmac_sha256 }
		.external_ed25519 { .ed25519 }
		.external_es256 { .ecdsa_p256 }
		.external_ml_dsa_65 { .ml_dsa_65 }
		else { .unset }
	}
}

// peek_header parses only the unverified JWT header (alg, kid) for key selection, rejecting alg=none.
pub fn peek_header(token string, max_bytes int) !TokenHeader {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be positive')
	}
	if token == '' || token.len > max_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid token length')
	}
	token_bytes := unsafe { token.str.vbytes(token.len) }
	dot1, _ := split_jwt_dots(token_bytes)!
	hdr_bytes := b64url_decode_bytes(token_bytes[0..dot1])!
	defer {
		unsafe { hdr_bytes.free() }
	}
	mut doc := json.parse(hdr_bytes, jwt_json_limits(max_bytes), .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt header json')
	}
	defer {
		doc.destroy()
	}
	root := doc.root()!
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt header must be json object')
	}
	alg_view := root.get('alg') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt header missing alg')
	}
	if alg_view.kind() != .string_val {
		return errors.new_literal(err_alg_rejected, .invalid_input, 'jwt header alg must be string')
	}
	alg_str := alg_view.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt header alg string')
	}
	defer {
		if alg_str != '' {
			unsafe { alg_str.free() }
		}
	}
	alg := match alg_str {
		'HS256' { TokenAlg.hs256 }
		'EdDSA' { TokenAlg.external_ed25519 }
		'ES256' { TokenAlg.external_es256 }
		'ML-DSA-65' { TokenAlg.external_ml_dsa_65 }
		else { TokenAlg.unset }
	}
	if alg == .unset {
		return errors.new_literal(err_alg_rejected, .invalid_input, 'jwt algorithm rejected')
	}
	mut kid := ''
	if kid_view := root.get('kid') {
		if kid_view.kind() != .string_val {
			return errors.new_literal(err_invalid_token, .invalid_input, 'jwt header kid must be string')
		}
		kid = kid_view.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt header kid string')
		}
	}
	return TokenHeader{
		alg:    alg
		key_id: kid
		owned:  true
	}
}

struct IdentityVolatileByte {
mut:
	volatile value u8
}

@[noinline]
fn zeroize_bytes_volatile(mut dst []u8) {
	if dst.len == 0 {
		return
	}
	mut p := unsafe { &IdentityVolatileByte(dst.data) }
	for i := 0; i < dst.len; i++ {
		unsafe {
			p[i].value = 0
		}
	}
}

fn capped_json_buf_len(base_len int, raw_bytes u64, max_bytes int) int {
	limit_u64 := u64(max_bytes)
	if raw_bytes >= limit_u64 {
		return max_bytes
	}
	est := u64(base_len) + raw_bytes * u64(6)
	return if est > limit_u64 { max_bytes } else { int(est) }
}

fn map_jwt_enc_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == json.err_buffer_too_small || code == json.err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'jwt exceeds max_bytes')
	}
	return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt json field')
}

// sign_hs256_token encodes and signs a compact RFC 7519 HS256 JWT using an .active HMAC key.
pub fn sign_hs256_token(claims ClaimsInput, hmac_key &primitives.Key, max_bytes int) !string {
	claims.validate()!
	if !hmac_key.is_valid() || hmac_key.state() != .active || hmac_key.usage() != .hmac_auth
		|| hmac_key.algorithm() != .hmac_sha256 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'signing requires an active hmac_sha256 key')
	}
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be positive')
	}
	limits := jwt_json_limits(max_bytes)
	hdr_cap := capped_json_buf_len(64, u64(claims.key_id.len), max_bytes)
	mut hdr_enc := json.new_encoder(hdr_cap, limits, .minimal) or { return map_jwt_enc_err(err) }
	defer {
		hdr_enc.destroy()
	}
	hdr_enc.begin_object() or { return map_jwt_enc_err(err) }
	hdr_enc.write_key('alg') or { return map_jwt_enc_err(err) }
	hdr_enc.write_string('HS256') or { return map_jwt_enc_err(err) }
	hdr_enc.write_key('typ') or { return map_jwt_enc_err(err) }
	hdr_enc.write_string('JWT') or { return map_jwt_enc_err(err) }
	if claims.key_id != '' {
		hdr_enc.write_key('kid') or { return map_jwt_enc_err(err) }
		hdr_enc.write_string(claims.key_id) or { return map_jwt_enc_err(err) }
	}
	hdr_enc.end_object() or { return map_jwt_enc_err(err) }
	hdr_enc.finish() or { return map_jwt_enc_err(err) }
	hdr_b64 := b64url_encode(hdr_enc.bytes_view())
	defer {
		if hdr_b64 != '' {
			unsafe { hdr_b64.free() }
		}
	}

	limit_u64 := u64(max_bytes)
	mut raw_pay := u64(claims.sub.len) + u64(claims.iss.len) + u64(claims.aud.len) +
		u64(claims.tenant.len) + u64(claims.jti.len) + u64(claims.nonce.len)
	for r in claims.roles {
		if raw_pay < limit_u64 {
			raw_pay += u64(r.len) + u64(3)
		}
	}
	pay_cap := capped_json_buf_len(256, raw_pay, max_bytes)
	mut pay_enc := json.new_encoder(pay_cap, limits, .minimal) or { return map_jwt_enc_err(err) }
	defer {
		pay_enc.destroy()
	}
	pay_enc.begin_object() or { return map_jwt_enc_err(err) }
	pay_enc.write_key('sub') or { return map_jwt_enc_err(err) }
	pay_enc.write_string(claims.sub) or { return map_jwt_enc_err(err) }
	pay_enc.write_key('iss') or { return map_jwt_enc_err(err) }
	pay_enc.write_string(claims.iss) or { return map_jwt_enc_err(err) }
	pay_enc.write_key('aud') or { return map_jwt_enc_err(err) }
	pay_enc.write_string(claims.aud) or { return map_jwt_enc_err(err) }
	pay_enc.write_key('tenant') or { return map_jwt_enc_err(err) }
	pay_enc.write_string(claims.tenant) or { return map_jwt_enc_err(err) }
	pay_enc.write_key('exp') or { return map_jwt_enc_err(err) }
	pay_enc.write_i64(claims.exp_unix) or { return map_jwt_enc_err(err) }
	if claims.jti != '' {
		pay_enc.write_key('jti') or { return map_jwt_enc_err(err) }
		pay_enc.write_string(claims.jti) or { return map_jwt_enc_err(err) }
	}
	if claims.nonce != '' {
		pay_enc.write_key('nonce') or { return map_jwt_enc_err(err) }
		pay_enc.write_string(claims.nonce) or { return map_jwt_enc_err(err) }
	}
	if claims.has_nbf {
		pay_enc.write_key('nbf') or { return map_jwt_enc_err(err) }
		pay_enc.write_i64(claims.nbf_unix) or { return map_jwt_enc_err(err) }
	}
	if claims.has_iat {
		pay_enc.write_key('iat') or { return map_jwt_enc_err(err) }
		pay_enc.write_i64(claims.iat_unix) or { return map_jwt_enc_err(err) }
	}
	if claims.roles.len > 0 {
		pay_enc.write_key('roles') or { return map_jwt_enc_err(err) }
		pay_enc.begin_array() or { return map_jwt_enc_err(err) }
		for r in claims.roles {
			pay_enc.write_string(r) or { return map_jwt_enc_err(err) }
		}
		pay_enc.end_array() or { return map_jwt_enc_err(err) }
	}
	pay_enc.end_object() or { return map_jwt_enc_err(err) }
	pay_enc.finish() or { return map_jwt_enc_err(err) }
	pay_b64 := b64url_encode(pay_enc.bytes_view())
	defer {
		if pay_b64 != '' {
			unsafe { pay_b64.free() }
		}
	}

	si_len := hdr_b64.len + 1 + pay_b64.len
	if si_len + 2 > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'signed token exceeds max_bytes')
	}
	mut signing_input := []u8{len: si_len, cap: si_len}
	defer {
		unsafe { signing_input.free() }
	}
	for i := 0; i < hdr_b64.len; i++ {
		signing_input[i] = hdr_b64[i]
	}
	signing_input[hdr_b64.len] = `.`
	for i := 0; i < pay_b64.len; i++ {
		signing_input[hdr_b64.len + 1 + i] = pay_b64[i]
	}

	mut mac := []u8{len: primitives.sha256_bytes, cap: primitives.sha256_bytes}
	defer {
		zeroize_bytes_volatile(mut mac)
		unsafe { mac.free() }
	}
	primitives.hmac_sha256_with_key_into(hmac_key, signing_input, true, mut mac)!
	sig_b64 := b64url_encode(mac)
	defer {
		if sig_b64 != '' {
			unsafe { sig_b64.free() }
		}
	}
	total_len := si_len + 1 + sig_b64.len
	if total_len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'signed token exceeds max_bytes')
	}
	mut out := []u8{len: total_len, cap: total_len}
	defer {
		unsafe { out.free() }
	}
	for i := 0; i < si_len; i++ {
		out[i] = signing_input[i]
	}
	out[si_len] = `.`
	for i := 0; i < sig_b64.len; i++ {
		out[si_len + 1 + i] = sig_b64[i]
	}
	return out.bytestr()
}

fn (v &TokenVerifier) parse_and_verify_claims(payload_b64 []u8, key_id string, expected_issuer string, expected_nonce string) !Claims {
	pay_bytes := b64url_decode_bytes(payload_b64)!
	defer {
		unsafe { pay_bytes.free() }
	}
	mut doc := json.parse(pay_bytes, jwt_json_limits(v.max_token_bytes), .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt payload json')
	}
	defer {
		doc.destroy()
	}
	root := doc.root()!
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt payload must be json object')
	}

	sub_v := root.get('sub') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'missing required jwt sub')
	}
	if sub_v.kind() != .string_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt sub must be string')
	}
	iss_v := root.get('iss') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'missing required jwt iss')
	}
	if iss_v.kind() != .string_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt iss must be string')
	}
	aud_v := root.get('aud') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'missing required jwt aud')
	}
	if aud_v.kind() != .string_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt aud must be string')
	}
	tenant_v := root.get('tenant') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'missing required jwt tenant')
	}
	if tenant_v.kind() != .string_val {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt tenant must be string')
	}
	exp_view := root.get('exp') or {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt missing exp claim')
	}
	exp_unix := exp_view.as_i64() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt exp claim')
	}
	if exp_unix <= 0 {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt exp must be positive')
	}

	mut has_nbf := false
	mut nbf_unix := i64(0)
	if nbf_view := root.get('nbf') {
		has_nbf = true
		nbf_unix = nbf_view.as_i64() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt nbf claim')
		}
		if nbf_unix > exp_unix {
			return errors.new_literal(err_invalid_token, .invalid_input, 'jwt nbf exceeds exp')
		}
	}
	mut has_iat := false
	mut iat_unix := i64(0)
	if iat_view := root.get('iat') {
		has_iat = true
		iat_unix = iat_view.as_i64() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt iat claim')
		}
	}

	mut sub := ''
	mut iss := ''
	mut aud := ''
	mut tenant := ''
	mut jti := ''
	mut nonce := ''
	mut roles := []string{}
	mut ok := false
	defer {
		if !ok {
			if sub != '' {
				unsafe { sub.free() }
			}
			if iss != '' {
				unsafe { iss.free() }
			}
			if aud != '' {
				unsafe { aud.free() }
			}
			if tenant != '' {
				unsafe { tenant.free() }
			}
			if jti != '' {
				unsafe { jti.free() }
			}
			if nonce != '' {
				unsafe { nonce.free() }
			}
			for i := 0; i < roles.len; i++ {
				if roles[i] != '' {
					unsafe { roles[i].free() }
				}
			}
			if roles.cap > 0 {
				unsafe { (&array(&roles)).free() }
			}
		}
	}

	sub = sub_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt sub string')
	}
	iss = iss_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt iss string')
	}
	aud = aud_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt aud string')
	}
	tenant = tenant_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt tenant string')
	}
	if sub == '' || iss == '' || aud == '' || tenant == '' {
		return errors.new_literal(err_invalid_token, .invalid_input, 'empty required jwt claim')
	}
	if jti_v := root.get('jti') {
		if jti_v.kind() != .string_val {
			return errors.new_literal(err_invalid_token, .invalid_input, 'jwt jti must be string')
		}
		jti = jti_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt jti string')
		}
	}
	if nonce_v := root.get('nonce') {
		if nonce_v.kind() != .string_val {
			return errors.new_literal(err_invalid_token, .invalid_input, 'jwt nonce must be string')
		}
		nonce = nonce_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt nonce string')
		}
	}
	if roles_view := root.get('roles') {
		if roles_view.kind() != .array_val {
			return errors.new_literal(err_invalid_token, .invalid_input, 'jwt roles must be array')
		}
		rlen := roles_view.len()
		roles = []string{cap: rlen}
		unsafe { roles.flags.set(.noslices) }
		for i := 0; i < rlen; i++ {
			elem := roles_view.at(i) or {
				return errors.new_literal(err_invalid_token, .invalid_input, 'missing role element')
			}
			if elem.kind() != .string_val {
				return errors.new_literal(err_invalid_token, .invalid_input, 'jwt role element must be string')
			}
			rs := elem.as_string() or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_token, .invalid_input, 'invalid jwt role string')
			}
			if rs == '' {
				return errors.new_literal(err_invalid_token, .invalid_input, 'empty jwt role element')
			}
			roles << rs
		}
	}

	if iss != expected_issuer {
		return errors.new_literal(err_issuer_mismatch, .invalid_input, 'jwt issuer mismatch')
	}
	if aud != v.audience {
		return errors.new_literal(err_audience_mismatch, .invalid_input, 'jwt audience mismatch')
	}
	if v.require_jti && jti == '' {
		return errors.new_literal(err_invalid_token, .invalid_input, 'jwt missing required jti')
	}
	if v.require_nonce || expected_nonce != '' {
		if nonce == '' || expected_nonce == '' {
			return errors.new_literal(err_nonce_mismatch, .conflict, 'jwt missing or unexpected nonce')
		}
		nb := unsafe { nonce.str.vbytes(nonce.len) }
		eb := unsafe { expected_nonce.str.vbytes(expected_nonce.len) }
		if !primitives.constant_time_equal(nb, eb) {
			return errors.new_literal(err_nonce_mismatch, .conflict, 'jwt nonce mismatch')
		}
	}

	now_ts := v.clk.now_wall()!
	now := now_ts.unix_seconds()
	if exp_unix <= max_i64 - v.max_clock_skew_sec && now >= exp_unix + v.max_clock_skew_sec {
		return errors.new_literal(err_token_expired, .timeout, 'jwt token expired')
	}
	if has_nbf && now <= max_i64 - v.max_clock_skew_sec && nbf_unix > now + v.max_clock_skew_sec {
		return errors.new_literal(err_token_not_yet_valid, .invalid_input, 'jwt token not yet valid')
	}

	ok = true
	return Claims{
		key_id:      clone_str(key_id)
		sub:         sub
		iss:         iss
		aud:         aud
		tenant:      tenant
		jti:         jti
		nonce:       nonce
		exp_unix:    exp_unix
		has_nbf:     has_nbf
		nbf_unix:    nbf_unix
		has_iat:     has_iat
		iat_unix:    iat_unix
		roles:       roles
		initialized: true
	}
}

// verify_hs256 strictly verifies a compact HS256 JWT bound to expected_issuer against signature, expiry (now < exp + skew), nbf, and nonce.
pub fn (v &TokenVerifier) verify_hs256(token string, expected_issuer string, hmac_key &primitives.Key, expected_nonce string) !Claims {
	if !v.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized token verifier')
	}
	if expected_issuer == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'expected_issuer must be bound to key')
	}
	if token == '' {
		return errors.new_literal(err_invalid_token, .invalid_input, 'empty token')
	}
	if token.len > v.max_token_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token exceeds max_token_bytes')
	}
	if expected_issuer !in v.issuers {
		return errors.new_literal(err_issuer_mismatch, .invalid_input, 'expected_issuer not in allowed_issuers')
	}
	mut hdr := peek_header(token, v.max_token_bytes)!
	defer {
		hdr.destroy()
	}
	if hdr.alg != .hs256 || TokenAlg.hs256 !in v.algs {
		return errors.new_literal(err_alg_rejected, .invalid_input, 'jwt algorithm not permitted for hs256')
	}
	token_bytes := unsafe { token.str.vbytes(token.len) }
	dot1, dot2 := split_jwt_dots(token_bytes)!
	signing_input := token_bytes[0..dot2]
	sig_b64 := token_bytes[dot2 + 1..]
	if sig_b64.len == 0 {
		return errors.new_literal(err_signature_invalid, .corrupt, 'missing jwt signature')
	}
	sig_bytes := b64url_decode_bytes(sig_b64)!
	defer {
		unsafe { sig_bytes.free() }
	}
	mut expected_mac := []u8{len: primitives.sha256_bytes, cap: primitives.sha256_bytes}
	defer {
		zeroize_bytes_volatile(mut expected_mac)
		unsafe { expected_mac.free() }
	}
	primitives.hmac_sha256_with_key_into(hmac_key, signing_input, false, mut expected_mac) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid hmac key for verification')
	}
	if !primitives.constant_time_equal(sig_bytes, expected_mac) {
		return errors.new_literal(err_signature_invalid, .corrupt, 'jwt hs256 signature mismatch')
	}
	return v.parse_and_verify_claims(token_bytes[dot1 + 1..dot2], hdr.key_id, expected_issuer,
		expected_nonce)
}

// verify_with_provider strictly verifies a JWT using an issuer-bound TrustedIssuerKey and self-tested SignatureProvider.
pub fn (v &TokenVerifier) verify_with_provider(token string, key TrustedIssuerKey, expected_nonce string, sig_provider primitives.SignatureProvider) !Claims {
	if !v.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized token verifier')
	}
	key.validate()!
	if !sig_provider.is_valid() {
		return errors.new_literal(err_invalid_config, .unavailable, 'uninitialized signature provider')
	}
	if token == '' {
		return errors.new_literal(err_invalid_token, .invalid_input, 'empty token')
	}
	if token.len > v.max_token_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token exceeds max_token_bytes')
	}
	if key.issuer !in v.issuers {
		return errors.new_literal(err_issuer_mismatch, .invalid_input, 'trusted key issuer not in allowed_issuers')
	}
	mut hdr := peek_header(token, v.max_token_bytes)!
	defer {
		hdr.destroy()
	}
	if hdr.alg != key.alg || hdr.alg !in v.algs
		|| sig_provider.algorithm() != alg_to_primitive(key.alg) {
		return errors.new_literal(err_alg_rejected, .invalid_input, 'jwt algorithm mismatch with trusted key or provider')
	}
	if hdr.key_id != '' && hdr.key_id != key.key_id {
		return errors.new_literal(err_signature_invalid, .corrupt, 'jwt key_id mismatch')
	}
	token_bytes := unsafe { token.str.vbytes(token.len) }
	dot1, dot2 := split_jwt_dots(token_bytes)!
	signing_input := token_bytes[0..dot2]
	sig_b64 := token_bytes[dot2 + 1..]
	if sig_b64.len == 0 {
		return errors.new_literal(err_signature_invalid, .corrupt, 'missing jwt signature')
	}
	sig_bytes := b64url_decode_bytes(sig_b64)!
	defer {
		unsafe { sig_bytes.free() }
	}
	sig_provider.verify(key.public_key, signing_input, sig_bytes) or {
		errors.destroy_error(err)
		return errors.new_literal(err_signature_invalid, .corrupt, 'jwt external signature verification failed')
	}
	return v.parse_and_verify_claims(token_bytes[dot1 + 1..dot2], hdr.key_id, key.issuer,
		expected_nonce)
}

// destroy releases owned allowlists idempotently under -gc none.
pub fn (mut v TokenVerifier) destroy() {
	if !v.initialized {
		return
	}
	v.initialized = false
	if v.issuers.cap > 0 {
		unsafe { v.issuers.free() }
	}
	v.issuers = []string{}
	if v.audience.len > 0 {
		unsafe { v.audience.free() }
	}
	v.audience = ''
	if v.algs.cap > 0 {
		unsafe { v.algs.free() }
	}
	v.algs = []TokenAlg{}
}

// SessionStoreConfig configures bounded session capacity, TTL, clock, and CSPRNG entropy for non-guessable IDs.
// Capacity exhaustion fails closed with err_limit_exceeded; revoked records are never evicted.
pub struct SessionStoreConfig {
pub:
	max_sessions    int
	default_ttl_sec i64
	clock           observe.ClockRef
	entropy         primitives.EntropySource
}

// validate rejects non-positive capacity/TTL or uninitialized clock/entropy fail-closed.
pub fn (c SessionStoreConfig) validate() ! {
	if c.max_sessions <= 0 || c.default_ttl_sec <= 0 || !c.clock.is_valid() || !c.entropy.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid session store config')
	}
}

struct SessionRecord {
mut:
	id              string
	subject         string
	issuer          string
	tenant          string
	roles           []string
	expires_at_unix i64
	revoked         bool
}

// SessionStore manages bounded sessions with 128-bit CSPRNG IDs, expiry, and permanent fail-closed revocation.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct SessionStore {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	cfg         SessionStoreConfig
	sessions    []SessionRecord
	initialized bool
}

// new_session_store constructs an empty validated SessionStore.
pub fn new_session_store(cfg SessionStoreConfig) !SessionStore {
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	init_cap := if cfg.max_sessions < 64 { cfg.max_sessions } else { 64 }
	mut sessions := []SessionRecord{cap: init_cap}
	unsafe { sessions.flags.set(.noslices) }
	return SessionStore{
		mtx:         mtx
		cfg:         cfg
		sessions:    sessions
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s &SessionStore) is_valid() bool {
	return s.initialized && s.mtx != unsafe { nil }
}

fn (s &SessionStore) find_session_idx(session_id string) int {
	if session_id.len != 32 {
		return -1
	}
	id_bytes := unsafe { session_id.str.vbytes(session_id.len) }
	for i := 0; i < s.sessions.len; i++ {
		rec_id := s.sessions[i].id
		if rec_id.len == 32 {
			rb := unsafe { rec_id.str.vbytes(rec_id.len) }
			if primitives.constant_time_equal(id_bytes, rb) {
				return i
			}
		}
	}
	return -1
}

fn format_hex_16(raw []u8) string {
	digits := '0123456789abcdef'
	mut out := []u8{len: 32, cap: 32}
	defer {
		unsafe { out.free() }
	}
	for i := 0; i < 16; i++ {
		out[i * 2] = digits[raw[i] >> 4]
		out[i * 2 + 1] = digits[raw[i] & 0x0f]
	}
	return out.bytestr()
}

// create registers a new session with a 128-bit CSPRNG ID bound to verified claims (caller frees returned ID).
pub fn (mut s SessionStore) create(claims &Claims, ttl_sec i64) !string {
	if !s.is_valid() || !claims.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store or claims')
	}
	if ttl_sec < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'session ttl_sec cannot be negative')
	}
	eff_ttl := if ttl_sec > 0 { ttl_sec } else { s.cfg.default_ttl_sec }
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	now := s.cfg.clock.now_wall()!.unix_seconds()
	if now > 0 && eff_ttl > (i64(0x7fffffffffffffff) - now) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'session expiry overflow')
	}
	expires_at := now + eff_ttl
	mut need_reclaim := false
	if s.sessions.len >= s.cfg.max_sessions {
		mut reclaimable := 0
		for read_idx := 0; read_idx < s.sessions.len; read_idx++ {
			if !s.sessions[read_idx].revoked && now >= s.sessions[read_idx].expires_at_unix {
				reclaimable++
			}
		}
		if reclaimable == 0 {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'session store capacity exceeded')
		}
		need_reclaim = true
	}
	mut raw := []u8{len: 16, cap: 16}
	defer {
		zeroize_bytes_volatile(mut raw)
		unsafe { raw.free() }
	}
	s.cfg.entropy.fill_into(mut raw)!
	sid := format_hex_16(raw)
	if s.find_session_idx(sid) >= 0 {
		unsafe { sid.free() }
		return errors.new_literal(primitives.err_entropy_unavailable, .unavailable, 'session id collision from entropy source')
	}
	// Commit phase (infallible): reclaim expired non-revoked sessions only after all fallible checks pass.
	if need_reclaim {
		mut write_idx := 0
		for read_idx := 0; read_idx < s.sessions.len; read_idx++ {
			if !s.sessions[read_idx].revoked && now >= s.sessions[read_idx].expires_at_unix {
				if s.sessions[read_idx].id.len > 0 {
					unsafe { s.sessions[read_idx].id.free() }
				}
				if s.sessions[read_idx].subject.len > 0 {
					unsafe { s.sessions[read_idx].subject.free() }
				}
				if s.sessions[read_idx].issuer.len > 0 {
					unsafe { s.sessions[read_idx].issuer.free() }
				}
				if s.sessions[read_idx].tenant.len > 0 {
					unsafe { s.sessions[read_idx].tenant.free() }
				}
				if s.sessions[read_idx].roles.cap > 0 {
					unsafe { s.sessions[read_idx].roles.free() }
				}
			} else {
				if write_idx != read_idx {
					s.sessions[write_idx] = s.sessions[read_idx]
				}
				write_idx++
			}
		}
		unsafe {
			s.sessions.len = write_idx
		}
	}
	mut roles_copy := []string{cap: claims.roles.len}
	unsafe { roles_copy.flags.set(.noslices) }
	for r in claims.roles {
		roles_copy << clone_str(r)
	}
	s.sessions << SessionRecord{
		id:              sid
		subject:         clone_str(claims.sub)
		issuer:          clone_str(claims.iss)
		tenant:          clone_str(claims.tenant)
		roles:           roles_copy
		expires_at_unix: expires_at
		revoked:         false
	}
	return clone_str(sid)
}

// status reports .revoked, .expired, or .active for session_id (fails with err_session_not_found if unknown).
pub fn (mut s SessionStore) status(session_id string) !SessionStatus {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_session_idx(session_id)
	if idx < 0 {
		return errors.new_literal(err_session_not_found, .not_found, 'session not found')
	}
	if s.sessions[idx].revoked {
		return .revoked
	}
	now := s.cfg.clock.now_wall()!.unix_seconds()
	if now >= s.sessions[idx].expires_at_unix {
		return .expired
	}
	return .active
}

// require_active authorizes strictly active sessions and returns the bound owned Identity (fails closed on revoked/expired/unknown).
pub fn (mut s SessionStore) require_active(session_id string) !Identity {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_session_idx(session_id)
	if idx < 0 {
		return errors.new_literal(err_session_not_found, .not_found, 'session not found')
	}
	rec := s.sessions[idx]
	if rec.revoked {
		return errors.new_literal(err_session_revoked, .closed, 'session has been revoked')
	}
	now := s.cfg.clock.now_wall()!.unix_seconds()
	if now >= rec.expires_at_unix {
		return errors.new_literal(err_token_expired, .timeout, 'session has expired')
	}
	mut roles_copy := []string{cap: rec.roles.len}
	unsafe { roles_copy.flags.set(.noslices) }
	for r in rec.roles {
		roles_copy << clone_str(r)
	}
	return Identity{
		iss:         clone_str(rec.issuer)
		sub:         clone_str(rec.subject)
		tenant:      clone_str(rec.tenant)
		roles:       roles_copy
		initialized: true
	}
}

// revoke permanently invalidates session_id (idempotent on already-revoked sessions; revoked records are never evicted).
pub fn (mut s SessionStore) revoke(session_id string) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_session_idx(session_id)
	if idx < 0 {
		return errors.new_literal(err_session_not_found, .not_found, 'session not found')
	}
	s.sessions[idx].revoked = true
}

// destroy releases all session records and the mutex idempotently under -gc none.
pub fn (mut s SessionStore) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	for i := 0; i < s.sessions.len; i++ {
		if s.sessions[i].id.len > 0 {
			unsafe { s.sessions[i].id.free() }
		}
		if s.sessions[i].subject.len > 0 {
			unsafe { s.sessions[i].subject.free() }
		}
		if s.sessions[i].issuer.len > 0 {
			unsafe { s.sessions[i].issuer.free() }
		}
		if s.sessions[i].tenant.len > 0 {
			unsafe { s.sessions[i].tenant.free() }
		}
		if s.sessions[i].roles.cap > 0 {
			unsafe { s.sessions[i].roles.free() }
		}
	}
	if s.sessions.cap > 0 {
		unsafe { s.sessions.free() }
	}
	s.sessions = []SessionRecord{}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
}
