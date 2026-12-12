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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = json.max_supported_depth
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether v is initialized.
pub fn (v &TokenVerifier) is_valid() bool {
	return v.initialized
}

// peek_header parses only the unverified JWT header (alg, kid) for key selection, rejecting alg=none.
pub fn peek_header(token string, max_bytes int) !TokenHeader {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be positive')
	}
	if token == '' || token.len > max_bytes {
		return errors.new_literal(err_invalid_token, .invalid_input, 'invalid token length')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify_hs256 strictly verifies a compact HS256 JWT bound to expected_issuer against signature, expiry (now < exp + skew), nbf, and nonce.
pub fn (v &TokenVerifier) verify_hs256(token string, expected_issuer string, hmac_key &primitives.Key, expected_nonce string) !Claims {
	if !v.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized token verifier')
	}
	if expected_issuer == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'expected_issuer must be bound to key')
	}
	_ = token
	_ = hmac_key
	_ = expected_nonce
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = token
	_ = expected_nonce
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether s is initialized.
pub fn (s &SessionStore) is_valid() bool {
	return s.initialized && s.mtx != unsafe { nil }
}

// create registers a new session with a 128-bit CSPRNG ID bound to verified claims (caller frees returned ID).
pub fn (mut s SessionStore) create(claims &Claims, ttl_sec i64) !string {
	if !s.is_valid() || !claims.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store or claims')
	}
	_ = ttl_sec
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status reports .revoked, .expired, or .active for session_id (fails with err_session_not_found if unknown).
pub fn (mut s SessionStore) status(session_id string) !SessionStatus {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	_ = session_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// require_active authorizes strictly active sessions and returns the bound owned Identity (fails closed on revoked/expired/unknown).
pub fn (mut s SessionStore) require_active(session_id string) !Identity {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	_ = session_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// revoke permanently invalidates session_id (idempotent on already-revoked sessions; revoked records are never evicted).
pub fn (mut s SessionStore) revoke(session_id string) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized session store')
	}
	_ = session_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
