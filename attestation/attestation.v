// Module attestation implements the V6 `security.attestation` surface (RFC 9334
// RATS): freshness, future-skew bounds, nonce/session binding, verifier-owned
// TrustedEndorsementRoot signature chain verification, verifier-owned revocation,
// SHA-256/SHA-384 measurements, and versioned ReferenceValues appraisal keeping
// .unknown strictly distinct from .trusted.
module attestation

import base.errors
import inspect
import observe
import security.primitives

// Local stable error codes for module security.attestation (121000..121099).
pub const err_invalid_config = 121001
pub const err_uninitialized = 121002
pub const err_invalid_input = 121003
pub const err_limit_exceeded = 121004
pub const err_provider_unavailable = 121005
pub const err_untrusted = 121006
pub const err_unknown_verdict = 121007
pub const err_stale_or_future = 121008
pub const err_nonce_mismatch = 121009
pub const err_endorsement_invalid = 121010

// Maximum measurements or endorsements appraised per call.
pub const max_measurements = 64
pub const max_endorsements = 64

// TeePlatform identifies the hardware attestation platform. Zero value .unset fails closed.
pub enum TeePlatform {
	unset
	tpm2
	intel_tdx
	amd_sev_snp
	arm_cca
}

// MeasurementAlg selects exact digest width (SHA-256 = 32B, SHA-384 = 48B for TDX/SEV-SNP).
pub enum MeasurementAlg {
	unset
	sha256
	sha384
}

// AppraisalVerdict distinguishes .trusted, .untrusted, .unknown, .stale, .future_timestamp, .nonce_mismatch, and .endorsement_invalid.
pub enum AppraisalVerdict {
	unset
	trusted
	untrusted
	unknown
	stale
	future_timestamp
	nonce_mismatch
	endorsement_invalid
}

// Measurement binds a unique hardware register name (e.g. PCR0, MRTD) to a SHA-256 or SHA-384 digest.
pub struct Measurement {
pub:
	register_name string
	alg           MeasurementAlg
	digest_bytes  []u8
}

// validate enforces non-empty register_name, non-unset alg, and exact 32-byte (SHA-256) or 48-byte (SHA-384) digest.
pub fn (m Measurement) validate() ! {
	if m.register_name == '' || m.alg == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid measurement register or algorithm')
	}
	expected_len := if m.alg == .sha256 { 32 } else { 48 }
	if m.digest_bytes.len != expected_len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'measurement digest byte length does not match algorithm')
	}
}

fn check_unique_measurements(items []Measurement) ! {
	for i := 0; i < items.len; i++ {
		items[i].validate()!
		for j := i + 1; j < items.len; j++ {
			if items[i].register_name == items[j].register_name {
				return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate measurement register name')
			}
		}
	}
}

// AttestationEvidence represents signed remote attestation claims bound to a nonce and session.
pub struct AttestationEvidence {
pub:
	platform        TeePlatform
	measurements    []Measurement
	nonce           []u8
	session_binding inspect.Digest
	issued_at_unix  i64
	endorsement_id  string
	signature       []u8
}

// validate verifies platform, unique bounded measurements, >=16-byte nonce, session binding, and signature.
pub fn (e AttestationEvidence) validate() ! {
	if e.platform == .unset || e.measurements.len == 0 || e.nonce.len < 16
		|| !e.session_binding.is_valid() || e.issued_at_unix <= 0
		|| e.endorsement_id == '' || e.signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid attestation evidence')
	}
	if e.measurements.len > max_measurements {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'evidence measurement count exceeds max_measurements')
	}
	check_unique_measurements(e.measurements)!
}

fn append_u32_be(mut dst []u8, v u32) {
	dst << u8((v >> 24) & u32(0xff))
	dst << u8((v >> 16) & u32(0xff))
	dst << u8((v >> 8) & u32(0xff))
	dst << u8(v & u32(0xff))
}

fn append_i64_be(mut dst []u8, v i64) {
	u := u64(v)
	dst << u8((u >> 56) & u64(0xff))
	dst << u8((u >> 48) & u64(0xff))
	dst << u8((u >> 40) & u64(0xff))
	dst << u8((u >> 32) & u64(0xff))
	dst << u8((u >> 24) & u64(0xff))
	dst << u8((u >> 16) & u64(0xff))
	dst << u8((u >> 8) & u64(0xff))
	dst << u8(u & u64(0xff))
}

fn append_len_str(mut dst []u8, s string) {
	append_u32_be(mut dst, u32(s.len))
	for i := 0; i < s.len; i++ {
		dst << s[i]
	}
}

fn append_len_bytes(mut dst []u8, b []u8) {
	append_u32_be(mut dst, u32(b.len))
	for i := 0; i < b.len; i++ {
		dst << b[i]
	}
}

// canonical_payload returns deterministic caller-owned length-prefixed bytes covered by e.signature.
pub fn (e AttestationEvidence) canonical_payload() ![]u8 {
	e.validate()!
	mut idx := []int{cap: e.measurements.len}
	unsafe { idx.flags.set(.noslices) }
	defer {
		unsafe { idx.free() }
	}
	for i := 0; i < e.measurements.len; i++ {
		idx << i
	}
	for i := 1; i < idx.len; i++ {
		key := idx[i]
		mut j := i - 1
		for j >= 0 && e.measurements[idx[j]].register_name > e.measurements[key].register_name {
			idx[j + 1] = idx[j]
			j--
		}
		idx[j + 1] = key
	}
	tag := 'security.attestation.evidence.v1'
	mut total := tag.len + 1 + 4
	for i := 0; i < idx.len; i++ {
		m := e.measurements[idx[i]]
		total += 4 + m.register_name.len + 1 + 4 + m.digest_bytes.len
	}
	total += 4 + e.nonce.len + 32 + 8 + 4 + e.endorsement_id.len
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < tag.len; i++ {
		out << tag[i]
	}
	out << u8(e.platform)
	append_u32_be(mut out, u32(idx.len))
	for i := 0; i < idx.len; i++ {
		m := e.measurements[idx[i]]
		append_len_str(mut out, m.register_name)
		out << u8(m.alg)
		append_len_bytes(mut out, m.digest_bytes)
	}
	append_len_bytes(mut out, e.nonce)
	dig := e.session_binding.bytes()
	for i := 0; i < 32; i++ {
		out << dig[i]
	}
	append_i64_be(mut out, e.issued_at_unix)
	append_len_str(mut out, e.endorsement_id)
	return out
}

// TrustedEndorsementRoot is a verifier-owned trust anchor used to verify Endorsement.issuer_signature.
pub struct TrustedEndorsementRoot {
pub:
	id         string
	issuer     string
	platform   TeePlatform
	algorithm  primitives.AlgorithmId
	public_key []u8
}

// validate enforces non-empty id/issuer/public_key, non-unset platform, and genuine signature algorithm.
pub fn (r TrustedEndorsementRoot) validate() ! {
	if r.id == '' || r.issuer == '' || r.platform == .unset || r.public_key.len == 0
		|| !primitives.is_signature_algorithm(r.algorithm) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid trusted endorsement root')
	}
}

// Endorsement represents an issuer-signed platform key anchored to a verifier-owned TrustedEndorsementRoot.
pub struct Endorsement {
pub:
	id               string
	root_id          string
	issuer           string
	platform         TeePlatform
	key_algorithm    primitives.AlgorithmId
	public_key       []u8
	valid_from_unix  i64
	valid_until_unix i64
	issuer_signature []u8
}

// validate verifies id, root_id, issuer, platform, key_algorithm, public_key, validity window, and issuer_signature.
pub fn (en Endorsement) validate() ! {
	if en.id == '' || en.root_id == '' || en.issuer == '' || en.platform == .unset
		|| !primitives.is_signature_algorithm(en.key_algorithm) || en.public_key.len == 0
		|| en.valid_from_unix <= 0 || en.valid_until_unix <= en.valid_from_unix
		|| en.issuer_signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid endorsement')
	}
}

// canonical_payload returns deterministic caller-owned bytes signed by the TrustedEndorsementRoot.
pub fn (en Endorsement) canonical_payload() ![]u8 {
	en.validate()!
	tag := 'security.attestation.endorsement.v1'
	total := tag.len + 4 + en.id.len + 4 + en.root_id.len + 4 + en.issuer.len + 1 + 1 + 4 +
		en.public_key.len + 8 + 8
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < tag.len; i++ {
		out << tag[i]
	}
	append_len_str(mut out, en.id)
	append_len_str(mut out, en.root_id)
	append_len_str(mut out, en.issuer)
	out << u8(en.platform)
	out << u8(en.key_algorithm)
	append_len_bytes(mut out, en.public_key)
	append_i64_be(mut out, en.valid_from_unix)
	append_i64_be(mut out, en.valid_until_unix)
	return out
}

// ReferenceValues defines versioned expected unique register measurements for a TeePlatform.
pub struct ReferenceValues {
pub:
	policy_version string
	platform       TeePlatform
	expected       []Measurement
}

// validate rejects empty policy_version, .unset platform, or empty/duplicate/excessive measurements.
pub fn (r ReferenceValues) validate() ! {
	if r.policy_version == '' || r.platform == .unset || r.expected.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid reference values')
	}
	if r.expected.len > max_measurements {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'expected measurement count exceeds max_measurements')
	}
	check_unique_measurements(r.expected)!
}

// AppraisalPolicy configures verifier-owned endorsement roots, revocation list, platforms, nonce/session binding, and freshness bounds.
pub struct AppraisalPolicy {
pub:
	policy_version          string
	allowed_platforms       []TeePlatform
	endorsement_roots       []TrustedEndorsementRoot
	revoked_endorsement_ids []string
	expected_nonce          []u8
	expected_session        inspect.Digest
	max_age_sec             i64
	max_future_skew_sec     i64
	clock                   observe.ClockRef
}

// validate enforces non-empty policy_version, unique endorsement roots, allowed platforms, >=16B nonce, valid session, bounds, and clock.
pub fn (p AppraisalPolicy) validate() ! {
	if p.policy_version == '' || p.allowed_platforms.len == 0 || p.endorsement_roots.len == 0
		|| p.expected_nonce.len < 16 || !p.expected_session.is_valid() || p.max_age_sec <= 0
		|| p.max_future_skew_sec < 0 || p.max_future_skew_sec > 300 || !p.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid appraisal policy')
	}
	for pl in p.allowed_platforms {
		if pl == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset platform in appraisal policy')
		}
	}
	for i := 0; i < p.endorsement_roots.len; i++ {
		p.endorsement_roots[i].validate()!
		for j := i + 1; j < p.endorsement_roots.len; j++ {
			if p.endorsement_roots[i].id == p.endorsement_roots[j].id {
				return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate endorsement root id')
			}
		}
	}
}

// AttestationResult captures the appraisal verdict and honest side-channel disclosure.
// Call require_trusted()! for fail-closed enforcement. Single owner; call destroy() under -gc none.
pub struct AttestationResult {
pub:
	verdict                    AppraisalVerdict
	policy_version             string
	platform                   TeePlatform
	matched_measurements       int
	total_expected             int
	detail                     string
	protects_all_side_channels bool
mut:
	initialized bool
}

// is_trusted reports true strictly when verdict == .trusted.
pub fn (r &AttestationResult) is_trusted() bool {
	return r.initialized && r.verdict == .trusted
}

// is_unknown reports true when verdict == .unknown (strictly distinct from .trusted).
pub fn (r &AttestationResult) is_unknown() bool {
	return r.initialized && r.verdict == .unknown
}

// require_trusted succeeds iff r.is_trusted(), otherwise returns the exact rejection error code (fail closed).
pub fn (r &AttestationResult) require_trusted() ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized attestation result')
	}
	if r.is_trusted() {
		return
	}
	return match r.verdict {
		.unknown {
			errors.new_literal(err_unknown_verdict, .conflict, 'attestation verdict is unknown')
		}
		.stale, .future_timestamp {
			errors.new_literal(err_stale_or_future, .timeout, 'attestation evidence outside freshness window')
		}
		.nonce_mismatch {
			errors.new_literal(err_nonce_mismatch, .conflict, 'attestation nonce or session mismatch')
		}
		.endorsement_invalid {
			errors.new_literal(err_endorsement_invalid, .corrupt, 'attestation endorsement chain invalid or revoked')
		}
		else {
			errors.new_literal(err_untrusted, .corrupt, 'attestation evidence untrusted')
		}
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut r AttestationResult) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.policy_version.len > 0 {
		unsafe { r.policy_version.free() }
	}
	if r.detail.len > 0 {
		unsafe { r.detail.free() }
	}
	r = AttestationResult{}
}

fn make_appraisal_result(verdict AppraisalVerdict, policy_version string, platform TeePlatform, matched int, total int, detail string) AttestationResult {
	return AttestationResult{
		verdict:                    verdict
		policy_version:             policy_version.clone()
		platform:                   platform
		matched_measurements:       matched
		total_expected:             total
		detail:                     detail.clone()
		protects_all_side_channels: false
		initialized:                true
	}
}

// appraise verifies endorsement chain against policy.endorsement_roots using root_provider,
// checks verifier-owned revocation, freshness/future skew, nonce/session binding, evidence
// signature using evidence_provider, and unique ReferenceValues registers.
pub fn appraise(evidence AttestationEvidence, endorsements []Endorsement, refs ReferenceValues, policy AppraisalPolicy, root_provider primitives.SignatureProvider, evidence_provider primitives.SignatureProvider) !AttestationResult {
	evidence.validate()!
	refs.validate()!
	policy.validate()!
	if endorsements.len > max_endorsements {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'endorsement count exceeds max_endorsements')
	}
	for i := 0; i < endorsements.len; i++ {
		endorsements[i].validate()!
		for j := i + 1; j < endorsements.len; j++ {
			if endorsements[i].id == endorsements[j].id {
				return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate endorsement id')
			}
		}
	}
	if refs.policy_version != policy.policy_version {
		return errors.new_literal(err_invalid_config, .invalid_input, 'reference values policy_version mismatch')
	}
	if !root_provider.is_valid() || !evidence_provider.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	total_exp := refs.expected.len
	mut platform_allowed := false
	for pl in policy.allowed_platforms {
		if pl == evidence.platform {
			platform_allowed = true
			break
		}
	}
	if !platform_allowed || evidence.platform != refs.platform {
		return make_appraisal_result(.untrusted, policy.policy_version, evidence.platform,
			0, total_exp, 'platform not allowed or reference mismatch')
	}
	if !primitives.constant_time_equal(evidence.nonce, policy.expected_nonce)
		|| !evidence.session_binding.equal(policy.expected_session) {
		return make_appraisal_result(.nonce_mismatch, policy.policy_version, evidence.platform,
			0, total_exp, 'nonce or session binding mismatch')
	}
	now_ts := policy.clock.now_wall()!
	now := now_ts.unix_seconds()
	if now <= max_i64 - policy.max_future_skew_sec
		&& evidence.issued_at_unix > now + policy.max_future_skew_sec {
		return make_appraisal_result(.future_timestamp, policy.policy_version, evidence.platform,
			0, total_exp, 'evidence issued_at exceeds max_future_skew_sec')
	}
	if evidence.issued_at_unix <= max_i64 - policy.max_age_sec
		&& now > evidence.issued_at_unix + policy.max_age_sec {
		return make_appraisal_result(.stale, policy.policy_version, evidence.platform,
			0, total_exp, 'evidence exceeded max_age_sec')
	}
	mut en_idx := -1
	for i := 0; i < endorsements.len; i++ {
		if endorsements[i].id == evidence.endorsement_id {
			en_idx = i
			break
		}
	}
	if en_idx < 0 {
		return make_appraisal_result(.unknown, policy.policy_version, evidence.platform,
			0, total_exp, 'endorsement not found')
	}
	en := endorsements[en_idx]
	for rev_id in policy.revoked_endorsement_ids {
		if rev_id == en.id {
			return make_appraisal_result(.endorsement_invalid, policy.policy_version,
				evidence.platform, 0, total_exp, 'endorsement is revoked')
		}
	}
	if en.platform != evidence.platform || now < en.valid_from_unix
		|| now >= en.valid_until_unix {
		return make_appraisal_result(.endorsement_invalid, policy.policy_version, evidence.platform,
			0, total_exp, 'endorsement platform or validity window invalid')
	}
	mut root_idx := -1
	for i := 0; i < policy.endorsement_roots.len; i++ {
		if policy.endorsement_roots[i].id == en.root_id {
			root_idx = i
			break
		}
	}
	if root_idx < 0 {
		return make_appraisal_result(.unknown, policy.policy_version, evidence.platform,
			0, total_exp, 'trusted endorsement root not found')
	}
	root := policy.endorsement_roots[root_idx]
	if root.platform != en.platform || root.issuer != en.issuer
		|| root_provider.algorithm() != root.algorithm {
		return make_appraisal_result(.endorsement_invalid, policy.policy_version, evidence.platform,
			0, total_exp, 'endorsement root binding mismatch')
	}
	mut en_payload := en.canonical_payload()!
	defer {
		unsafe { en_payload.free() }
	}
	root_provider.verify(root.public_key, en_payload, en.issuer_signature) or {
		errors.destroy_error(err)
		return make_appraisal_result(.endorsement_invalid, policy.policy_version, evidence.platform,
			0, total_exp, 'endorsement issuer signature verification failed')
	}
	if evidence_provider.algorithm() != en.key_algorithm {
		return make_appraisal_result(.endorsement_invalid, policy.policy_version, evidence.platform,
			0, total_exp, 'evidence provider algorithm mismatch')
	}
	mut ev_payload := evidence.canonical_payload()!
	defer {
		unsafe { ev_payload.free() }
	}
	evidence_provider.verify(en.public_key, ev_payload, evidence.signature) or {
		errors.destroy_error(err)
		return make_appraisal_result(.untrusted, policy.policy_version, evidence.platform,
			0, total_exp, 'evidence signature verification failed')
	}
	mut matched := 0
	mut missing := false
	mut mismatch := false
	for i := 0; i < refs.expected.len; i++ {
		exp := refs.expected[i]
		mut got_idx := -1
		for j := 0; j < evidence.measurements.len; j++ {
			if evidence.measurements[j].register_name == exp.register_name {
				got_idx = j
				break
			}
		}
		if got_idx < 0 {
			missing = true
			continue
		}
		got := evidence.measurements[got_idx]
		if got.alg != exp.alg || !primitives.constant_time_equal(got.digest_bytes, exp.digest_bytes) {
			mismatch = true
			continue
		}
		matched++
	}
	if mismatch {
		return make_appraisal_result(.untrusted, policy.policy_version, evidence.platform,
			matched, total_exp, 'measurement digest or algorithm mismatch')
	}
	if missing {
		return make_appraisal_result(.unknown, policy.policy_version, evidence.platform,
			matched, total_exp, 'expected measurement register missing')
	}
	return make_appraisal_result(.trusted, policy.policy_version, evidence.platform, matched,
		total_exp, 'attestation trusted')
}
