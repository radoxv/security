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

// canonical_payload returns deterministic caller-owned length-prefixed bytes covered by e.signature.
pub fn (e AttestationEvidence) canonical_payload() ![]u8 {
	e.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}
