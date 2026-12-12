// Module provenance implements the V6 `security.provenance` surface: signed
// artifact, model, and dataset provenance verification against per-root bound
// builders, source repositories, predicates, and freshness. Uses a canonical
// length-prefixed binary envelope (`security.provenance.v1`, not DSSE JSON),
// strictly separates digest match from authority, and rejects SBOMs as provenance.
module provenance

import base.errors
import inspect
import inspect.artifacts
import observe
import security.primitives

// Local stable error codes for module security.provenance (120900..120999).
pub const err_invalid_config = 120901
pub const err_uninitialized = 120902
pub const err_invalid_input = 120903
pub const err_digest_mismatch = 120904
pub const err_untrusted_root = 120905
pub const err_untrusted_builder = 120906
pub const err_signature_invalid = 120907
pub const err_expired = 120908
pub const err_sbom_not_provenance = 120909
pub const err_provider_unavailable = 120910
pub const err_untrusted_repo = 120911

// PredicateKind distinguishes provenance attestations from SBOM documents.
pub enum PredicateKind {
	unset
	slsa_provenance_v1
	dataset_lineage_v1
	model_training_v1
	sbom_spdx
	sbom_cyclonedx
}

// VerifyVerdict classifies the exact outcome of verify_provenance.
pub enum VerifyVerdict {
	unset
	verified
	rejected_digest_mismatch
	rejected_untrusted_root
	rejected_untrusted_builder
	rejected_untrusted_repo
	rejected_signature_invalid
	rejected_expired
	rejected_predicate_kind
}

// digest_match_is_authority always returns false; integrity digest alone never grants trust.
pub fn digest_match_is_authority() bool {
	return false
}

// is_drift_release_gate always returns false; DRIFT owns release approval and behavioural contracts.
pub fn is_drift_release_gate() bool {
	return false
}

// is_sbom_predicate reports whether k represents an SBOM rather than a provenance attestation.
pub fn is_sbom_predicate(k PredicateKind) bool {
	return k == .sbom_spdx || k == .sbom_cyclonedx
}

// ProvenanceAttestation binds a subject digest to its builder, source revision, and validity window.
pub struct ProvenanceAttestation {
pub:
	subject_name    string
	subject_digest  inspect.Digest
	predicate_kind  PredicateKind
	builder_id      string
	source_repo     string
	source_commit   string
	issued_at_unix  i64
	expires_at_unix i64
}

// validate verifies required fields, valid digest, non-unset predicate, and consistent timestamps.
pub fn (a ProvenanceAttestation) validate() ! {
	if a.subject_name.len == 0 || !a.subject_digest.is_valid() || a.predicate_kind == .unset
		|| a.builder_id.len == 0 || a.source_repo.len == 0 || a.source_commit.len == 0
		|| a.issued_at_unix <= 0 || a.expires_at_unix <= a.issued_at_unix {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid provenance attestation')
	}
}

// canonical_payload returns a deterministic caller-owned byte buffer covered by SignatureEnvelope.
pub fn (a ProvenanceAttestation) canonical_payload() ![]u8 {
	a.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// SignatureEnvelope pairs a signing key ID, approved algorithm, and raw signature bytes.
pub struct SignatureEnvelope {
pub:
	key_id    string
	algorithm primitives.AlgorithmId
	signature []u8
}

// validate rejects empty key_id, empty signature, or non-signature algorithm fail-closed.
pub fn (s SignatureEnvelope) validate() ! {
	if s.key_id == '' || s.signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid signature envelope')
	}
	if !primitives.is_signature_algorithm(s.algorithm) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'envelope algorithm is not an approved signature algorithm')
	}
}

// TrustedRoot pins one verification key strictly bound to its authorized builders, source repos, and predicates.
pub struct TrustedRoot {
pub:
	key_id             string
	algorithm          primitives.AlgorithmId
	public_key         []u8
	allowed_builders   []string
	allowed_repos      []string
	allowed_predicates []PredicateKind
}

// validate enforces non-empty key_id/public_key, genuine signature algorithm, non-empty bound builders/repos/predicates, and rejects SBOM predicates.
pub fn (r TrustedRoot) validate() ! {
	if r.key_id == '' || r.public_key.len == 0 || r.allowed_builders.len == 0
		|| r.allowed_repos.len == 0 || r.allowed_predicates.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid trusted root')
	}
	if !primitives.is_signature_algorithm(r.algorithm) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'trusted root algorithm is not an approved signature algorithm')
	}
	for b in r.allowed_builders {
		if b == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty allowed builder in root')
		}
	}
	for repo in r.allowed_repos {
		if repo == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty allowed repo in root')
		}
	}
	for pk in r.allowed_predicates {
		if pk == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset predicate in root')
		}
		if is_sbom_predicate(pk) {
			return errors.new_literal(err_sbom_not_provenance, .invalid_input, 'sbom predicate cannot be used as provenance authority')
		}
	}
}

// TrustPolicy declares unique per-key bound TrustedRoots, freshness window, and clock.
pub struct TrustPolicy {
pub:
	roots       []TrustedRoot
	max_age_sec i64
	clock       observe.ClockRef
}

// validate enforces non-empty unique roots, positive max_age_sec, and valid clock.
pub fn (p TrustPolicy) validate() ! {
	if p.roots.len == 0 || p.max_age_sec <= 0 || !p.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid provenance trust policy')
	}
	for i := 0; i < p.roots.len; i++ {
		p.roots[i].validate()!
		for j := i + 1; j < p.roots.len; j++ {
			if p.roots[i].key_id == p.roots[j].key_id {
				return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate trusted root key_id')
			}
		}
	}
}

// ProvenanceEvidence records the verified or rejected provenance evaluation outcome.
// Call require_trusted()! for fail-closed enforcement. Single owner; call destroy() under -gc none.
pub struct ProvenanceEvidence {
pub:
	subject_digest        inspect.Digest
	verdict               VerifyVerdict
	verified_key_id       string
	verified_builder_id   string
	predicate_kind        PredicateKind
	digest_matched        bool
	signature_verified    bool
	is_drift_release_gate bool
mut:
	initialized bool
}

// is_trusted reports true strictly when verdict == .verified && digest_matched && signature_verified.
pub fn (e &ProvenanceEvidence) is_trusted() bool {
	return e.initialized && e.verdict == .verified && e.digest_matched && e.signature_verified
}

// require_trusted succeeds iff e.is_trusted(), otherwise returns the exact rejection error code (fail closed).
pub fn (e &ProvenanceEvidence) require_trusted() ! {
	if !e.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provenance evidence')
	}
	if e.is_trusted() {
		return
	}
	return match e.verdict {
		.rejected_digest_mismatch {
			errors.new_literal(err_digest_mismatch, .conflict, 'subject digest mismatch')
		}
		.rejected_untrusted_root {
			errors.new_literal(err_untrusted_root, .conflict, 'untrusted provenance root')
		}
		.rejected_untrusted_builder {
			errors.new_literal(err_untrusted_builder, .conflict, 'untrusted builder for root')
		}
		.rejected_untrusted_repo {
			errors.new_literal(err_untrusted_repo, .conflict, 'untrusted source repository for root')
		}
		.rejected_signature_invalid {
			errors.new_literal(err_signature_invalid, .corrupt, 'invalid provenance signature')
		}
		.rejected_expired {
			errors.new_literal(err_expired, .timeout, 'expired provenance attestation')
		}
		.rejected_predicate_kind {
			errors.new_literal(err_sbom_not_provenance, .invalid_input, 'disallowed provenance predicate')
		}
		else {
			errors.new_literal(err_invalid_input, .invalid_input, 'unverified provenance evidence')
		}
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut e ProvenanceEvidence) destroy() {
	if !e.initialized {
		return
	}
	e.initialized = false
	if e.verified_key_id.len > 0 {
		unsafe { e.verified_key_id.free() }
	}
	if e.verified_builder_id.len > 0 {
		unsafe { e.verified_builder_id.free() }
	}
	e = ProvenanceEvidence{}
}

// verify_provenance evaluates expected_subject, att, and sig against policy and self-tested sig_provider.
pub fn verify_provenance(expected_subject inspect.Digest, att ProvenanceAttestation, sig SignatureEnvelope, policy TrustPolicy, sig_provider primitives.SignatureProvider) !ProvenanceEvidence {
	if !expected_subject.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized expected subject digest')
	}
	att.validate()!
	sig.validate()!
	policy.validate()!
	if !sig_provider.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify_manifest_provenance verifies provenance for an inspect.artifacts.Manifest's artifact digest.
pub fn verify_manifest_provenance(manifest &artifacts.Manifest, att ProvenanceAttestation, sig SignatureEnvelope, policy TrustPolicy, sig_provider primitives.SignatureProvider) !ProvenanceEvidence {
	if !manifest.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized artifacts manifest')
	}
	return verify_provenance(manifest.artifact_digest(), att, sig, policy, sig_provider)
}
