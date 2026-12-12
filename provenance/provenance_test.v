module provenance

import base.clock
import base.errors
import inspect
import inspect.artifacts
import observe
import security.primitives
import time

fn prov_test_selftest(_ voidptr) ! {
	return
}

fn prov_test_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_prov_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'test-ed25519'
		algorithm:    .ed25519
		verify_fn:    prov_test_verify
		self_test_fn: prov_test_selftest
	})
}

fn sign_att(pub_key []u8, att ProvenanceAttestation) ![]u8 {
	mut payload := att.canonical_payload()!
	defer {
		unsafe { payload.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(pub_key, payload, mut mac)!
	ok = true
	return mac
}

fn test_provenance_valid_and_manifest() ! {
	assert !digest_match_is_authority()
	assert !is_drift_release_gate()
	assert is_sbom_predicate(.sbom_spdx)
	assert is_sbom_predicate(.sbom_cyclonedx)
	assert !is_sbom_predicate(.slsa_provenance_v1)

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_prov_provider()!

	mut data := []u8{len: 4, cap: 4}
	unsafe { data.flags.set(.noslices) }
	data[0] = u8(1)
	data[1] = u8(2)
	data[2] = u8(3)
	data[3] = u8(4)
	defer {
		unsafe { data.free() }
	}
	subj := inspect.sha256_bytes(data)

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x11)}
	unsafe { pub_key.flags.set(.noslices) }
	defer {
		unsafe { pub_key.free() }
	}

	att := ProvenanceAttestation{
		subject_name:    'pkg-core'
		subject_digest:  subj
		predicate_kind:  .slsa_provenance_v1
		builder_id:      'https://ci.radoxv.dev/builder'
		source_repo:     'https://github.com/radoxv/security'
		source_commit:   'abc123def456'
		issued_at_unix:  1700000000
		expires_at_unix: 1700003600
	}
	mut sig_bytes := sign_att(pub_key, att)!
	defer {
		unsafe { sig_bytes.free() }
	}
	sig := SignatureEnvelope{
		key_id:    'root-k1'
		algorithm: .ed25519
		signature: sig_bytes
	}

	builders := ['https://ci.radoxv.dev/builder']
	repos := ['https://github.com/radoxv/security']
	mut preds := []PredicateKind{cap: 1}
	unsafe { preds.flags.set(.noslices) }
	preds << .slsa_provenance_v1
	mut roots := []TrustedRoot{cap: 1}
	unsafe { roots.flags.set(.noslices) }
	roots << TrustedRoot{
		key_id:             'root-k1'
		algorithm:          .ed25519
		public_key:         pub_key
		allowed_builders:   builders
		allowed_repos:      repos
		allowed_predicates: preds
	}
	defer {
		unsafe {
			(&array(&builders)).free()
			(&array(&repos)).free()
			preds.free()
			roots.free()
		}
	}

	policy := TrustPolicy{
		roots:       roots
		max_age_sec: 3600
		clock:       clk_ref
	}

	mut ev := verify_provenance(subj, att, sig, policy, prov)!
	defer {
		ev.destroy()
	}
	assert ev.is_trusted()
	assert ev.verdict == .verified
	assert ev.digest_matched
	assert ev.signature_verified
	assert !ev.is_drift_release_gate
	ev.require_trusted()!

	uninit_man := artifacts.Manifest{}
	if _ := verify_manifest_provenance(&uninit_man, att, sig, policy, prov) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_provenance_rejections_and_sbom() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_prov_provider()!

	mut d1 := []u8{len: 3, cap: 3, init: u8(0x2a)}
	mut d2 := []u8{len: 3, cap: 3, init: u8(0x3b)}
	unsafe {
		d1.flags.set(.noslices)
		d2.flags.set(.noslices)
	}
	defer {
		unsafe {
			d1.free()
			d2.free()
		}
	}
	subj := inspect.sha256_bytes(d1)
	other_subj := inspect.sha256_bytes(d2)

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x22)}
	unsafe { pub_key.flags.set(.noslices) }
	defer {
		unsafe { pub_key.free() }
	}

	builders := ['https://ci.radoxv.dev/builder']
	repos := ['https://github.com/radoxv/security']
	mut preds := []PredicateKind{cap: 1}
	unsafe { preds.flags.set(.noslices) }
	preds << .slsa_provenance_v1
	mut roots := []TrustedRoot{cap: 1}
	unsafe { roots.flags.set(.noslices) }
	roots << TrustedRoot{
		key_id:             'root-k1'
		algorithm:          .ed25519
		public_key:         pub_key
		allowed_builders:   builders
		allowed_repos:      repos
		allowed_predicates: preds
	}
	defer {
		unsafe {
			(&array(&builders)).free()
			(&array(&repos)).free()
			preds.free()
			roots.free()
		}
	}
	policy := TrustPolicy{
		roots:       roots
		max_age_sec: 3600
		clock:       clk_ref
	}

	att := ProvenanceAttestation{
		subject_name:    'pkg-core'
		subject_digest:  subj
		predicate_kind:  .slsa_provenance_v1
		builder_id:      'https://ci.radoxv.dev/builder'
		source_repo:     'https://github.com/radoxv/security'
		source_commit:   'abc123'
		issued_at_unix:  1700000000
		expires_at_unix: 1700003600
	}
	mut bad_sig := []u8{len: 32, cap: 32, init: u8(0x99)}
	unsafe { bad_sig.flags.set(.noslices) }
	defer {
		unsafe { bad_sig.free() }
	}
	sig_bad := SignatureEnvelope{
		key_id:    'root-k1'
		algorithm: .ed25519
		signature: bad_sig
	}
	mut ev_bad := verify_provenance(subj, att, sig_bad, policy, prov)!
	defer {
		ev_bad.destroy()
	}
	assert !ev_bad.is_trusted()
	assert ev_bad.digest_matched
	assert !ev_bad.signature_verified
	assert ev_bad.verdict == .rejected_signature_invalid
	if _ := ev_bad.require_trusted() {
		assert false
	} else {
		assert errors.code_of(err) == err_signature_invalid
		errors.destroy_error(err)
	}

	mut ev_dm := verify_provenance(other_subj, att, sig_bad, policy, prov)!
	defer {
		ev_dm.destroy()
	}
	assert ev_dm.verdict == .rejected_digest_mismatch
	assert !ev_dm.digest_matched

	sbom_att := ProvenanceAttestation{
		...att
		predicate_kind: .sbom_spdx
	}
	mut ev_sbom := verify_provenance(subj, sbom_att, sig_bad, policy, prov)!
	defer {
		ev_sbom.destroy()
	}
	assert ev_sbom.verdict == .rejected_predicate_kind
	assert !ev_sbom.is_trusted()

	mut sbom_preds := []PredicateKind{cap: 1}
	unsafe { sbom_preds.flags.set(.noslices) }
	sbom_preds << .sbom_cyclonedx
	defer {
		unsafe { sbom_preds.free() }
	}
	bad_root := TrustedRoot{
		key_id:             'root-k1'
		algorithm:          .ed25519
		public_key:         pub_key
		allowed_builders:   builders
		allowed_repos:      repos
		allowed_predicates: sbom_preds
	}
	if _ := bad_root.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_sbom_not_provenance
		errors.destroy_error(err)
	}
}
