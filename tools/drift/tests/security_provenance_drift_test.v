module main

import base.clock
import base.errors
import drift_v
import inspect
import observe
import security.primitives
import security.provenance
import time
import x.json2

fn prov_drift_selftest(_ voidptr) ! {
	return
}

fn prov_drift_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_prov_drift_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'drift-ed25519'
		algorithm:    .ed25519
		verify_fn:    prov_drift_verify
		self_test_fn: prov_drift_selftest
	})
}

fn sign_prov_att(pub_key []u8, att provenance.ProvenanceAttestation) ![]u8 {
	mut payload := att.canonical_payload()!
	defer {
		unsafe { payload.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	_ = primitives.hmac_sha256_into(pub_key, payload, mut mac)!
	return mac
}

fn run_provenance_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut bool_out := false
	mut bool_sec := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_prov_drift_provider()!

	mut data1 := []u8{len: 4, cap: 4, init: u8(0x12)}
	mut data2 := []u8{len: 4, cap: 4, init: u8(0x34)}
	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x77)}
	unsafe {
		data1.flags.set(.noslices)
		data2.flags.set(.noslices)
		pub_key.flags.set(.noslices)
	}
	defer {
		unsafe {
			data1.free()
			data2.free()
			pub_key.free()
		}
	}
	subj := inspect.sha256_bytes(data1)
	other_subj := inspect.sha256_bytes(data2)

	builders := ['https://ci.radoxv.dev/builder']
	repos := ['https://github.com/radoxv/security']
	mut preds := []provenance.PredicateKind{cap: 1}
	unsafe { preds.flags.set(.noslices) }
	preds << .slsa_provenance_v1
	mut roots := []provenance.TrustedRoot{cap: 1}
	unsafe { roots.flags.set(.noslices) }
	roots << provenance.TrustedRoot{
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
	policy := provenance.TrustPolicy{
		roots:       roots
		max_age_sec: 3600
		clock:       clk_ref
	}

	base_att := provenance.ProvenanceAttestation{
		subject_name:    'pkg-core'
		subject_digest:  subj
		predicate_kind:  .slsa_provenance_v1
		builder_id:      'https://ci.radoxv.dev/builder'
		source_repo:     'https://github.com/radoxv/security'
		source_commit:   'abc123'
		issued_at_unix:  1700000000
		expires_at_unix: 1700003600
	}

	match op {
		'prov_verify_valid' {
			mut sb := sign_prov_att(pub_key, base_att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(subj, base_att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
			bool_sec = ev.is_drift_release_gate
		}
		'prov_digest_match_bad_sig' {
			mut bad := []u8{len: 32, cap: 32, init: u8(0xaa)}
			unsafe { bad.flags.set(.noslices) }
			defer {
				unsafe { bad.free() }
			}
			mut ev := provenance.verify_provenance(subj, base_att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: bad
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
			bool_sec = ev.digest_matched
		}
		'prov_untrusted_root' {
			mut sb := sign_prov_att(pub_key, base_att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(subj, base_att, provenance.SignatureEnvelope{
				key_id:    'unknown-root'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
		}
		'prov_untrusted_builder' {
			att := provenance.ProvenanceAttestation{
				...base_att
				builder_id: 'https://evil.example/builder'
			}
			mut sb := sign_prov_att(pub_key, att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(subj, att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
		}
		'prov_expired' {
			att := provenance.ProvenanceAttestation{
				...base_att
				issued_at_unix:  1699990000
				expires_at_unix: 1699999000
			}
			mut sb := sign_prov_att(pub_key, att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(subj, att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
		}
		'prov_digest_mismatch' {
			mut sb := sign_prov_att(pub_key, base_att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(other_subj, base_att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			status = ev.verdict.str()
			bool_out = ev.is_trusted()
		}
		'prov_sbom_policy_rejected' {
			mut sbom_preds := []provenance.PredicateKind{cap: 1}
			unsafe { sbom_preds.flags.set(.noslices) }
			sbom_preds << .sbom_spdx
			defer {
				unsafe { sbom_preds.free() }
			}
			bad_root := provenance.TrustedRoot{
				key_id:             'root-k1'
				algorithm:          .ed25519
				public_key:         pub_key
				allowed_builders:   builders
				allowed_repos:      repos
				allowed_predicates: sbom_preds
			}
			if _ := bad_root.validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prov_require_trusted_bad_sig' {
			mut bad := []u8{len: 32, cap: 32, init: u8(0xaa)}
			unsafe { bad.flags.set(.noslices) }
			defer {
				unsafe { bad.free() }
			}
			mut ev := provenance.verify_provenance(subj, base_att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: bad
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			bool_out = ev.digest_matched
			if _ := ev.require_trusted() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'prov_untrusted_repo_for_root' {
			att := provenance.ProvenanceAttestation{
				...base_att
				source_repo: 'https://github.com/evil/repo'
			}
			mut sb := sign_prov_att(pub_key, att)!
			defer {
				unsafe { sb.free() }
			}
			mut ev := provenance.verify_provenance(subj, att, provenance.SignatureEnvelope{
				key_id:    'root-k1'
				algorithm: .ed25519
				signature: sb
			}, policy, prov)!
			defer {
				ev.destroy()
			}
			if _ := ev.require_trusted() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_provenance_contract() ! {
	cases := [
		'valid-signed-provenance-verifies-and-discloses-non-drift-gate',
		'matching-digest-with-invalid-signature-is-not-authority',
		'untrusted-root-rejected',
		'untrusted-builder-rejected',
		'expired-provenance-rejected',
		'digest-mismatch-rejected',
		'sbom-predicate-rejected-in-trust-policy',
		'require-trusted-fails-closed-on-bad-signature-despite-digest-match',
		'untrusted-source-repo-for-root-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-provenance'
		test:     'tools.drift.tests.security_provenance_drift_test#test_security_provenance_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_provenance_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
