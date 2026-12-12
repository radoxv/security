module provenance

import base.clock
import base.errors
import inspect
import observe
import security.primitives
import time

fn law_prov_selftest(_ voidptr) ! {
	return
}

fn law_prov_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn sign_law_hmac(key []u8, msg []u8) ![]u8 {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(key, msg, mut mac)!
	ok = true
	return mac
}

fn law_prov_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'law-ed25519'
		algorithm:    .ed25519
		verify_fn:    law_prov_verify
		self_test_fn: law_prov_selftest
	})
}

fn test_law_digest_not_authority_across_faults() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000500), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := law_prov_provider()!

	mut data := []u8{len: 8, cap: 8, init: u8(0x41)}
	unsafe { data.flags.set(.noslices) }
	defer {
		unsafe { data.free() }
	}
	subj := inspect.sha256_bytes(data)

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x55)}
	unsafe { pub_key.flags.set(.noslices) }
	defer {
		unsafe { pub_key.free() }
	}

	builders := ['https://ci.radoxv.dev/b1']
	repos := ['https://github.com/radoxv/security']
	mut preds := []PredicateKind{cap: 1}
	unsafe { preds.flags.set(.noslices) }
	preds << .slsa_provenance_v1
	mut roots := []TrustedRoot{cap: 1}
	unsafe { roots.flags.set(.noslices) }
	roots << TrustedRoot{
		key_id:             'rk-1'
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
		max_age_sec: 1000
		clock:       clk_ref
	}

	valid_att := ProvenanceAttestation{
		subject_name:    'artifact'
		subject_digest:  subj
		predicate_kind:  .slsa_provenance_v1
		builder_id:      'https://ci.radoxv.dev/b1'
		source_repo:     'https://github.com/radoxv/security'
		source_commit:   'deadbeef'
		issued_at_unix:  1700000000
		expires_at_unix: 1700002000
	}
	mut p1 := valid_att.canonical_payload()!
	mut p2 := valid_att.canonical_payload()!
	defer {
		unsafe {
			p1.free()
			p2.free()
		}
	}
	assert p1 == p2

	mut valid_sig := sign_law_hmac(pub_key, p1)!
	defer {
		unsafe { valid_sig.free() }
	}

	// Fault 1: bad signature
	mut flipped_sig := []u8{len: valid_sig.len, cap: valid_sig.len}
	unsafe { flipped_sig.flags.set(.noslices) }
	for i := 0; i < valid_sig.len; i++ {
		flipped_sig[i] = valid_sig[i]
	}
	flipped_sig[0] ^= u8(0xff)
	defer {
		unsafe { flipped_sig.free() }
	}

	mut ev1 := verify_provenance(subj, valid_att, SignatureEnvelope{
		key_id:    'rk-1'
		algorithm: .ed25519
		signature: flipped_sig
	}, policy, prov)!
	defer {
		ev1.destroy()
	}
	assert !ev1.is_trusted() && ev1.digest_matched

	// Fault 2: untrusted root
	mut ev2 := verify_provenance(subj, valid_att, SignatureEnvelope{
		key_id:    'rk-unknown'
		algorithm: .ed25519
		signature: valid_sig
	}, policy, prov)!
	defer {
		ev2.destroy()
	}
	assert !ev2.is_trusted() && ev2.verdict == .rejected_untrusted_root

	// Fault 3: untrusted builder
	att_bad_b := ProvenanceAttestation{
		...valid_att
		builder_id: 'https://evil.example/b'
	}
	mut pb := att_bad_b.canonical_payload()!
	mut sb := sign_law_hmac(pub_key, pb)!
	defer {
		unsafe {
			pb.free()
			sb.free()
		}
	}
	mut ev3 := verify_provenance(subj, att_bad_b, SignatureEnvelope{
		key_id:    'rk-1'
		algorithm: .ed25519
		signature: sb
	}, policy, prov)!
	defer {
		ev3.destroy()
	}
	assert !ev3.is_trusted() && ev3.verdict == .rejected_untrusted_builder

	// Fault 4: expired
	att_exp := ProvenanceAttestation{
		...valid_att
		issued_at_unix:  1699990000
		expires_at_unix: 1699999000
	}
	mut pe := att_exp.canonical_payload()!
	mut se := sign_law_hmac(pub_key, pe)!
	defer {
		unsafe {
			pe.free()
			se.free()
		}
	}
	mut ev4 := verify_provenance(subj, att_exp, SignatureEnvelope{
		key_id:    'rk-1'
		algorithm: .ed25519
		signature: se
	}, policy, prov)!
	defer {
		ev4.destroy()
	}
	assert !ev4.is_trusted() && ev4.verdict == .rejected_expired

	if _ := ev4.require_trusted() {
		assert false
	} else {
		errors.destroy_error(err)
	}
}
