module updates

import base.clock
import base.context as bctx
import base.errors
import inspect
import observe
import security.primitives
import time

fn law_upd_selftest(_ voidptr) ! {
	return
}

fn law_upd_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn sign_law_upd_hmac(key []u8, msg []u8) ![]u8 {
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

fn make_law_upd_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'law-upd-ed25519'
		algorithm:    .ed25519
		verify_fn:    law_upd_verify
		self_test_fn: law_upd_selftest
	})
}

fn test_law_anti_rollback_and_recovery_idempotence() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_law_upd_provider()!

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x33)}
	mut art1 := []u8{len: 8, cap: 8, init: u8(0x10)}
	mut art2 := []u8{len: 8, cap: 8, init: u8(0x20)}
	mut art3 := []u8{len: 8, cap: 8, init: u8(0x30)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x01)}
	unsafe {
		pub_key.flags.set(.noslices)
		art1.flags.set(.noslices)
		art2.flags.set(.noslices)
		art3.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			pub_key.free()
			art1.free()
			art2.free()
			art3.free()
			dummy_sig.free()
		}
	}
	dig1 := inspect.sha256_bytes(art1)
	dig2 := inspect.sha256_bytes(art2)
	dig3 := inspect.sha256_bytes(art3)

	cfg := UpdaterConfig{
		updater_id:         'law-upd'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      2
		initial_digest:     dig1
		version_policy:     VersionPolicy{
			min_security_epoch: 2
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'k1'
		sig_provider:       prov
		durability:         .memory_only
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  16384
		clock:              clk_ref
	}

	mut u := open_memory(cfg)!
	defer {
		u.destroy()
	}
	mut ctx := bctx.background()

	pkg2_u := ReleasePackage{
		version:         SemVer{2, 0, 0}
		security_epoch:  3
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'k1'
		signature:       dummy_sig
	}
	mut p2 := pkg2_u.canonical_payload()!
	mut s2 := sign_law_upd_hmac(pub_key, p2)!
	defer {
		unsafe {
			p2.free()
			s2.free()
		}
	}
	u.install(mut ctx, ReleasePackage{
		...pkg2_u
		signature: s2
	}, art2)!

	// Any lower epoch must fail atomically with err_rollback_rejected
	pkg_old_u := ReleasePackage{
		version:         SemVer{2, 1, 0}
		security_epoch:  2
		artifact_digest: dig3
		expires_at_unix: 1700003600
		key_id:          'k1'
		signature:       dummy_sig
	}
	mut po := pkg_old_u.canonical_payload()!
	mut so := sign_law_upd_hmac(pub_key, po)!
	defer {
		unsafe {
			po.free()
			so.free()
		}
	}
	if _ := u.install(mut ctx, ReleasePackage{
		...pkg_old_u
		signature: so
	}, art3)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_rollback_rejected
		errors.destroy_error(err)
	}
	assert u.current_epoch() == 3
	assert u.current_version() == SemVer{2, 0, 0}

	// Stage incomplete update and verify recover() is idempotent
	pkg3_u := ReleasePackage{
		version:         SemVer{2, 1, 0}
		security_epoch:  4
		artifact_digest: dig3
		expires_at_unix: 1700003600
		key_id:          'k1'
		signature:       dummy_sig
	}
	mut p3 := pkg3_u.canonical_payload()!
	mut s3 := sign_law_upd_hmac(pub_key, p3)!
	defer {
		unsafe {
			p3.free()
			s3.free()
		}
	}
	u.stage_only(mut ctx, ReleasePackage{
		...pkg3_u
		signature: s3
	}, art3)!

	r1 := u.recover()!
	r2 := u.recover()!
	assert r1.recovered_state == .committed && r2.recovered_state == .committed
	assert r1.active_version == r2.active_version
	assert r1.active_epoch == r2.active_epoch
	assert r1.fallback_triggered && r2.fallback_triggered
}
