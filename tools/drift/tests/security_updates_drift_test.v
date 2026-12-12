module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import inspect
import observe
import os
import security.primitives
import security.updates
import time
import x.json2

fn upd_drift_selftest(_ voidptr) ! {
	return
}

fn upd_drift_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_upd_drift_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'drift-upd-ed25519'
		algorithm:    .ed25519
		verify_fn:    upd_drift_verify
		self_test_fn: upd_drift_selftest
	})
}

fn sign_upd_pkg(pub_key []u8, pkg updates.ReleasePackage) ![]u8 {
	mut p := pkg.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	_ = primitives.hmac_sha256_into(pub_key, p, mut mac)!
	return mac
}

fn sign_upd_ticket(pub_key []u8, t updates.RollbackTicket) ![]u8 {
	mut p := t.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	_ = primitives.hmac_sha256_into(pub_key, p, mut mac)!
	return mac
}

fn run_updates_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut text_out := ''
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_drift_provider()!

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut art1 := []u8{len: 8, cap: 8, init: u8(0x01)}
	mut art2 := []u8{len: 8, cap: 8, init: u8(0x02)}
	mut art3 := []u8{len: 8, cap: 8, init: u8(0x03)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x0a)}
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

	base_cfg := updates.UpdaterConfig{
		updater_id:         'node-1'
		initial_version:    updates.SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig1
		version_policy:     updates.VersionPolicy{
			min_security_epoch: 1
			min_compatible:     updates.SemVer{1, 0, 0}
			rollback_mode:      .signed_rollback_ticket
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .memory_only
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  16384
		clock:              clk_ref
	}

	mut bctx_bg := bctx.background()
	pkg2_u := updates.ReleasePackage{
		version:         updates.SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_upd_pkg(pub_key, pkg2_u)!
	defer {
		unsafe { sig2.free() }
	}
	pkg2 := updates.ReleasePackage{
		...pkg2_u
		signature: sig2
	}

	match op {
		'upd_install_valid' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			int_out = i64(u.current_epoch())
			v := u.current_version()
			text_out = '${v.major}.${v.minor}.${v.patch}'
			bool_out = u.owns_secure_boot_anchor()
		}
		'upd_reject_anti_rollback' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			pkg_old_u := updates.ReleasePackage{
				version:         updates.SemVer{1, 2, 0}
				security_epoch:  1
				artifact_digest: dig3
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut so := sign_upd_pkg(pub_key, pkg_old_u)!
			defer {
				unsafe { so.free() }
			}
			if _ := u.install(mut bctx_bg, updates.ReleasePackage{
				...pkg_old_u
				signature: so
			}, art3)
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(u.current_epoch())
		}
		'upd_reject_expired' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			pkg_exp_u := updates.ReleasePackage{
				...pkg2_u
				expires_at_unix: 1700000050
			}
			mut se := sign_upd_pkg(pub_key, pkg_exp_u)!
			defer {
				unsafe { se.free() }
			}
			if _ := u.install(mut bctx_bg, updates.ReleasePackage{
				...pkg_exp_u
				signature: se
			}, art2)
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'upd_reject_digest_mismatch' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			if _ := u.install(mut bctx_bg, pkg2, art3) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'upd_reject_bad_sig' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			if _ := u.install(mut bctx_bg, pkg2_u, art2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'upd_authorized_rollback' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			t_u := updates.RollbackTicket{
				updater_id:      'node-1'
				ticket_id:       'tkt-1'
				from_version:    updates.SemVer{1, 1, 0}
				from_epoch:      2
				target_version:  updates.SemVer{1, 0, 0}
				target_epoch:    1
				target_digest:   dig1
				reason:          'revert'
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut ts := sign_upd_ticket(pub_key, t_u)!
			defer {
				unsafe { ts.free() }
			}
			u.rollback(mut bctx_bg, updates.RollbackTicket{
				...t_u
				signature: ts
			})!
			status = u.state().str()
			v := u.current_version()
			text_out = '${v.major}.${v.minor}.${v.patch}'
		}
		'upd_rollback_forbidden' {
			forbid_cfg := updates.UpdaterConfig{
				...base_cfg
				version_policy: updates.VersionPolicy{
					min_security_epoch: 1
					min_compatible:     updates.SemVer{1, 0, 0}
					rollback_mode:      .forbid_rollback
				}
			}
			mut u := updates.open_memory(forbid_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			t_u := updates.RollbackTicket{
				updater_id:      'node-1'
				ticket_id:       'tkt-1'
				from_version:    updates.SemVer{1, 1, 0}
				from_epoch:      2
				target_version:  updates.SemVer{1, 0, 0}
				target_epoch:    1
				target_digest:   dig1
				reason:          'revert'
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut ts := sign_upd_ticket(pub_key, t_u)!
			defer {
				unsafe { ts.free() }
			}
			if _ := u.rollback(mut bctx_bg, updates.RollbackTicket{
				...t_u
				signature: ts
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'upd_file_journal_recover' {
			tmp := os.temp_dir()
			fname := 'radoxv_sec_upd_drift_${os.getpid()}.jrn'
			jpath := '${tmp}${os.path_separator}${fname}'
			if os.exists(jpath) {
				os.rm(jpath) or { errors.destroy_error(err) }
			}
			defer {
				if os.exists(jpath) {
					os.rm(jpath) or { errors.destroy_error(err) }
				}
				unsafe {
					tmp.free()
					fname.free()
					jpath.free()
				}
			}
			fcfg := updates.UpdaterConfig{
				...base_cfg
				durability: .fsync_data
			}
			mut u1 := updates.open_file(jpath, fcfg)!
			u1.install(mut bctx_bg, pkg2, art2)!
			u1.destroy()

			mut u2 := updates.open_file(jpath, fcfg)!
			status = u2.state().str()
			int_out = i64(u2.current_epoch())
			bool_out = u2.owns_secure_boot_anchor()
			u2.destroy()
		}
		'upd_rollback_ticket_replay_rejected' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			t_u := updates.RollbackTicket{
				updater_id:      'node-1'
				ticket_id:       'tkt-1'
				from_version:    updates.SemVer{1, 1, 0}
				from_epoch:      2
				target_version:  updates.SemVer{1, 0, 0}
				target_epoch:    1
				target_digest:   dig1
				reason:          'revert'
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut ts := sign_upd_ticket(pub_key, t_u)!
			defer {
				unsafe { ts.free() }
			}
			tkt := updates.RollbackTicket{
				...t_u
				signature: ts
			}
			u.rollback(mut bctx_bg, tkt)!
			u.install(mut bctx_bg, pkg2, art2)!
			if _ := u.rollback(mut bctx_bg, tkt) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'upd_interrupted_stage_recovers' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			pkg1_u := updates.ReleasePackage{
				version:         updates.SemVer{1, 0, 0}
				security_epoch:  2
				artifact_digest: dig1
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut s1 := sign_upd_pkg(pub_key, pkg1_u)!
			defer {
				unsafe { s1.free() }
			}
			u.install(mut bctx_bg, updates.ReleasePackage{
				...pkg1_u
				signature: s1
			}, art1)!
			pkg3_u := updates.ReleasePackage{
				version:         updates.SemVer{1, 2, 0}
				security_epoch:  3
				artifact_digest: dig3
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut s3 := sign_upd_pkg(pub_key, pkg3_u)!
			defer {
				unsafe { s3.free() }
			}
			u.stage_only(mut bctx_bg, updates.ReleasePackage{
				...pkg3_u
				signature: s3
			}, art3)!
			rep := u.recover()!
			status = rep.recovered_state.str()
			text_out = '${rep.active_version.major}.${rep.active_version.minor}.${rep.active_version.patch}'
			bool_out = rep.fallback_triggered
		}
		'upd_lower_semver_same_epoch_rejected' {
			mut u := updates.open_memory(base_cfg)!
			defer {
				u.destroy()
			}
			u.install(mut bctx_bg, pkg2, art2)!
			pkg_low_u := updates.ReleasePackage{
				version:         updates.SemVer{1, 0, 5}
				security_epoch:  2
				artifact_digest: dig3
				expires_at_unix: 1700003600
				key_id:          'upd-k1'
				signature:       dummy_sig
			}
			mut sl := sign_upd_pkg(pub_key, pkg_low_u)!
			defer {
				unsafe { sl.free() }
			}
			if _ := u.install(mut bctx_bg, updates.ReleasePackage{
				...pkg_low_u
				signature: sl
			}, art3)
			{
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
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_updates_contract() ! {
	cases := [
		'signed-release-installs-and-advances-version-and-epoch',
		'rollback-epoch-install-rejected-atomic',
		'expired-release-rejected-atomic',
		'tampered-artifact-digest-rejected',
		'invalid-signature-rejected',
		'authorized-signed-rollback-restores-prior-slot',
		'rollback-forbidden-policy-rejects-ticket-atomic',
		'file-backed-journal-recovers-committed-state-after-reopen',
		'rollback-ticket-replay-rejected-after-consumption',
		'interrupted-staged-journal-recovers-to-last-committed-slot',
		'lower-semver-at-same-epoch-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-updates'
		test:     'tools.drift.tests.security_updates_drift_test#test_security_updates_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_updates_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
