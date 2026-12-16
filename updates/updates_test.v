module updates

import base.clock
import base.context as bctx
import base.errors
import inspect
import observe
import os
import security.primitives
import sync
import time

fn upd_test_selftest(_ voidptr) ! {
	return
}

fn upd_test_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_upd_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'test-upd-ed25519'
		algorithm:    .ed25519
		verify_fn:    upd_test_verify
		self_test_fn: upd_test_selftest
	})
}

fn sign_pkg(pub_key []u8, pkg ReleasePackage) ![]u8 {
	mut p := pkg.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(pub_key, p, mut mac)!
	ok = true
	return mac
}

fn sign_ticket(pub_key []u8, t RollbackTicket) ![]u8 {
	mut p := t.canonical_payload()!
	defer {
		unsafe { p.free() }
	}
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(pub_key, p, mut mac)!
	ok = true
	return mac
}

fn test_updates_install_rollback_and_replay_rejection() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_provider()!

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut art1 := []u8{len: 8, cap: 8, init: u8(0x01)}
	mut art2 := []u8{len: 8, cap: 8, init: u8(0x02)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x0a)}
	unsafe {
		pub_key.flags.set(.noslices)
		art1.flags.set(.noslices)
		art2.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			pub_key.free()
			art1.free()
			art2.free()
			dummy_sig.free()
		}
	}
	dig1 := inspect.sha256_bytes(art1)
	dig2 := inspect.sha256_bytes(art2)

	cfg := UpdaterConfig{
		updater_id:         'node-1'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig1
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .signed_rollback_ticket
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .memory_only
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  8192
		clock:              clk_ref
	}

	mut u := open_memory(cfg)!
	defer {
		u.destroy()
	}
	assert !u.owns_secure_boot_anchor()

	mut ctx := bctx.background()
	pkg_u := ReleasePackage{
		version:         SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_pkg(pub_key, pkg_u)!
	defer {
		unsafe { sig2.free() }
	}
	pkg := ReleasePackage{
		...pkg_u
		signature: sig2
	}
	u.install(mut ctx, pkg, art2)!
	assert u.current_version() == SemVer{1, 1, 0}
	assert u.current_epoch() == 2
	assert u.highest_epoch() == 2
	assert u.state() == .committed

	t_u := RollbackTicket{
		updater_id:      'node-1'
		ticket_id:       'tkt-1'
		from_version:    SemVer{1, 1, 0}
		from_epoch:      2
		target_version:  SemVer{1, 0, 0}
		target_epoch:    1
		target_digest:   dig1
		reason:          'regression'
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut t_sig := sign_ticket(pub_key, t_u)!
	defer {
		unsafe { t_sig.free() }
	}
	tkt := RollbackTicket{
		...t_u
		signature: t_sig
	}
	u.rollback(mut ctx, tkt)!
	assert u.state() == .rolled_back
	assert u.current_version() == SemVer{1, 0, 0}
	assert u.current_epoch() == 1
	assert u.highest_epoch() == 2

	// Reinstall 1.1.0 at epoch 2, then try replaying tkt-1 -> must fail
	u.install(mut ctx, pkg, art2)!
	if _ := u.rollback(mut ctx, tkt) {
		assert false
	} else {
		assert errors.code_of(err) == err_rollback_unauthorized
		errors.destroy_error(err)
	}
}

fn test_updates_file_journal_and_stage_recovery() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_provider()!

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut art1 := []u8{len: 8, cap: 8, init: u8(0x01)}
	mut art2 := []u8{len: 8, cap: 8, init: u8(0x02)}
	mut art3 := []u8{len: 8, cap: 8, init: u8(0x03)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x0b)}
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

	tmp := os.temp_dir()
	fname := 'radoxv_sec_upd_test_${os.getpid()}.jrn'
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

	cfg := UpdaterConfig{
		updater_id:         'node-file'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig1
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .fsync_data
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  16384
		clock:              clk_ref
	}

	mut ctx := bctx.background()
	pkg2_u := ReleasePackage{
		version:         SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_pkg(pub_key, pkg2_u)!
	defer {
		unsafe { sig2.free() }
	}
	pkg2 := ReleasePackage{
		...pkg2_u
		signature: sig2
	}

	pkg3_u := ReleasePackage{
		version:         SemVer{1, 2, 0}
		security_epoch:  3
		artifact_digest: dig3
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig3 := sign_pkg(pub_key, pkg3_u)!
	defer {
		unsafe { sig3.free() }
	}
	pkg3 := ReleasePackage{
		...pkg3_u
		signature: sig3
	}

	mut u1 := open_file(jpath, cfg)!
	u1.install(mut ctx, pkg2, art2)!
	u1.stage_only(mut ctx, pkg3, art3)!
	u1.destroy()

	mut u2 := open_file(jpath, cfg)!
	defer {
		u2.destroy()
	}
	rep := u2.recover()!
	assert rep.recovered_state == .committed
	assert rep.active_version == SemVer{1, 1, 0}
	assert rep.active_epoch == 2
	assert rep.highest_seen_epoch == 2
	assert rep.fallback_triggered
	// Verify uncommitted staged epoch 3 did NOT inflate live or recovered highest_seen_epoch.
	assert u2.highest_epoch() == 2
	u2.destroy()
}

fn test_rollback_ticket_replay_blocked_across_file_reopen() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_provider()!
	pub_key := [u8(0x11), 0x22, 0x33, 0x44]
	art1 := [u8(1), 2, 3]
	art2 := [u8(4), 5, 6]
	dummy_sig := [u8(1)]
	defer {
		unsafe {
			pub_key.free()
			art1.free()
			art2.free()
			dummy_sig.free()
		}
	}
	dig1 := inspect.sha256_bytes(art1)
	dig2 := inspect.sha256_bytes(art2)

	tmp := os.temp_dir()
	fname := 'radoxv_sec_upd_replay_${os.getpid()}.jrn'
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

	cfg := UpdaterConfig{
		updater_id:         'node-replay'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig1
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .signed_rollback_ticket
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .fsync_data
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  16384
		clock:              clk_ref
	}

	pkg2_u := ReleasePackage{
		version:         SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_pkg(pub_key, pkg2_u)!
	defer {
		unsafe { sig2.free() }
	}
	pkg2 := ReleasePackage{
		...pkg2_u
		signature: sig2
	}

	tkt_u := RollbackTicket{
		updater_id:      'node-replay'
		ticket_id:       'tkt-single-use-1'
		from_version:    SemVer{1, 1, 0}
		from_epoch:      2
		target_version:  SemVer{1, 0, 0}
		target_epoch:    1
		target_digest:   dig1
		reason:          'hotfix regression'
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut tsig := sign_ticket(pub_key, tkt_u)!
	defer {
		unsafe { tsig.free() }
	}
	tkt := RollbackTicket{
		...tkt_u
		signature: tsig
	}

	mut ctx := bctx.background()
	mut u1 := open_file(jpath, cfg)!
	u1.install(mut ctx, pkg2, art2)!
	u1.rollback(mut ctx, tkt)!
	assert u1.state() == .rolled_back
	assert u1.highest_epoch() == 2
	u1.destroy()

	// Reopen from disk, reinstall pkg2, and attempt to replay the already-consumed rollback ticket.
	mut u2 := open_file(jpath, cfg)!
	assert u2.highest_epoch() == 2
	u2.install(mut ctx, pkg2, art2)!
	if _ := u2.rollback(mut ctx, tkt) {
		u2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_rollback_unauthorized
		errors.destroy_error(err)
	}
	assert u2.current_version() == SemVer{1, 1, 0}
	u2.destroy()
}

struct UpdaterStopFlag {
mut:
	mtx      &sync.Mutex     = unsafe { nil }
	ready_wg &sync.WaitGroup = unsafe { nil }
	done     bool
}

struct UpdaterReaderArgs {
mut:
	upd   &Updater         = unsafe { nil }
	stop  &UpdaterStopFlag = unsafe { nil }
	reads int
	ok    bool
}

fn updater_reader_worker(args &UpdaterReaderArgs) {
	mut a := unsafe { args }
	mut marked_ready := false
	defer {
		if !marked_ready {
			a.stop.ready_wg.done()
		}
	}
	for {
		v := a.upd.current_version()
		e := a.upd.current_epoch()
		h := a.upd.highest_epoch()
		st := a.upd.state()
		if v.major == 0 || e == 0 || h < e || st == .unset {
			return
		}
		a.reads++
		if !marked_ready {
			marked_ready = true
			a.stop.ready_wg.done()
		}
		a.stop.mtx.lock()
		done := a.stop.done
		a.stop.mtx.unlock()
		if done {
			break
		}
	}
	a.ok = true
}

fn test_updater_concurrent_install_and_queries_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_provider()!

	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x22)}
	defer {
		unsafe { pub_key.free() }
	}
	art1 := [u8(1), 2, 3]
	art2 := [u8(4), 5, 6]
	art3 := [u8(7), 8, 9]
	defer {
		unsafe {
			art1.free()
			art2.free()
			art3.free()
		}
	}
	dig1 := inspect.sha256_bytes(art1)
	dig2 := inspect.sha256_bytes(art2)
	dig3 := inspect.sha256_bytes(art3)
	dummy_sig := []u8{len: 32, cap: 32, init: u8(0xaa)}
	defer {
		unsafe { dummy_sig.free() }
	}

	mut upd := &Updater{}
	upd_val := open_memory(UpdaterConfig{
		updater_id:         'node-tsan'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig1
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .memory_only
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  65536
		clock:              clk_ref
	}) or {
		unsafe { free(upd) }
		return err
	}
	unsafe {
		*upd = upd_val
	}
	defer {
		upd.destroy()
		unsafe { free(upd) }
	}

	pkg2_u := ReleasePackage{
		version:         SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_pkg(pub_key, pkg2_u)!
	defer {
		unsafe { sig2.free() }
	}
	pkg2 := ReleasePackage{
		...pkg2_u
		signature: sig2
	}

	pkg3_u := ReleasePackage{
		version:         SemVer{1, 2, 0}
		security_epoch:  3
		artifact_digest: dig3
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig3 := sign_pkg(pub_key, pkg3_u)!
	defer {
		unsafe { sig3.free() }
	}
	pkg3 := ReleasePackage{
		...pkg3_u
		signature: sig3
	}

	mut smtx := &sync.Mutex{}
	smtx.init()
	mut ready_wg := sync.new_waitgroup()
	ready_wg.add(2)
	mut stop := &UpdaterStopFlag{
		mtx:      smtx
		ready_wg: ready_wg
	}
	mut r0 := &UpdaterReaderArgs{
		upd:  upd
		stop: stop
	}
	mut r1 := &UpdaterReaderArgs{
		upd:  upd
		stop: stop
	}
	defer {
		smtx.destroy()
		unsafe {
			free(ready_wg)
			free(smtx)
			free(stop)
			free(r0)
			free(r1)
		}
	}
	t0 := spawn updater_reader_worker(r0)
	t1 := spawn updater_reader_worker(r1)
	ready_wg.wait()

	mut ctx := bctx.background()
	mut inst2_ok := true
	upd.install(mut ctx, pkg2, art2) or {
		errors.destroy_error(err)
		inst2_ok = false
	}
	mut inst3_ok := true
	upd.install(mut ctx, pkg3, art3) or {
		errors.destroy_error(err)
		inst3_ok = false
	}
	mut rec_ok := true
	if _ := upd.recover() {
	} else {
		errors.destroy_error(err)
		rec_ok = false
	}

	smtx.lock()
	stop.done = true
	smtx.unlock()
	t0.wait()
	t1.wait()

	assert inst2_ok && inst3_ok && rec_ok
	assert r0.ok && r1.ok
	assert r0.reads > 0 && r1.reads > 0
	assert upd.current_version() == SemVer{1, 2, 0}
	assert upd.current_epoch() == 3
	assert upd.highest_epoch() == 3
	assert upd.state() == .committed
}

fn assert_decode_journal_fails(raw []u8) {
	if rec := decode_journal_record(raw) {
		if rec.ticket_id.len > 0 {
			unsafe { rec.ticket_id.free() }
		}
		assert false
	} else {
		assert errors.code_of(err) == err_journal_failed
		errors.destroy_error(err)
	}
}

fn test_decode_journal_record_tamper_and_overflow_rejection() ! {
	mut art := [u8(1), 2, 3, 4]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)

	// Large ticket_id u32 length field (0x7fffff90, which would overflow 32-bit 118 + tlen) fails cleanly.
	mut bad_tlen_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 1, 0}
		epoch:              2
		highest_seen_epoch: 2
		prev_version:       SemVer{1, 0, 0}
		prev_epoch:         1
		has_prev:           true
		digest:             dig
		prev_digest:        dig
	})
	defer {
		unsafe { bad_tlen_raw.free() }
	}
	bad_tlen_raw[114] = u8(0x7f)
	bad_tlen_raw[115] = u8(0xff)
	bad_tlen_raw[116] = u8(0xff)
	bad_tlen_raw[117] = u8(0x90)
	assert_decode_journal_fails(bad_tlen_raw)

	// Unknown tags (0 and 6) must be rejected.
	mut tag0_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(0)
		version:            SemVer{1, 1, 0}
		epoch:              2
		highest_seen_epoch: 2
		digest:             dig
	})
	mut tag6_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(6)
		version:            SemVer{1, 1, 0}
		epoch:              2
		highest_seen_epoch: 2
		digest:             dig
	})
	defer {
		unsafe {
			tag0_raw.free()
			tag6_raw.free()
		}
	}
	assert_decode_journal_fails(tag0_raw)
	assert_decode_journal_fails(tag6_raw)

	// Zero version, zero epoch, highest < epoch, invalid previous slots, and invalid rollback tickets must fail.
	mut zero_ver_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{0, 0, 0}
		epoch:              2
		highest_seen_epoch: 2
		digest:             dig
	})
	mut zero_epoch_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 1, 0}
		epoch:              0
		highest_seen_epoch: 2
		digest:             dig
	})
	mut bad_high_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 1, 0}
		epoch:              3
		highest_seen_epoch: 2
		digest:             dig
	})
	mut bad_prev_ver_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 1, 0}
		epoch:              2
		highest_seen_epoch: 2
		prev_version:       SemVer{0, 0, 0}
		prev_epoch:         1
		has_prev:           true
		digest:             dig
		prev_digest:        dig
	})
	mut bad_prev_ep_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 1, 0}
		epoch:              2
		highest_seen_epoch: 2
		prev_version:       SemVer{1, 0, 0}
		prev_epoch:         0
		has_prev:           true
		digest:             dig
		prev_digest:        dig
	})
	mut ticketless_rb_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(5)
		version:            SemVer{1, 0, 0}
		epoch:              1
		highest_seen_epoch: 2
		digest:             dig
		ticket_id:          ''
	})
	mut long_tid_bytes := []u8{len: 257, cap: 257, init: u8(`t`)}
	long_tid := long_tid_bytes.bytestr()
	mut long_rb_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(5)
		version:            SemVer{1, 0, 0}
		epoch:              1
		highest_seen_epoch: 2
		digest:             dig
		ticket_id:          long_tid
	})
	defer {
		unsafe {
			zero_ver_raw.free()
			zero_epoch_raw.free()
			bad_high_raw.free()
			bad_prev_ver_raw.free()
			bad_prev_ep_raw.free()
			ticketless_rb_raw.free()
			long_tid_bytes.free()
			long_tid.free()
			long_rb_raw.free()
		}
	}
	assert_decode_journal_fails(zero_ver_raw)
	assert_decode_journal_fails(zero_epoch_raw)
	assert_decode_journal_fails(bad_high_raw)
	assert_decode_journal_fails(bad_prev_ver_raw)
	assert_decode_journal_fails(bad_prev_ep_raw)
	assert_decode_journal_fails(ticketless_rb_raw)
	assert_decode_journal_fails(long_rb_raw)

	// Corrupt commit record violating monotonic epoch in journal fails recover() atomically.
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	prov := make_upd_provider()!
	mut pub_key := []u8{len: 32, cap: 32, init: u8(0x44)}
	mut art2 := []u8{len: 8, cap: 8, init: u8(0x02)}
	mut dummy_sig := []u8{len: 32, cap: 32, init: u8(0x0c)}
	unsafe {
		pub_key.flags.set(.noslices)
		art2.flags.set(.noslices)
		dummy_sig.flags.set(.noslices)
	}
	defer {
		unsafe {
			pub_key.free()
			art2.free()
			dummy_sig.free()
		}
	}
	dig2 := inspect.sha256_bytes(art2)
	mut u := open_memory(UpdaterConfig{
		updater_id:         'node-tamper'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .memory_only
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  8192
		clock:              clk_ref
	})!
	defer {
		u.destroy()
	}
	mut ctx := bctx.background()
	pkg2_u := ReleasePackage{
		version:         SemVer{1, 1, 0}
		security_epoch:  2
		artifact_digest: dig2
		expires_at_unix: 1700003600
		key_id:          'upd-k1'
		signature:       dummy_sig
	}
	mut sig2 := sign_pkg(pub_key, pkg2_u)!
	defer {
		unsafe { sig2.free() }
	}
	u.install(mut ctx, ReleasePackage{
		...pkg2_u
		signature: sig2
	}, art2)!
	mut regressed_raw := encode_journal_record(JournalSlotRecord{
		tag:                u8(4)
		version:            SemVer{1, 0, 0}
		epoch:              1
		highest_seen_epoch: 2
		digest:             dig
	})
	defer {
		unsafe { regressed_raw.free() }
	}
	_ = u.jrn.append(regressed_raw)!
	if _ := u.recover() {
		assert false
	} else {
		assert errors.code_of(err) == err_journal_failed
		errors.destroy_error(err)
	}
	// Live state remains untouched after failed recover().
	assert u.current_version() == SemVer{1, 1, 0}
	assert u.current_epoch() == 2
	assert u.highest_epoch() == 2
	assert u.state() == .committed

	// Valid historical journal reopened with a higher initial_epoch must replay cleanly
	// without tripping journal-internal anti-rollback corruption.
	tmp := os.temp_dir()
	fname := 'radoxv_sec_upd_reopen_bump_${os.getpid()}.jrn'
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
	mut u_disk := open_file(jpath, UpdaterConfig{
		updater_id:         'node-bump'
		initial_version:    SemVer{1, 0, 0}
		initial_epoch:      1
		initial_digest:     dig
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .fsync_data
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  8192
		clock:              clk_ref
	})!
	defer {
		u_disk.destroy()
	}
	u_disk.install(mut ctx, ReleasePackage{
		...pkg2_u
		signature: sig2
	}, art2)!
	u_disk.destroy()

	mut u_reopen := open_file(jpath, UpdaterConfig{
		updater_id:         'node-bump'
		initial_version:    SemVer{2, 0, 0}
		initial_epoch:      5
		initial_digest:     dig2
		version_policy:     VersionPolicy{
			min_security_epoch: 1
			min_compatible:     SemVer{1, 0, 0}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_key
		trusted_key_id:     'upd-k1'
		sig_provider:       prov
		durability:         .fsync_data
		checksum:           .crc32c
		recovery:           .strict_fail
		max_journal_bytes:  8192
		clock:              clk_ref
	})!
	defer {
		u_reopen.destroy()
	}
	assert u_reopen.current_version() == SemVer{1, 1, 0}
	assert u_reopen.current_epoch() == 2
	assert u_reopen.highest_epoch() == 5
	assert u_reopen.state() == .committed
}
