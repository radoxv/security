module security

import base.clock
import base.errors
import observe
import sync
import time

fn make_test_redactor() !observe.Redactor {
	sens_keys := ['token', 'secret', 'password']
	sens_vals := ['token=', 'secret=']
	defer {
		unsafe {
			(&array(&sens_keys)).free()
			(&array(&sens_vals)).free()
		}
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sens_keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sens_vals
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})
}

fn test_principal_and_resource_and_action_validation() ! {
	roles := ['reader', 'auditor']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	mut p := new_owned_principal('alice', 'idp.example', 'tenant-a', roles)!
	defer {
		p.destroy()
		p.destroy()
	}
	p.validate()!
	assert p.subject == 'alice'
	assert p.roles.len == 2

	bad_p := Principal{
		subject:   ''
		issuer:    'idp'
		tenant_id: 't1'
	}
	if _ := bad_p.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	r_ok := ResourceRef{
		kind:      'doc'
		tenant_id: 'tenant-a'
		path:      '/data/items/1'
	}
	r_ok.validate()!

	r_bad := ResourceRef{
		kind:      'doc'
		tenant_id: 'tenant-a'
		path:      '/data/../secret'
	}
	if _ := r_bad.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	assert is_canonical_path('/')
	assert is_canonical_path('/data')
	assert !is_canonical_path('')
	assert !is_canonical_path('data')
	assert !is_canonical_path('/data/')
	assert !is_canonical_path('/data//a')
	assert !is_canonical_path('/data/./a')
	assert !is_canonical_path('/data/../a')
	assert !is_canonical_path('/data\\a')

	assert path_contains('/', '/x')
	assert path_contains('/data', '/data')
	assert path_contains('/data', '/data/x')
	assert !path_contains('/data', '/data2')
	assert !path_contains('/data/x', '/data')

	a_ok := Action{
		verb: 'doc.read:v1-beta_2'
	}
	a_ok.validate()!
	a_bad := Action{
		verb: 'Read'
	}
	if _ := a_bad.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_capability_id_roundtrip_and_atomicity() ! {
	id := capability_id_from_u64(0x0123456789abcdef, 0x0011223344556677)!
	assert id.is_valid()
	h := id.hex()!
	defer {
		unsafe { h.free() }
	}
	assert h == '0123456789abcdef0011223344556677'
	id2 := parse_capability_id(h)!
	assert id.equal(id2)

	// Zero rejected
	if _ := capability_id_from_u64(0, 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := parse_capability_id('00000000000000000000000000000000') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	// Uppercase / wrong length rejected
	if _ := parse_capability_id('0123456789ABCDEF0011223344556677') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := parse_capability_id('0123') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// Undersized dst atomic
	mut dst := []u8{len: 31, init: u8(0x5a)}
	defer {
		unsafe { dst.free() }
	}
	if _ := id.format_hex_into(mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in dst {
		assert b == u8(0x5a)
	}

	// Zero CapabilityId fails closed
	zero_id := CapabilityId{}
	assert !zero_id.is_valid()
	if _ := zero_id.hex() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_decision_zero_value_fails_closed() {
	mut d := Decision{}
	assert !d.is_allowed()
	d.destroy()
	d.destroy()
	d_deny := Decision{
		effect: .deny
		reason: .explicit_deny
	}
	assert !d_deny.is_allowed()
	d_allow := Decision{
		effect: .allow
		reason: .explicit_allow
	}
	assert d_allow.is_allowed()
}

fn test_audit_log_append_redact_verify_tamper_and_limits() ! {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	mut log_ptr := unsafe { &AuditLog(malloc(sizeof(AuditLog))) }
	defer {
		unsafe { free(log_ptr) }
	}
	unsafe {
		*log_ptr = new_audit_log(AuditConfig{
			max_entries:          2
			max_identifier_bytes: 32
			max_detail_bytes:     64
			redactor:             red_ref
			clock:                clk_ref
		})!
	}
	defer {
		log_ptr.destroy()
		log_ptr.destroy()
	}
	assert log_ptr.is_valid()
	assert log_ptr.len() == 0
	genesis := log_ptr.head_digest()
	assert genesis.is_valid()

	// Unset severity rejected atomically
	if _ := log_ptr.append(AuditEventInput{
		severity:      .unset
		category:      'auth'
		actor_subject: 'alice'
		tenant_id:     't1'
		action:        'read'
		resource:      '/doc/1'
		outcome:       .allow
		detail:        'ok'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert log_ptr.len() == 0

	// Oversized identifier rejected atomically
	if _ := log_ptr.append(AuditEventInput{
		severity:      .info
		category:      'auth'
		actor_subject: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
		tenant_id:     't1'
		action:        'read'
		resource:      '/doc/1'
		outcome:       .allow
		detail:        'ok'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert log_ptr.len() == 0

	// Oversized non-sensitive detail rejected atomically
	if _ := log_ptr.append(AuditEventInput{
		severity:      .info
		category:      'auth'
		actor_subject: 'alice'
		tenant_id:     't1'
		action:        'read'
		resource:      '/doc/1'
		outcome:       .allow
		detail:        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert log_ptr.len() == 0

	// Valid append 1 (redacted)
	s1 := log_ptr.append(AuditEventInput{
		severity:      .notice
		category:      'auth'
		actor_subject: 'alice'
		tenant_id:     't1'
		action:        'login'
		resource:      '/session'
		outcome:       .allow
		detail:        'token=super-secret-value'
	})!
	assert s1 == 1
	assert log_ptr.len() == 1
	mc.advance(time.second)!

	// Valid append 2 (clean)
	s2 := log_ptr.append(AuditEventInput{
		severity:      .info
		category:      'auth'
		actor_subject: 'bob'
		tenant_id:     't1'
		action:        'read'
		resource:      '/doc/1'
		outcome:       .deny
		detail:        'denied'
	})!
	assert s2 == 2
	assert log_ptr.len() == 2

	// Capacity exceeded atomic
	if _ := log_ptr.append(AuditEventInput{
		severity:      .info
		category:      'auth'
		actor_subject: 'carol'
		tenant_id:     't1'
		action:        'read'
		resource:      '/doc/2'
		outcome:       .allow
		detail:        'ok'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert log_ptr.len() == 2

	log_ptr.verify_chain()!

	mut e0 := log_ptr.entry_at(0)!
	defer {
		e0.destroy()
	}
	assert e0.detail_redacted
	assert e0.detail == '[REDACTED]'
	assert e0.prev_digest.equal(genesis)

	mut e1 := log_ptr.entry_at(1)!
	defer {
		e1.destroy()
	}
	assert !e1.detail_redacted
	assert e1.detail == 'denied'
	assert e1.prev_digest.equal(e0.entry_digest)
	assert log_ptr.head_digest().equal(e1.entry_digest)

	// Out of bounds
	if _ := log_ptr.entry_at(2) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	// Tamper detection on verify_entries
	mut tampered := []AuditEntry{cap: 2}
	unsafe { tampered.flags.set(.noslices) }
	defer {
		unsafe { tampered.free() }
	}
	tampered << e0
	tampered << AuditEntry{
		seq:             e1.seq
		timestamp:       e1.timestamp
		severity:        e1.severity
		category:        e1.category
		actor_subject:   e1.actor_subject
		tenant_id:       e1.tenant_id
		action:          e1.action
		resource:        e1.resource
		outcome:         e1.outcome
		detail:          'tampered'
		detail_redacted: e1.detail_redacted
		prev_digest:     e1.prev_digest
		entry_digest:    e1.entry_digest
	}
	if _ := verify_entries(tampered) {
		assert false
	} else {
		assert errors.code_of(err) == err_audit_tampered
		errors.destroy_error(err)
	}

	// Destroyed log fails closed with err_closed
	log_ptr.destroy()
	assert !log_ptr.is_valid()
	if _ := log_ptr.verify_chain() {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

struct AuditWorkerCtx {
mut:
	log &AuditLog
	wg  &sync.WaitGroup
	ok  bool
}

fn audit_worker(ctx_raw voidptr) {
	mut ctx := unsafe { &AuditWorkerCtx(ctx_raw) }
	defer {
		ctx.wg.done()
	}
	for i := 0; i < 10; i++ {
		_ = ctx.log.append(AuditEventInput{
			severity:      .info
			category:      'conc'
			actor_subject: 'worker'
			tenant_id:     't1'
			action:        'ping'
			resource:      '/ping'
			outcome:       .allow
			detail:        'ok'
		}) or {
			errors.destroy_error(err)
			return
		}
	}
	ctx.ok = true
}

fn test_audit_log_concurrency() ! {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	mut log_ptr := unsafe { &AuditLog(malloc(sizeof(AuditLog))) }
	defer {
		unsafe { free(log_ptr) }
	}
	unsafe {
		*log_ptr = new_audit_log(AuditConfig{
			max_entries:          40
			max_identifier_bytes: 32
			max_detail_bytes:     64
			redactor:             red_ref
			clock:                clk_ref
		})!
	}
	defer {
		log_ptr.destroy()
	}

	mut wg := sync.new_waitgroup()
	defer {
		unsafe { free(wg) }
	}
	wg.add(4)
	mut ctxs := []AuditWorkerCtx{cap: 4}
	unsafe { ctxs.flags.set(.noslices) }
	for _ in 0 .. 4 {
		ctxs << AuditWorkerCtx{
			log: log_ptr
			wg:  wg
		}
	}
	defer {
		unsafe { ctxs.free() }
	}
	t1 := spawn audit_worker(unsafe { voidptr(&ctxs[0]) })
	t2 := spawn audit_worker(unsafe { voidptr(&ctxs[1]) })
	t3 := spawn audit_worker(unsafe { voidptr(&ctxs[2]) })
	t4 := spawn audit_worker(unsafe { voidptr(&ctxs[3]) })
	t1.wait()
	t2.wait()
	t3.wait()
	t4.wait()
	assert ctxs[0].ok && ctxs[1].ok && ctxs[2].ok && ctxs[3].ok
	assert log_ptr.len() == 40
	log_ptr.verify_chain()!
}
