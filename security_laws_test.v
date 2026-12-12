module security

import base.clock
import base.errors
import inspect
import observe
import time

// Independent SHA-256 chain oracle for security_laws_test.v.
fn oracle_be_u32(mut dst []u8, pos int, v u32) {
	dst[pos] = u8(v >> 24)
	dst[pos + 1] = u8(v >> 16)
	dst[pos + 2] = u8(v >> 8)
	dst[pos + 3] = u8(v)
}

fn oracle_be_u64(mut dst []u8, pos int, v u64) {
	dst[pos] = u8(v >> 56)
	dst[pos + 1] = u8(v >> 48)
	dst[pos + 2] = u8(v >> 40)
	dst[pos + 3] = u8(v >> 32)
	dst[pos + 4] = u8(v >> 24)
	dst[pos + 5] = u8(v >> 16)
	dst[pos + 6] = u8(v >> 8)
	dst[pos + 7] = u8(v)
}

fn oracle_audit_digest(e AuditEntry, prev inspect.Digest) inspect.Digest {
	dom := 'security.audit.v1'
	n := dom.len + 32 + 8 + 8 + 4 + 4 + 1 + 1 + 24 + e.category.len + e.actor_subject.len +
		e.tenant_id.len + e.action.len + e.resource.len + e.detail.len
	mut b := []u8{len: n, cap: n}
	defer {
		unsafe { b.free() }
	}
	mut p := 0
	for i := 0; i < dom.len; i++ {
		b[p + i] = dom[i]
	}
	p += dom.len
	pb := prev.bytes()
	for i := 0; i < 32; i++ {
		b[p + i] = pb[i]
	}
	p += 32
	oracle_be_u64(mut b, p, e.seq)
	p += 8
	oracle_be_u64(mut b, p, u64(e.timestamp.unix_seconds()))
	p += 8
	oracle_be_u32(mut b, p, u32(i32(e.timestamp.nanoseconds())))
	p += 4
	oracle_be_u32(mut b, p, u32(i32(e.timestamp.offset_minutes())))
	p += 4
	b[p] = u8(e.severity)
	p++
	b[p] = u8(e.outcome)
	p++
	fields := [e.category, e.actor_subject, e.tenant_id, e.action, e.resource, e.detail]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	for f in fields {
		oracle_be_u32(mut b, p, u32(f.len))
		p += 4
		for i := 0; i < f.len; i++ {
			b[p + i] = f[i]
		}
		p += f.len
	}
	return inspect.sha256_bytes(b)
}

fn law_make_redactor() !observe.Redactor {
	sk := ['secret_key', 'bearer']
	sv := ['secret_key=', 'bearer ']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[MASKED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})
}

// Law 1: CapabilityId round-trip and undersized buffer non-mutation across pinned PRNG seeds.
fn test_law_capability_id_roundtrip_pinned_seeds() ! {
	mut rng := u64(0x9e3779b97f4a7c15)
	for _ in 0 .. 64 {
		rng = rng * 6364136223846793005 + 1442695040888963407
		hi := rng
		rng = rng * 6364136223846793005 + 1442695040888963407
		lo := rng | 1
		id := capability_id_from_u64(hi, lo)!
		h := id.hex()!
		id2 := parse_capability_id(h)!
		unsafe { h.free() }
		assert id.equal(id2)

		mut small := []u8{len: 31, init: u8(0xa5)}
		if _ := id.format_hex_into(mut small) {
			assert false
		} else {
			errors.destroy_error(err)
		}
		for b in small {
			assert b == u8(0xa5)
		}
		unsafe { small.free() }
	}
}

// Law 2: AuditLog hash-chain oracle parity, boundary collision resistance, and tamper sensitivity.
fn test_law_audit_chain_oracle_and_tamper_sensitivity() ! {
	mut red := law_make_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700001000), .manual)!, 0)!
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
			max_entries:          8
			max_identifier_bytes: 64
			max_detail_bytes:     128
			redactor:             red_ref
			clock:                clk_ref
		})!
	}
	defer {
		log_ptr.destroy()
	}

	_ = log_ptr.append(AuditEventInput{
		severity:      .info
		category:      'auth'
		actor_subject: 'ab'
		tenant_id:     'c'
		action:        'read'
		resource:      '/r'
		outcome:       .allow
		detail:        'bearer abc123'
	})!
	_ = log_ptr.append(AuditEventInput{
		severity:      .warning
		category:      'auth'
		actor_subject: 'a'
		tenant_id:     'bc'
		action:        'read'
		resource:      '/r'
		outcome:       .deny
		detail:        'plain detail'
	})!

	mut e0 := log_ptr.entry_at(0)!
	defer {
		e0.destroy()
	}
	mut e1 := log_ptr.entry_at(1)!
	defer {
		e1.destroy()
	}

	// Redaction non-leakage law
	assert e0.detail == '[MASKED]'
	assert e0.detail_redacted

	// Length-prefixed boundary collision resistance
	assert !e0.entry_digest.equal(e1.entry_digest)

	// Independent oracle parity
	gen_bytes := 'security.audit.genesis.v1'.bytes()
	gen := inspect.sha256_bytes(gen_bytes)
	unsafe { gen_bytes.free() }
	assert e0.prev_digest.equal(gen)
	assert e0.entry_digest.equal(oracle_audit_digest(e0, gen))
	assert e1.prev_digest.equal(e0.entry_digest)
	assert e1.entry_digest.equal(oracle_audit_digest(e1, e0.entry_digest))

	// Tamper sensitivity: boundary shift (actor='ab', tenant='c' -> actor='a', tenant='bc')
	mut shifted := []AuditEntry{cap: 1}
	unsafe { shifted.flags.set(.noslices) }
	defer {
		unsafe { shifted.free() }
	}
	shifted << AuditEntry{
		seq:             e0.seq
		timestamp:       e0.timestamp
		severity:        e0.severity
		category:        e0.category
		actor_subject:   'a'
		tenant_id:       'bc'
		action:          e0.action
		resource:        e0.resource
		outcome:         e0.outcome
		detail:          e0.detail
		detail_redacted: e0.detail_redacted
		prev_digest:     e0.prev_digest
		entry_digest:    e0.entry_digest
	}
	if _ := verify_entries(shifted) {
		assert false
	} else {
		assert errors.code_of(err) == err_audit_tampered
		errors.destroy_error(err)
	}
}
