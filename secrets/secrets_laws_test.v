module secrets

import base.clock
import base.errors
import observe
import security
import time

fn test_law_secret_bytes_never_discloses_str() {
	for n := 1; n <= 32; n++ {
		mut raw := []u8{len: n, init: u8(0x41 + (n & 0x1f))}
		mut sb := new_secret_bytes(raw, 64)!
		assert sb.str() == '[SECRET REDACTED]'
		sb.destroy()
		unsafe { raw.free() }
	}
}

fn verify_bytes_cb(raw []u8, user_data voidptr) ! {
	expected := unsafe { &[]u8(user_data) }
	if raw != *expected {
		return error('payload mismatch')
	}
}

fn test_law_version_monotonicity_and_rollback_oracle() {
	sk := ['secret']
	sv := ['secret=']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!

	mut store := new_secret_store(SecretStoreConfig{
		max_secrets:             4
		max_versions_per_secret: 4
		max_secret_bytes:        64
		rollback_policy:         .allow_previous_version
		allowed_tenant:          't1'
		clock:                   clk_ref
		redactor:                red_ref
	})!
	defer {
		store.destroy()
	}
	actor := security.Principal{
		subject:   'alice'
		issuer:    'auth'
		tenant_id: 't1'
	}

	mut p1 := 'payload-1'.bytes()
	mut p2 := 'payload-2'.bytes()
	mut p3 := 'payload-3'.bytes()
	defer {
		unsafe {
			p1.free()
			p2.free()
			p3.free()
		}
	}
	v1 := store.put(actor, 'k', p1)!
	v2 := store.rotate(actor, 'k', p2)!
	v3 := store.rotate(actor, 'k', p3)!
	assert v1 == 1 && v2 == 2 && v3 == 3

	_ = store.rollback(actor, 'k', v1)!
	mut got1 := store.get(actor, 'k')!
	got1.expose(verify_bytes_cb, voidptr(&p1))!
	got1.destroy()

	_ = store.rollback(actor, 'k', v2)!
	mut got2 := store.get(actor, 'k')!
	got2.expose(verify_bytes_cb, voidptr(&p2))!
	got2.destroy()
}
