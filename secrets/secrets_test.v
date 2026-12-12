module secrets

import base.clock
import base.errors
import observe
import security
import time

fn make_test_redactor() !observe.Redactor {
	sk := ['api_token', 'secret']
	sv := ['raw-secret-123']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})
}

fn make_actor(tenant string) security.Principal {
	return security.Principal{
		subject:   'svc-worker'
		issuer:    'auth'
		tenant_id: tenant
	}
}

fn expose_check_cb(raw []u8, user_data voidptr) ! {
	mut out_len := unsafe { &int(user_data) }
	unsafe {
		*out_len = raw.len
	}
}

fn test_secret_bytes_redaction_and_expose() {
	payload := 'top-secret-key'.bytes()
	defer {
		unsafe { payload.free() }
	}
	mut sb := new_secret_bytes(payload, 64)!
	defer {
		sb.destroy()
	}
	assert sb.is_valid()
	assert sb.str() == '[SECRET REDACTED]'
	assert sb.len() == 14
	mut seen_len := 0
	sb.expose(expose_check_cb, voidptr(&seen_len))!
	assert seen_len == 14
	sb.destroy()
	sb.destroy()
	assert !sb.is_valid()
}

fn test_secret_store_lifecycle_and_policies() {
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

	mut store := new_secret_store(SecretStoreConfig{
		max_secrets:             4
		max_versions_per_secret: 3
		max_secret_bytes:        64
		rollback_policy:         .allow_previous_version
		allowed_tenant:          't1'
		clock:                   clk_ref
		redactor:                red_ref
	})!
	defer {
		store.destroy()
	}
	actor := make_actor('t1')
	v1_bytes := 'v1-payload'.bytes()
	v2_bytes := 'v2-payload'.bytes()
	defer {
		unsafe {
			v1_bytes.free()
			v2_bytes.free()
		}
	}
	v1 := store.put(actor, 'db_pass', v1_bytes)!
	assert v1 == 1

	// Duplicate put fails atomically
	if _ := store.put(actor, 'db_pass', v2_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}

	v2 := store.rotate(actor, 'db_pass', v2_bytes)!
	assert v2 == 2

	mut m := store.meta(actor, 'db_pass')!
	assert m.active_version == 2
	assert m.version_count == 2
	m.destroy()

	// Rollback to v1
	rb := store.rollback(actor, 'db_pass', 1)!
	assert rb == 1
	mut got := store.get(actor, 'db_pass')!
	mut got_len := 0
	got.expose(expose_check_cb, voidptr(&got_len))!
	assert got_len == v1_bytes.len
	got.destroy()

	// Cross-tenant denied
	other := make_actor('t2')
	if _ := store.get(other, 'db_pass') {
		assert false
	} else {
		assert errors.code_of(err) == err_access_denied
		errors.destroy_error(err)
	}

	// Revoke all removes secret
	store.revoke_all_versions(actor, 'db_pass')!
	if _ := store.get(actor, 'db_pass') {
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}

	// Destroy closes store
	store.destroy()
	if _ := store.get(actor, 'db_pass') {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

fn test_secret_store_forbid_rollback_atomic() {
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

	mut store := new_secret_store(SecretStoreConfig{
		max_secrets:             4
		max_versions_per_secret: 3
		max_secret_bytes:        64
		rollback_policy:         .forbid_rollback
		allowed_tenant:          't1'
		clock:                   clk_ref
		redactor:                red_ref
	})!
	defer {
		store.destroy()
	}
	actor := make_actor('t1')
	v1_bytes := 'v1-payload'.bytes()
	v2_bytes := 'v2-payload'.bytes()
	defer {
		unsafe {
			v1_bytes.free()
			v2_bytes.free()
		}
	}
	_ = store.put(actor, 'k', v1_bytes)!
	_ = store.rotate(actor, 'k', v2_bytes)!
	if _ := store.rollback(actor, 'k', 1) {
		assert false
	} else {
		assert errors.code_of(err) == err_rollback_forbidden
		errors.destroy_error(err)
	}
	mut m := store.meta(actor, 'k')!
	assert m.active_version == 2
	m.destroy()
}

fn test_secret_redactor() {
	sk := ['api_token']
	sv := ['raw-secret-123']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	mut sr := new_secret_redactor(observe.RedactionConfig{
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
		sr.destroy()
	}
	assert !sr.is_universal_redaction()
	assert !guarantees_hardware_zeroization()
	cleaned, redacted := sr.clean_text('api_token=raw-secret-123', 256, .reject)!
	defer {
		unsafe { cleaned.free() }
	}
	assert redacted
	assert cleaned == '[REDACTED]'
}
