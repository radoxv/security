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

struct MockVaultState {
mut:
	fail_fetch    bool
	store_calls   int
	activate_ver  u64
	delete_calls  int
	last_tenant   string
	stored_secret [16]u8
	stored_len    int
}

fn mock_vault_fetch(self voidptr, tenant_id string, name string, version u64, mut dst []u8) !(u64, int) {
	_ = name
	_ = version
	mut st := unsafe { &MockVaultState(self) }
	st.last_tenant = tenant_id
	if st.fail_fetch {
		return errors.new_literal(err_provider_failed, .unavailable, 'remote vault unavailable')
	}
	if st.stored_len == 0 || st.stored_len > dst.len {
		return errors.new_literal(err_not_found, .not_found, 'not in mock vault')
	}
	for i := 0; i < st.stored_len; i++ {
		dst[i] = st.stored_secret[i]
	}
	return u64(1), st.stored_len
}

fn mock_vault_store(self voidptr, tenant_id string, name string, expected_active u64, new_version u64, value []u8) ! {
	_ = name
	_ = expected_active
	_ = new_version
	mut st := unsafe { &MockVaultState(self) }
	st.store_calls++
	st.last_tenant = tenant_id
	n := if value.len <= 16 { value.len } else { 16 }
	for i := 0; i < n; i++ {
		st.stored_secret[i] = value[i]
	}
	st.stored_len = n
}

fn mock_vault_activate(self voidptr, tenant_id string, name string, target_version u64) ! {
	_ = name
	mut st := unsafe { &MockVaultState(self) }
	st.last_tenant = tenant_id
	st.activate_ver = target_version
}

fn mock_vault_delete(self voidptr, tenant_id string, name string) ! {
	_ = name
	mut st := unsafe { &MockVaultState(self) }
	st.last_tenant = tenant_id
	st.delete_calls++
	st.stored_len = 0
}

fn test_secret_store_with_external_provider_authoritative_and_fail_closed() {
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

	mut vst := MockVaultState{}
	// Pre-populate a remote secret not created through this SecretStore handle.
	vst.stored_secret[0] = `k`
	vst.stored_secret[1] = `m`
	vst.stored_secret[2] = `s`
	vst.stored_len = 3

	prov := VaultProviderRef{
		self:        voidptr(&vst)
		name:        'mock-kms'
		fetch_fn:    mock_vault_fetch
		store_fn:    mock_vault_store
		activate_fn: mock_vault_activate
		delete_fn:   mock_vault_delete
	}
	mut store := new_secret_store_with_provider(SecretStoreConfig{
		max_secrets:             4
		max_versions_per_secret: 3
		max_secret_bytes:        32
		rollback_policy:         .allow_previous_version
		allowed_tenant:          't-kms'
		clock:                   clk_ref
		redactor:                red_ref
	}, prov)!
	defer {
		store.destroy()
	}
	actor := make_actor('t-kms')

	// Authoritative fetch works even for pre-existing remote secrets.
	mut pre := store.get(actor, 'preexisting')!
	assert pre.len() == 3
	pre.destroy()
	assert vst.last_tenant == 't-kms'

	// Put + rotate + rollback delegate to provider.
	v1 := 'sec-v1'.bytes()
	v2 := 'sec-v2'.bytes()
	defer {
		unsafe {
			v1.free()
			v2.free()
		}
	}
	assert store.put(actor, 'api_key', v1)! == 1
	assert store.rotate(actor, 'api_key', v2)! == 2
	assert vst.store_calls == 2
	assert store.rollback(actor, 'api_key', 1)! == 1
	assert vst.activate_ver == 1

	// When remote vault fails, get MUST fail closed with err_provider_failed (never serve stale cache).
	vst.fail_fetch = true
	if mut leaked := store.get(actor, 'api_key') {
		leaked.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	vst.fail_fetch = false

	store.revoke_all_versions(actor, 'api_key')!
	assert vst.delete_calls == 1
}

struct SecretWorkerArgs {
mut:
	store &SecretStore = unsafe { nil }
	name  string
	iters int
	ok    bool
}

fn secret_store_worker(args &SecretWorkerArgs) {
	mut a := unsafe { args }
	actor := make_actor('t-conc')
	mut v1 := [u8(0x31), 0x32, 0x33, 0x34]
	mut v2 := [u8(0x41), 0x42, 0x43, 0x44]
	defer {
		unsafe {
			v1.free()
			v2.free()
		}
	}
	ver1 := a.store.put(actor, a.name, v1) or {
		errors.destroy_error(err)
		return
	}
	if ver1 != 1 {
		return
	}
	for i := 0; i < a.iters; i++ {
		rot_ver := a.store.rotate(actor, a.name, v2) or {
			errors.destroy_error(err)
			return
		}
		mut got := a.store.get(actor, a.name) or {
			errors.destroy_error(err)
			return
		}
		got_len := got.len()
		got.destroy()
		if got_len != 4 {
			return
		}
		mut m := a.store.meta(actor, a.name) or {
			errors.destroy_error(err)
			return
		}
		act := m.active_version
		m.destroy()
		if act != rot_ver {
			return
		}
		_ = a.store.rollback(actor, a.name, rot_ver - 1) or {
			errors.destroy_error(err)
			return
		}
	}
	a.store.revoke_all_versions(actor, a.name) or {
		errors.destroy_error(err)
		return
	}
	a.ok = true
}

fn test_secret_store_concurrent_put_rotate_get_meta_tsan() ! {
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

	mut store := &SecretStore{}
	store_val := new_secret_store(SecretStoreConfig{
		max_secrets:             8
		max_versions_per_secret: 4
		max_secret_bytes:        32
		rollback_policy:         .allow_previous_version
		allowed_tenant:          't-conc'
		clock:                   clk_ref
		redactor:                red_ref
	}) or {
		unsafe { free(store) }
		return err
	}
	unsafe {
		*store = store_val
	}
	defer {
		store.destroy()
		unsafe { free(store) }
	}

	mut w0 := &SecretWorkerArgs{
		store: store
		name:  'sec-a'
		iters: 12
	}
	mut w1 := &SecretWorkerArgs{
		store: store
		name:  'sec-b'
		iters: 12
	}
	mut w2 := &SecretWorkerArgs{
		store: store
		name:  'sec-c'
		iters: 12
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn secret_store_worker(w0)
	t1 := spawn secret_store_worker(w1)
	t2 := spawn secret_store_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
}
