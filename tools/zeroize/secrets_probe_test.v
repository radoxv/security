module secrets

import base.clock
import base.errors
import observe
import security
import time

fn C.watch_free(ptr voidptr, size uint, label &char)
fn C.expect_wiped_free()

fn test_secret_bytes_wipes_entire_owned_allocation() ! {
	raw := []u8{len: 32, init: u8(0xa5)}
	defer {
		unsafe { raw.free() }
	}
	for logical_len in [32, 13, 0]! {
		mut secret := new_secret_bytes(raw, 32)!
		unsafe { secret.data.len = logical_len }
		C.watch_free(secret.data.data, uint(secret.data.cap), c'SecretBytes.destroy')
		secret.destroy()
		C.expect_wiped_free()
		secret.destroy()
	}
}

fn test_store_wipes_version_capacity_when_evicting_revoking_and_destroying() ! {
	keys := ['secret']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	config := observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   32
		max_value_bytes: 32
		max_input_bytes: 128
		value_overflow:  .reject
	}
	mut redactor := observe.new_redactor(config)!
	defer {
		redactor.destroy()
	}
	redactor_ref := redactor.ref()!
	mut clk := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		clk.destroy()
	}
	clk_ref := observe.manual_clock_ref(clk)!
	store_config := SecretStoreConfig{
		max_secrets:             1
		max_versions_per_secret: 1
		max_secret_bytes:        32
		rollback_policy:         .forbid_rollback
		allowed_tenant:          'tenant'
		clock:                   clk_ref
		redactor:                redactor_ref
	}
	mut store := new_secret_store(store_config)!
	defer {
		store.destroy()
	}
	actor := security.Principal{
		subject:   'actor'
		issuer:    'issuer'
		tenant_id: 'tenant'
	}
	raw := []u8{len: 32, init: u8(0xa5)}
	defer {
		unsafe { raw.free() }
	}
	_ = store.put(actor, 'secret', raw)!
	watch_store_version(mut store, c'SecretStore.rotate')
	_ = store.rotate(actor, 'secret', raw)!
	C.expect_wiped_free()
	watch_store_version(mut store, c'SecretStore.revoke_all_versions')
	store.revoke_all_versions(actor, 'secret')!
	C.expect_wiped_free()
	_ = store.put(actor, 'secret', raw)!
	watch_store_version(mut store, c'SecretStore.destroy')
	store.destroy()
	C.expect_wiped_free()

	mut vault := new_secret_store_with_provider(store_config, VaultProviderRef{
		name:        'wipe-probe'
		fetch_fn:    probe_vault_fetch
		store_fn:    fn (_ voidptr, _ string, _ string, _ u64, _ u64, _ []u8) ! {}
		activate_fn: fn (_ voidptr, _ string, _ string, _ u64) ! {}
		delete_fn:   fn (_ voidptr, _ string, _ string) ! {}
	})!
	defer {
		vault.destroy()
	}
	mut result := vault.get(actor, 'success')!
	C.expect_wiped_free()
	assert result.len() == 1
	result.destroy()
	for name in ['error', 'changed-view']! {
		if mut got := vault.get(actor, name) {
			got.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_provider_failed
			errors.destroy_error(err)
		}
		C.expect_wiped_free()
	}
}

fn probe_vault_fetch(_ voidptr, _ string, name string, _ u64, mut dst []u8) !(u64, int) {
	for i in 0 .. dst.len {
		dst[i] = 0xa5
	}
	C.watch_free(dst.data, uint(dst.cap), c'SecretStore.get vault scratch')
	if name == 'error' {
		return error('injected vault failure')
	}
	if name == 'changed-view' {
		_ = dst.pop_left()
	}
	return u64(1), 1
}

fn watch_store_version(mut store SecretStore, label &char) {
	unsafe { store.entries[0].versions[0].bytes.len = 0 }
	bytes := store.entries[0].versions[0].bytes
	C.watch_free(bytes.data, uint(bytes.cap), label)
}
