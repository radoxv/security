module main

import base.errors
import os
import security.secrets
import security.tools.erasuresupport

$if !windows {
	#include <sys/stat.h>
	fn C.mkdir(&char, u32) i32
}

fn erasure_config() secrets.CryptoErasureConfig {
	return secrets.CryptoErasureConfig{
		algorithm:             .aes_256_gcm
		max_tenants:           2
		max_epochs_per_tenant: 2
		max_plaintext_bytes:   32
	}
}

fn erasure_expect(err IError, code int) {
	defer {
		errors.destroy_error(err)
	}
	assert errors.code_of(err) == code
}

fn erasure_failed_kat(_ voidptr) ! {
	return errors.new_literal(secrets.err_provider_failed, .unavailable, 'KAT failed')
}

fn erasure_zero_key(_ voidptr, mut dst []u8) ! {
	for i in 0 .. dst.len {
		dst[i] = 0
	}
}

fn erasure_failed_entropy(_ voidptr, mut dst []u8) ! {
	dst[0] = 9
	return errors.new_literal(secrets.err_provider_failed, .unavailable, 'entropy failed')
}

fn erasure_short_aead(_ voidptr, _ []u8, _ []u8, _ []u8, _ []u8, mut dst []u8) !int {
	dst[0] = 9
	return 1
}

// A file-only fixture for platforms without the real Linux OpenSSL test provider.
fn erasure_file_fixture_seal(_ voidptr, _ []u8, _ []u8, _ []u8, _ []u8, mut dst []u8) !int {
	for i in 0 .. dst.len {
		dst[i] = 0xa5
	}
	return dst.len
}

fn erasure_file_fixture_key(_ voidptr, mut dst []u8) ! {
	dst[0] = 1
}

fn erasure_file_fixture_self_test(_ voidptr) ! {}

struct ErasureNonceProbe {
mut:
	calls  int
	failed [12]u8
	retry  [12]u8
}

fn erasure_fail_first_seal(self voidptr, key []u8, nonce []u8, input []u8, aad []u8, mut dst []u8) !int {
	mut probe := unsafe { &ErasureNonceProbe(self) }
	assert nonce.len == probe.failed.len
	probe.calls++
	if probe.calls == 1 {
		for i, b in nonce {
			probe.failed[i] = b
		}
		return errors.new_literal(secrets.err_provider_failed, .unavailable, 'injected seal failure')
	}
	for i, b in nonce {
		probe.retry[i] = b
	}
	return erasure_file_fixture_seal(self, key, nonce, input, aad, mut dst)
}

fn test_erasure_failed_seal_consumes_nonce() ! {
	probe := &ErasureNonceProbe{}
	defer {
		unsafe { free(probe) }
	}
	mut store := secrets.new_crypto_erasure_store(erasure_config(), secrets.ErasureProviderRef{
		self:         probe
		algorithm:    .aes_256_gcm
		entropy_fn:   erasure_file_fixture_key
		seal_fn:      erasure_fail_first_seal
		open_fn:      erasure_short_aead
		self_test_fn: erasure_file_fixture_self_test
	})!
	defer {
		store.destroy()
	}
	store.create_epoch('tenant', 1)!
	plain := [u8(1)]
	defer {
		unsafe { plain.free() }
	}
	if mut unexpected := store.seal_at_rest('tenant', 1, 'record', plain) {
		unexpected.destroy()
		assert false
	} else {
		erasure_expect(err, secrets.err_provider_failed)
	}
	mut retry := store.seal_at_rest('tenant', 1, 'record', plain)!
	defer {
		retry.destroy()
	}
	assert probe.calls == 2
	assert probe.failed != probe.retry
}

fn test_erasure_rejects_missing_policy_provider_and_closed_values() ! {
	mut zero := secrets.CryptoErasureStore{}
	zero.destroy()
	if _ := zero.create_epoch('tenant', 1) {
		assert false
	} else {
		erasure_expect(err, secrets.err_uninitialized)
	}
	if _ := secrets.new_crypto_erasure_store(secrets.CryptoErasureConfig{}, erasuresupport.provider()) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_config)
	}
	if _ := secrets.new_crypto_erasure_store(erasure_config(), secrets.ErasureProviderRef{}) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_config)
	}
	if _ := secrets.new_crypto_erasure_store(erasure_config(), secrets.ErasureProviderRef{
		...erasuresupport.provider()
		self_test_fn: erasure_failed_kat
	}) {
		assert false
	} else {
		erasure_expect(err, secrets.err_provider_failed)
	}
	$if linux {
		mut store := secrets.new_crypto_erasure_store(erasure_config(), erasuresupport.provider())!
		store.destroy()
		store.destroy()
		if _ := store.rotate_epoch('tenant', 1) {
			assert false
		} else {
			erasure_expect(err, secrets.err_closed)
		}
	}
}

fn test_erasure_epoch_and_tenant_retirement_is_scoped_and_bounded() ! {
	$if linux {
		mut store := secrets.new_crypto_erasure_store(erasure_config(), erasuresupport.provider())!
		defer {
			store.destroy()
		}
		if _ := store.rotate_epoch('missing', 1) {
			assert false
		} else {
			erasure_expect(err, secrets.err_key_erased)
		}
		store.create_epoch('tenant', 1)!
		store.rotate_epoch('tenant', 2)!
		store.create_epoch('other', 1)!
		if _ := store.rotate_epoch('tenant', 3) {
			assert false
		} else {
			erasure_expect(err, secrets.err_limit_exceeded)
		}
		if _ := store.create_epoch('third', 1) {
			assert false
		} else {
			erasure_expect(err, secrets.err_limit_exceeded)
		}
		key := store.crypto_erase_epoch('tenant', 1)!
		assert key.keys_destroyed == 1
		if _ := store.create_epoch('tenant', 1) {
			assert false
		} else {
			erasure_expect(err, secrets.err_conflict)
		}
		store.rotate_epoch('tenant', 3)!
		all := store.crypto_erase_tenant('tenant')!
		assert all.mode == .cryptographic_key_destruction
		assert all.keys_destroyed == 2
		assert !all.relies_on_filesystem_discard()
		assert !all.relies_on_overwrite_before_unlink()
		if _ := store.create_epoch('tenant', 4) {
			assert false
		} else {
			erasure_expect(err, secrets.err_key_erased)
		}
		if _ := store.crypto_erase_tenant('tenant') {
			assert false
		} else {
			erasure_expect(err, secrets.err_key_erased)
		}
		assert store.crypto_erase_epoch('other', 1)!.keys_destroyed == 1
	}
}

fn erasure_check_equal(raw []u8, expected voidptr) ! {
	want := unsafe { &[]u8(expected) }
	assert raw == *want
}

fn test_erasure_roundtrip_and_authenticated_record_binding() ! {
	$if linux {
		mut store := secrets.new_crypto_erasure_store(erasure_config(), erasuresupport.provider())!
		defer {
			store.destroy()
		}
		store.create_epoch('tenant', 1)!
		plain := [u8(12), 21, 32, 64]
		defer {
			unsafe { plain.free() }
		}
		if _ := store.seal_at_rest('tenant', 1, '', plain) {
			assert false
		} else {
			erasure_expect(err, secrets.err_invalid_input)
		}
		if _ := store.seal_at_rest('tenant', 2, 'id', plain) {
			assert false
		} else {
			erasure_expect(err, secrets.err_key_erased)
		}
		mut first := store.seal_at_rest('tenant', 1, 'id', plain)!
		defer {
			first.destroy()
		}
		mut second := store.seal_at_rest('tenant', 1, 'id', plain)!
		defer {
			second.destroy()
		}
		mut wire := first.encode()
		another := second.encode()
		defer {
			unsafe {
				wire.free()
				another.free()
			}
		}
		assert wire != another
		mut parsed := secrets.parse_sealed_envelope(wire, 32)!
		defer {
			parsed.destroy()
		}
		mut opened := store.open_at_rest(&parsed)!
		defer {
			opened.destroy()
		}
		opened.expose(erasure_check_equal, voidptr(&plain))!
		wire[29 + 'tenant'.len] = `x`
		mut tampered := secrets.parse_sealed_envelope(wire, 32)!
		defer {
			tampered.destroy()
		}
		if mut bad := store.open_at_rest(&tampered) {
			bad.destroy()
			assert false
		} else {
			erasure_expect(err, secrets.err_erasure_auth_failed)
		}
		_ = store.crypto_erase_epoch('tenant', 1)!
		if mut bad := store.open_at_rest(&parsed) {
			bad.destroy()
			assert false
		} else {
			erasure_expect(err, secrets.err_key_erased)
		}
	}
}

fn test_erasure_provider_failures_do_not_publish_epoch_or_output() ! {
	$if linux {
		p := erasuresupport.provider()
		sources := [erasure_failed_entropy, erasure_zero_key]!
		for entropy in sources {
			mut store := secrets.new_crypto_erasure_store(erasure_config(), secrets.ErasureProviderRef{
				...p
				entropy_fn: entropy
			})!
			defer {
				store.destroy()
			}
			if _ := store.create_epoch('tenant', 1) {
				assert false
			} else {
				erasure_expect(err, secrets.err_provider_failed)
			}
			if _ := store.crypto_erase_tenant('tenant') {
				assert false
			} else {
				erasure_expect(err, secrets.err_key_erased)
			}
		}
		mut store := secrets.new_crypto_erasure_store(erasure_config(), secrets.ErasureProviderRef{
			...p
			seal_fn: erasure_short_aead
		})!
		defer {
			store.destroy()
		}
		store.create_epoch('tenant', 1)!
		plain := [u8(1)]
		defer {
			unsafe { plain.free() }
		}
		if mut _unexpected := store.seal_at_rest('tenant', 1, 'id', plain) {
			_unexpected.destroy()
			assert false
		} else {
			erasure_expect(err, secrets.err_provider_failed)
		}
	}
}

fn test_erasure_file_publication_and_malformed_envelopes() ! {
	mut wire := []u8{len: 48, init: 0x80}
	defer {
		unsafe { wire.free() }
	}
	wire[0] = `S`
	wire[1] = `E`
	wire[2] = `R`
	wire[3] = 1
	wire[4] = 1
	wire[5] = 0
	wire[6] = 1
	wire[7] = 0
	wire[8] = 1
	wire[29] = `t`
	wire[30] = `r`
	mut imported := secrets.parse_sealed_envelope(wire, 1)!
	defer {
		imported.destroy()
	}
	if _ := secrets.parse_sealed_envelope(wire, 0) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_config)
	}
	if _ := secrets.parse_sealed_envelope(wire[..47], 1) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_input)
	}
	wire[29] = 0
	if _ := secrets.parse_sealed_envelope(wire, 1) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_input)
	}
	mut file := erasure_test_file_envelope()!
	defer {
		file.destroy()
	}
	tmp := os.temp_dir()
	dir := '${tmp}${os.path_separator}security-erasure-${os.getpid()}'
	path := '${dir}${os.path_separator}envelope'
	missing := '${dir}${os.path_separator}missing${os.path_separator}envelope'
	defer {
		unsafe {
			tmp.free()
			dir.free()
			path.free()
			missing.free()
		}
	}
	erasure_test_mkdir(dir)!
	defer {
		os.rmdir(dir) or { panic(err) }
	}
	if _ := secrets.atomic_write_sealed_file(missing, &file) {
		assert false
	} else {
		erasure_expect(err, secrets.err_sealed_file)
	}
	if _ := secrets.atomic_write_sealed_file('', &file) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_input)
	}
	secrets.atomic_write_sealed_file(path, &file)!
	defer {
		os.rm(path) or { panic(err) }
	}
	secrets.atomic_write_sealed_file(path, &file)!
	if _ := secrets.atomic_write_sealed_file(path, &imported) {
		assert false
	} else {
		erasure_expect(err, secrets.err_invalid_input)
	}
	written := os.read_bytes(path)!
	expected := file.encode()
	defer {
		unsafe {
			written.free()
			expected.free()
		}
	}
	assert written == expected
	file.destroy()
}

fn erasure_test_file_envelope() !secrets.SealedEnvelope {
	provider := $if linux {
		erasuresupport.provider()
	} $else {
		secrets.ErasureProviderRef{
			algorithm:    .aes_256_gcm
			entropy_fn:   erasure_file_fixture_key
			seal_fn:      erasure_file_fixture_seal
			open_fn:      erasure_short_aead
			self_test_fn: erasure_file_fixture_self_test
		}
	}
	val := secrets.new_crypto_erasure_store(erasure_config(), provider)!
	mut store := &secrets.CryptoErasureStore{}
	unsafe { *store = val }
	defer {
		store.destroy()
		unsafe { free(store) }
	}
	store.create_epoch('tenant', 1)!
	plain := [u8(1)]
	defer {
		unsafe { plain.free() }
	}
	env := store.seal_at_rest('tenant', 1, 'record', plain)!
	return env
}

fn erasure_test_mkdir(dir string) ! {
	$if windows {
		os.mkdir(dir)!
	} $else {
		assert C.mkdir(&char(dir.str), 0o700) == 0
	}
}

fn test_erasure_file_with_symlinked_parent() ! {
	$if !windows {
		mut env := erasure_test_file_envelope()!
		defer {
			env.destroy()
		}
		tmp := os.temp_dir()
		dir := '${tmp}${os.path_separator}security-erasure-link-${os.getpid()}'
		alias := '${dir}-alias'
		path := '${alias}${os.path_separator}envelope'
		actual := '${dir}${os.path_separator}envelope'
		defer {
			unsafe {
				tmp.free()
				dir.free()
				alias.free()
				path.free()
				actual.free()
			}
		}
		erasure_test_mkdir(dir)!
		defer {
			os.rmdir(dir) or { panic(err) }
		}
		os.symlink(dir, alias)!
		defer {
			os.rm(alias) or { panic(err) }
		}
		secrets.atomic_write_sealed_file(path, &env)!
		defer {
			os.rm(actual) or { panic(err) }
		}
		written := os.read_bytes(actual)!
		expected := env.encode()
		defer {
			unsafe {
				written.free()
				expected.free()
			}
		}
		assert written == expected
	}
}

fn erasure_stale_path(dir string, pid int, attempt int) string {
	return '${dir}${os.path_separator}.security-sealed.${pid}.${attempt}'
}

fn test_erasure_write_ignores_stale_staging_files_from_same_pid() ! {
	mut env := erasure_test_file_envelope()!
	defer {
		env.destroy()
	}
	tmp := os.temp_dir()
	pid := os.getpid()
	dir := '${tmp}${os.path_separator}security-erasure-stale-${pid}'
	target := '${dir}${os.path_separator}envelope'
	defer {
		unsafe {
			tmp.free()
			dir.free()
			target.free()
		}
	}
	erasure_test_mkdir(dir)!
	stale_count := 129
	defer {
		for i in 0 .. stale_count {
			path := erasure_stale_path(dir, pid, i)
			if os.exists(path) {
				os.rm(path) or { panic(err) }
			}
			unsafe { path.free() }
		}
		os.rmdir(dir) or { panic(err) }
	}
	for i in 0 .. stale_count {
		path := erasure_stale_path(dir, pid, i)
		defer {
			unsafe { path.free() }
		}
		os.write_file(path, 'stale')!
	}

	secrets.atomic_write_sealed_file(target, &env)!
	defer {
		os.rm(target) or { panic(err) }
	}
	written := os.read_bytes(target)!
	expected := env.encode()
	defer {
		unsafe {
			written.free()
			expected.free()
		}
	}
	assert written == expected
}

fn test_erasure_rename_failure_cleans_staged_file() ! {
	mut env := erasure_test_file_envelope()!
	defer {
		env.destroy()
	}
	tmp := os.temp_dir()
	dir := '${tmp}${os.path_separator}security-erasure-rename-${os.getpid()}'
	target := '${dir}${os.path_separator}envelope'
	defer {
		unsafe {
			tmp.free()
			dir.free()
			target.free()
		}
	}
	erasure_test_mkdir(dir)!
	defer {
		os.rmdir(dir) or { panic(err) }
	}
	erasure_test_mkdir(target)!
	defer {
		os.rmdir(target) or { panic(err) }
	}
	if _ := secrets.atomic_write_sealed_file(target, &env) {
		assert false
	} else {
		erasure_expect(err, secrets.err_sealed_file)
	}
	entries := os.ls(dir)!
	children := os.ls(target)!
	defer {
		unsafe {
			entries.free()
			children.free()
		}
	}
	assert children.len == 0
	assert entries.len == 1
	assert entries[0] == 'envelope'
}

fn erasure_worker(mut store secrets.CryptoErasureStore, record string) ! {
	raw := [u8(4), 2]
	defer {
		unsafe { raw.free() }
	}
	for _ in 0 .. 10 {
		mut env := store.seal_at_rest('tenant', 1, record, raw)!
		defer {
			env.destroy()
		}
		mut bytes := store.open_at_rest(&env)!
		defer {
			bytes.destroy()
		}
		bytes.expose(erasure_check_equal, voidptr(&raw))!
	}
}

fn test_erasure_concurrent_seal_open_then_erase() ! {
	$if linux {
		val := secrets.new_crypto_erasure_store(erasure_config(), erasuresupport.provider())!
		mut store := &secrets.CryptoErasureStore{}
		unsafe { *store = val }
		defer {
			store.destroy()
			unsafe { free(store) }
		}
		store.create_epoch('tenant', 1)!
		a := spawn erasure_worker(mut store, 'a')
		b := spawn erasure_worker(mut store, 'b')
		a.wait()!
		b.wait()!
		assert store.crypto_erase_epoch('tenant', 1)!.keys_destroyed == 1
	}
}
