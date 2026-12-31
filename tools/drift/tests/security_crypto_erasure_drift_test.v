module main

import base.errors
import drift_v
import os
import security.secrets
import security.tools.erasuresupport
import x.json2

struct ErasureObservation {
mut:
	ok             bool
	error_code     string
	category       string
	status         string
	text_output    string
	int_output     int
	bool_output    bool
	bool_secondary bool
	writes         []string
}

fn (mut o ErasureObservation) reject(err IError) {
	o.ok = false
	o.error_code = '${errors.code_of(err)}'
	o.category = errors.code_name(errors.category_of(err))
	errors.destroy_error(err)
}

fn (mut o ErasureObservation) receipt(receipt secrets.ErasureReceipt) {
	o.status = receipt.mode.str()
	o.int_output = receipt.keys_destroyed
	o.bool_output = receipt.relies_on_filesystem_discard()
	o.bool_secondary = receipt.relies_on_overwrite_before_unlink()
	if receipt.keys_destroyed > 0 {
		o.writes = ['in-memory epoch keys']
	}
}

fn proof_expose(raw []u8, user_data voidptr) ! {
	unsafe { *(&string(user_data)) = raw.bytestr() }
}

fn proof_config() secrets.CryptoErasureConfig {
	return secrets.CryptoErasureConfig{
		algorithm:             .aes_256_gcm
		max_tenants:           4
		max_epochs_per_tenant: 4
		max_plaintext_bytes:   64
	}
}

fn proof_read(mut store secrets.CryptoErasureStore, env &secrets.SealedEnvelope) !string {
	mut bytes := store.open_at_rest(env)!
	defer {
		bytes.destroy()
	}
	mut out := ''
	bytes.expose(proof_expose, voidptr(&out))!
	return out
}

fn proof_expect_payload(mut store secrets.CryptoErasureStore, env &secrets.SealedEnvelope, want string) ! {
	out := proof_read(mut store, env)!
	defer {
		unsafe { out.free() }
	}
	assert out == want
}

fn proof_seal(mut store secrets.CryptoErasureStore, tenant string, epoch u64, record string, value string) !secrets.SealedEnvelope {
	raw := value.bytes()
	defer {
		unsafe { raw.free() }
	}
	return store.seal_at_rest(tenant, epoch, record, raw)!
}

fn proof_open_observed(mut store secrets.CryptoErasureStore, env &secrets.SealedEnvelope, mut o ErasureObservation) {
	if mut opened := store.open_at_rest(env) {
		opened.destroy()
		o.ok = true
	} else {
		o.reject(err)
	}
}

fn proof_contains(haystack []u8, needle []u8) bool {
	if needle.len > haystack.len {
		return false
	}
	for i in 0 .. haystack.len - needle.len + 1 {
		if haystack[i..i + needle.len] == needle {
			return true
		}
	}
	return false
}

fn proof_erasure_file(mut store secrets.CryptoErasureStore, dir string, name string, payload string, mut o ErasureObservation) ! {
	path := '${dir}${os.path_separator}${name}'
	defer {
		unsafe { path.free() }
	}
	os.mkdir(dir)!
	defer {
		if os.exists(path) {
			os.rm(path) or { panic(err) }
		}
		os.rmdir(dir) or { panic(err) }
	}
	mut env := proof_seal(mut store, 'tenant', 1, 'record', payload)!
	defer {
		env.destroy()
	}
	secrets.atomic_write_sealed_file(path, &env)!
	written := os.read_bytes(path)!
	encoded := env.encode()
	plain := payload.bytes()
	defer {
		unsafe {
			written.free()
			encoded.free()
			plain.free()
		}
	}
	o.ok = true
	o.int_output = written.len
	o.bool_output = proof_contains(written, plain)
	o.bool_secondary = written == encoded
	o.writes = ['sealed envelope temporary file', 'sealed envelope destination']
	assert proof_staged_count(dir)! == 0
	mut read := secrets.parse_sealed_envelope(written, 64)!
	defer {
		read.destroy()
	}
	proof_expect_payload(mut store, &read, payload)!
}

fn run_erasure_case(mut ctx drift_v.DriftContext, cid string) ! {
	op := ctx.when_str(cid, 'operation')!
	guarded := op in ['erasure_config_validate', 'erasure_roundtrip', 'erasure_open_tampered_record',
		'erasure_open_tampered_ciphertext']
	mut out := ErasureObservation{ ok: true }
	defer {
		unsafe {
			out.error_code.free()
			out.text_output.free()
			out.writes.free()
		}
	}
	mut store := secrets.new_crypto_erasure_store(proof_config(), erasuresupport.provider())!
	defer {
		store.destroy()
	}
	mut canary := secrets.SealedEnvelope{}
	mut before_keys := ''
	mut before_tmp := 0
	mut before_file := false
	tmp := os.temp_dir()
	dir := '${tmp}${os.path_separator}security-erasure-drift-${os.getpid()}'
	destination := '${dir}${os.path_separator}sealed.record'
	defer {
		canary.destroy()
		unsafe {
			before_keys.free()
			tmp.free()
			dir.free()
			destination.free()
		}
	}
	if guarded {
		store.create_epoch('frame', 1)!
		canary = proof_seal(mut store, 'frame', 1, 'sentinel', 'frame payload')!
		before_keys = proof_read(mut store, &canary)!
		os.mkdir(dir)!
	}
	defer {
		if guarded {
			os.rmdir(dir) or { panic(err) }
		}
	}
	if guarded {
		before_tmp = proof_staged_count(dir)!
		before_file = os.exists(destination)
	}
	if op == 'erasure_config_validate' {
		algorithm := ctx.when_str(cid, 'text_arg')!
		cfg := secrets.CryptoErasureConfig{
			algorithm:             if algorithm == 'unset' { .unset } else { .aes_256_gcm }
			max_tenants:           int(ctx.when_int(cid, 'int_input')!)
			max_epochs_per_tenant: int(ctx.when_int(cid, 'int_arg')!)
			max_plaintext_bytes:   int(ctx.when_int(cid, 'int_limit')!)
		}
		cfg.validate() or { out.reject(err) }
	} else {
		match op {
			'erasure_roundtrip' {
				epoch := u64(ctx.when_int(cid, 'int_arg')!)
				store.create_epoch('tenant', epoch)!
				mut env := proof_seal(mut store, 'tenant', epoch,
					ctx.when_str(cid, 'text_secondary')!, ctx.when_str(cid, 'text_arg')!)!
				defer {
					env.destroy()
				}
				out.text_output = proof_read(mut store, &env)!
			}
			'erasure_open_tampered_record', 'erasure_open_tampered_ciphertext' {
				store.create_epoch('tenant', 1)!
				record_tamper := op == 'erasure_open_tampered_record'
				record := if record_tamper { ctx.when_str(cid, 'text_arg')! } else { 'record' }
				value := if record_tamper { 'fixture' } else { ctx.when_str(cid, 'text_arg')! }
				mut env := proof_seal(mut store, 'tenant', 1, record, value)!
				mut wire := env.encode()
				defer {
					env.destroy()
					unsafe { wire.free() }
				}
				proof_expect_payload(mut store, &env, value)!
				record_start := 29 + 'tenant'.len
				if record_tamper {
					replacement := ctx.when_str(cid, 'text_secondary')!
					assert replacement.len == record.len
					for i in 0 .. replacement.len {
						wire[record_start + i] = replacement[i]
					}
				} else {
					wire[record_start + record.len + int(ctx.when_int(cid, 'int_arg')!)] ^= 1
				}
				mut changed := secrets.parse_sealed_envelope(wire, 64)!
				defer {
					changed.destroy()
				}
				proof_open_observed(mut store, &changed, mut out)
				proof_expect_payload(mut store, &env, value)!
			}
			'erasure_rotate_and_erase_epoch' {
				old_id := u64(ctx.when_int(cid, 'int_arg')!)
				new_id := u64(ctx.when_int(cid, 'int_limit')!)
				store.create_epoch('tenant', old_id)!
				mut old := proof_seal(mut store, 'tenant', old_id, 'old', 'old payload')!
				defer {
					old.destroy()
				}
				store.rotate_epoch('tenant', new_id)!
				mut new := proof_seal(mut store, 'tenant', new_id, 'new',
					ctx.when_str(cid, 'text_arg')!)!
				defer {
					new.destroy()
				}
				proof_expect_payload(mut store, &old, 'old payload')!
				out.receipt(store.crypto_erase_epoch('tenant', old_id)!)
				proof_open_observed(mut store, &old, mut out)
				out.text_output = proof_read(mut store, &new)!
			}
			'erasure_erase_tenant' {
				tenant := ctx.when_str(cid, 'text_arg')!
				other := ctx.when_str(cid, 'text_secondary')!
				last := u64(ctx.when_int(cid, 'int_limit')!)
				assert last == 2
				store.create_epoch(tenant, 1)!
				store.rotate_epoch(tenant, last)!
				store.create_epoch(other, 1)!
				mut first := proof_seal(mut store, tenant, 1, 'record', 'first')!
				mut second := proof_seal(mut store, tenant, last, 'record', 'second')!
				mut keep := proof_seal(mut store, other, 1, 'record', 'keep')!
				defer {
					first.destroy()
					second.destroy()
					keep.destroy()
				}
				proof_expect_payload(mut store, &first, 'first')!
				proof_expect_payload(mut store, &second, 'second')!
				out.receipt(store.crypto_erase_tenant(tenant)!)
				proof_open_observed(mut store, &first, mut out)
				if mut got := store.open_at_rest(&second) {
					got.destroy()
					assert false
				} else {
					assert errors.code_of(err) == secrets.err_key_erased
					errors.destroy_error(err)
				}
				proof_expect_payload(mut store, &keep, 'keep')!
			}
			'erasure_atomic_write' {
				store.create_epoch('tenant', 1)!
				proof_erasure_file(mut store, dir, ctx.when_str(cid, 'text_secondary')!,
					ctx.when_str(cid, 'text_arg')!, mut out)!
			}
			else {
				return error('unimplemented crypto erasure proof operation')
			}
		}
	}
	if guarded {
		after_keys := proof_read(mut store, &canary)!
		after_tmp := proof_staged_count(dir)!
		after_file := os.exists(destination)
		defer {
			unsafe { after_keys.free() }
		}
		frame := json2.Any({
			'in-memory epoch keys':           proof_frame_pair(json2.Any(before_keys), json2.Any(after_keys))
			'sealed envelope temporary file': proof_frame_pair(json2.Any(before_tmp), json2.Any(after_tmp))
			'sealed envelope destination':    proof_frame_pair(json2.Any(before_file), json2.Any(after_file))
		}).json_str()
		defer {
			unsafe { frame.free() }
		}
		ctx.check_frame(cid, frame)!
	}
	payload := json2.Any({
		'ok':             json2.Any(out.ok)
		'error_code':     json2.Any(out.error_code)
		'category':       json2.Any(out.category)
		'status':         json2.Any(out.status)
		'text_output':    json2.Any(out.text_output)
		'int_output':     json2.Any(out.int_output)
		'bool_output':    json2.Any(out.bool_output)
		'bool_secondary': json2.Any(out.bool_secondary)
	})
	encoded := payload.json_str()
	defer {
		unsafe { encoded.free() }
	}
	ctx.check_projection(cid, encoded)!
	if !ctx.in_mutation {
		ctx.record_observation_with_writes(cid, json2.decode[json2.Any](encoded)!, out.writes.clone())
	}
}

fn proof_frame_pair(before json2.Any, after json2.Any) json2.Any {
	return json2.Any({
		'before': before
		'after':  after
	})
}

fn proof_staged_count(dir string) !int {
	files := os.ls(dir)!
	defer {
		unsafe { files.free() }
	}
	mut count := 0
	for file in files {
		if file.starts_with('.security-sealed.') {
			count++
		}
	}
	return count
}

fn prove_crypto_erasure(test_id string, cases []string) ! {
	result := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-crypto-erasure'
		test:     test_id
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for path in ['secrets/crypto_erasure_file.h', 'tools/erasuresupport/aes_fixture.h',
			'tools/erasuresupport/provider.v'] {
			raw := os.read_bytes(path)!
			digest := drift_v.hash_fixture_bytes(raw)
			ctx.record_input(path, digest)
			unsafe { raw.free() }
		}
		for cid in ctx.cases {
			run_erasure_case(mut ctx, cid)!
		}
	})!
	assert result == 'passed'
}

fn test_security_crypto_erasure_contract() ! {
	prove_crypto_erasure('tools.drift.tests.security_crypto_erasure_drift_test#test_security_crypto_erasure_contract', [
		'seal-and-open-authenticated-envelope',
		'reject-tampered-record-binding',
		'reject-tampered-ciphertext',
		'rotate-then-erase-only-selected-epoch',
		'erase-tenant-without-erasing-other-tenants',
		'publish-only-the-sealed-envelope',
	])!
}

fn test_security_crypto_erasure_config_contract() ! {
	prove_crypto_erasure('tools.drift.tests.security_crypto_erasure_drift_test#test_security_crypto_erasure_config_contract', [
		'reject-unset-algorithm',
		'reject-zero-tenant-limit',
		'reject-negative-epoch-limit',
		'reject-zero-plaintext-limit',
	])!
}
