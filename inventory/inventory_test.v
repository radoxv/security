module inventory

import base.errors
import codec.json
import inspect

fn sample_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    '0123456789abcdef0123456789abcdef01234567'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn sample_source_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 65536
		max_tokens:     4096
		max_decls:      256
		max_calls:      512
		max_imports:    128
		max_body_facts: 512
		max_findings:   128
	}
}

fn make_sample_project() !inspect.Project {
	src := 'module app

import crypto.md5
import crypto.ed25519
import crypto.custom_legacy

fn C.EVP_DigestInit_ex(ctx voidptr) int

fn run() {
	_ = md5.sum([])
	_ = ed25519.new_key()
}
'
	inputs := [
		inspect.SourceInput{
			path:    'app.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	return inspect.parse_project(sample_pin(), inputs, sample_source_limits())
}

fn check_cbom_json(cbom string) ! {
	cbom_bytes := cbom.bytes()
	jlimits := json.JsonLimits{
		max_bytes:        16384
		max_depth:        16
		max_tokens:       256
		max_string_bytes: 4096
		max_members:      128
	}
	mut doc := json.parse(cbom_bytes, jlimits, .reject) or {
		unsafe { cbom_bytes.free() }
		return err
	}
	doc.destroy()
	unsafe { cbom_bytes.free() }
	if !cbom.contains('"schema":"cbom-v1"') || !cbom.contains('"exhaustive":false')
		|| !cbom.contains('"assets":[') || !cbom.contains('"unknown_assets":[') {
		return error('cbom missing expected fields')
	}
}

fn test_scan_project_and_cbom_export() {
	mut proj := make_sample_project()!
	limits := InventoryLimits{
		max_assets:     32
		max_unknowns:   16
		max_json_bytes: 16384
	}
	mut inv := scan_project(&proj, limits)!
	assert inv.is_valid()
	assert !inv.is_exhaustive_scan()
	assert inv.asset_count() == 2
	assert inv.unknown_count() == 2

	a0 := inv.asset_at(0)!
	assert a0.algorithm == .legacy_md5
	assert a0.quantum_status == .legacy_broken

	a1 := inv.asset_at(1)!
	assert a1.algorithm == .ed25519
	assert a1.quantum_status == .quantum_vulnerable

	// Migration plan with long retention
	mut plan := inv.build_migration_plan(RetentionPolicy{
		data_retention_years:       15
		harvest_risk_horizon_years: 10
	})!
	assert plan.is_valid()
	assert plan.vulnerable_count() == 2
	assert plan.ready_count() == 1
	assert plan.blocked_count() == 1
	plan.destroy()

	// CBOM JSON export & strict parse
	cbom := inv.export_cbom_json(limits)!
	check_cbom_json(cbom)!
	unsafe {
		cbom.free()
	}
	inv.destroy()
	proj.destroy()

	// Family-only import crypto.aes must be reported as explicit UnknownAsset, not assumed aes_256_gcm.
	amb_inputs := [
		inspect.SourceInput{
			path:    'amb.v'
			content: 'module amb\nimport crypto.aes\nfn f() {}\n'
		},
	]
	defer {
		unsafe { amb_inputs.free() }
	}
	mut amb_proj := inspect.parse_project(sample_pin(), amb_inputs, sample_source_limits())!
	defer {
		amb_proj.destroy()
	}
	mut amb_inv := scan_project(&amb_proj, limits)!
	defer {
		amb_inv.destroy()
	}
	assert amb_inv.asset_count() == 0
	assert amb_inv.unknown_count() == 1
}

fn test_modern_crypto_imports_keep_unresolved_suites_and_modes_unknown() ! {
	inputs := [
		inspect.SourceInput{
			path:    'modern.v'
			content: 'module modern
import x.crypto.chacha20poly1305 as aead
import x.crypto.curve25519
import crypto.x25519
import x.crypto.mldsa
import x.crypto.slhdsa
import x.crypto.hpke
import crypto.sha3
import vpqc.hybrid.hpke
import vpqc.kem
import crypto.aes
import crypto.x509
import vpqc_tools
'
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut project := inspect.parse_project(sample_pin(), inputs, sample_source_limits())!
	defer {
		project.destroy()
	}
	limits := InventoryLimits{
		max_assets:     3
		max_unknowns:   8
		max_json_bytes: 16384
	}
	mut inv := scan_project(&project, limits)!
	defer {
		inv.destroy()
	}
	assert !inv.is_exhaustive_scan()
	assert inv.asset_count() == 3
	chacha := inv.asset_at(0)!
	assert chacha.symbol == 'x.crypto.chacha20poly1305'
	assert chacha.algorithm == .chacha20_poly1305
	assert chacha.role == .aead
	assert chacha.source_evidence == 'import'
	agreement := ['x.crypto.curve25519', 'crypto.x25519']!
	for i, path in agreement {
		asset := inv.asset_at(i + 1)!
		assert asset.symbol == path
		assert asset.algorithm == .x25519
		assert asset.role == .key_agreement
		assert asset.quantum_status == .quantum_vulnerable
	}
	unresolved := [
		'x.crypto.mldsa',
		'x.crypto.slhdsa',
		'x.crypto.hpke',
		'crypto.sha3',
		'vpqc.hybrid.hpke',
		'vpqc.kem',
		'crypto.aes',
		'crypto.x509',
	]!
	reason_fragments := ['parameter set', 'parameter set', 'HPKE suite', 'SHA-3 or SHAKE',
		'vpqc construction', 'vpqc construction', 'AES mode and key size', 'trust chain']!
	assert inv.unknown_count() == unresolved.len
	for i, path in unresolved {
		asset := inv.unknown_at(i)!
		assert asset.symbol == path
		assert asset.line == i + 5
		assert asset.reason.contains(reason_fragments[i])
	}
	cbom := inv.export_cbom_json(limits)!
	defer {
		unsafe { cbom.free() }
	}
	check_cbom_json(cbom)!
	assert cbom.contains('"algorithm":"x25519"')
	assert cbom.contains('"role":"key_agreement"')
	assert !cbom.contains('"bomFormat"')
	for years in [9, 10]! {
		mut plan := inv.build_migration_plan(RetentionPolicy{
			data_retention_years:       years
			harvest_risk_horizon_years: 10
		})!
		assert plan.item_count() == 2
		for i in 0 .. plan.item_count() {
			item := plan.item_at(i)!
			assert item.current_alg == .x25519
			assert item.target_pqc == .ml_kem_768
			assert item.readiness == if years == 10 { .ready } else { .not_needed }
		}
		plan.destroy()
	}
}

fn test_inventory_fail_closed_limits_and_uninit() {
	uninit := inspect.Project{}
	limits := InventoryLimits{
		max_assets:     10
		max_unknowns:   10
		max_json_bytes: 4096
	}
	if _ := scan_project(&uninit, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut proj := make_sample_project()!
	defer {
		proj.destroy()
	}
	if _ := scan_project(&proj, InventoryLimits{
		max_assets:     1
		max_unknowns:   10
		max_json_bytes: 4096
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn sample_digest(tag string) inspect.Digest {
	b := tag.bytes()
	d := inspect.sha256_bytes(b)
	unsafe { b.free() }
	return d
}

fn default_diff_limits() InventoryLimits {
	return InventoryLimits{
		max_assets:     128
		max_unknowns:   128
		max_json_bytes: 16384
	}
}

fn test_new_inventory_validation_fail_closed() ! {
	dig := sample_digest('inv-validate')
	lim := default_diff_limits()

	// Invalid digest fails closed.
	if mut bad := new_inventory(inspect.Digest{}, []CryptoAsset{}, []UnknownAsset{}, lim) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Unset enum / empty provenance fails closed without leaks.
	bad_assets := [
		CryptoAsset{
			path:            'a.v'
			line:            1
			symbol:          'crypto.sha256'
			algorithm:       .sha256
			role:            .hash
			quantum_status:  .quantum_safe
			source_evidence: ''
		},
	]
	defer {
		unsafe { (&array(&bad_assets)).free() }
	}
	if mut bad := new_inventory(dig, bad_assets, []UnknownAsset{}, lim) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	bad_unknowns := [
		UnknownAsset{
			path:   'a.v'
			line:   -1
			symbol: 'C.EVP_Init'
			reason: 'ffi'
		},
	]
	defer {
		unsafe { (&array(&bad_unknowns)).free() }
	}
	if mut bad := new_inventory(dig, []CryptoAsset{}, bad_unknowns, lim) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Exceeding limits fails closed.
	good_assets := [
		CryptoAsset{
			path:            'a.v'
			line:            1
			symbol:          'crypto.sha256'
			algorithm:       .sha256
			role:            .hash
			quantum_status:  .quantum_safe
			source_evidence: 'import'
		},
		CryptoAsset{
			path:            'b.v'
			line:            2
			symbol:          'crypto.ed25519'
			algorithm:       .ed25519
			role:            .signature
			quantum_status:  .quantum_vulnerable
			source_evidence: 'import'
		},
	]
	defer {
		unsafe { (&array(&good_assets)).free() }
	}
	if mut bad := new_inventory(dig, good_assets, []UnknownAsset{}, InventoryLimits{
		max_assets:     1
		max_unknowns:   8
		max_json_bytes: 1024
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_diff_inventories_empty_identical_and_non_mutating() ! {
	dig_a := sample_digest('before-empty')
	dig_b := sample_digest('after-empty')
	lim := default_diff_limits()

	// Empty vs empty.
	mut e1 := new_inventory(dig_a, []CryptoAsset{}, []UnknownAsset{}, lim)!
	defer {
		e1.destroy()
	}
	mut e2 := new_inventory(dig_b, []CryptoAsset{}, []UnknownAsset{}, lim)!
	defer {
		e2.destroy()
	}
	mut de := diff_inventories(&e1, &e2)!
	defer {
		de.destroy()
	}
	assert de.is_valid()
	assert de.is_empty()
	assert !de.infers_rename_identity()
	assert de.before_digest().equal(dig_a)
	assert de.after_digest().equal(dig_b)
	assert de.added_asset_count() == 0
	assert de.removed_asset_count() == 0
	assert de.unchanged_asset_count() == 0
	assert de.added_unknown_count() == 0
	assert de.removed_unknown_count() == 0
	assert de.unchanged_unknown_count() == 0

	// Identical multisets in opposite input order: must be empty and NOT mutate inputs.
	assets_fwd := [
		CryptoAsset{
			path:            'z.v'
			line:            10
			symbol:          'crypto.md5'
			algorithm:       .legacy_md5
			role:            .hash
			quantum_status:  .legacy_broken
			source_evidence: 'import'
		},
		CryptoAsset{
			path:            'a.v'
			line:            3
			symbol:          'crypto.ed25519'
			algorithm:       .ed25519
			role:            .signature
			quantum_status:  .quantum_vulnerable
			source_evidence: 'import'
		},
	]
	assets_rev := [assets_fwd[1], assets_fwd[0]]
	unknowns_fwd := [
		UnknownAsset{
			path:   'z.v'
			line:   20
			symbol: 'C.EVP_DigestInit_ex'
			reason: 'external C FFI crypto declaration'
		},
		UnknownAsset{
			path:   'a.v'
			line:   5
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
	]
	unknowns_rev := [unknowns_fwd[1], unknowns_fwd[0]]
	defer {
		unsafe {
			(&array(&assets_fwd)).free()
			(&array(&assets_rev)).free()
			(&array(&unknowns_fwd)).free()
			(&array(&unknowns_rev)).free()
		}
	}
	mut inv1 := new_inventory(dig_a, assets_fwd, unknowns_fwd, lim)!
	defer {
		inv1.destroy()
	}
	mut inv2 := new_inventory(dig_b, assets_rev, unknowns_rev, lim)!
	defer {
		inv2.destroy()
	}
	mut d_id := diff_inventories(&inv1, &inv2)!
	assert d_id.is_valid()
	assert d_id.is_empty()
	assert d_id.unchanged_asset_count() == 2
	assert d_id.unchanged_unknown_count() == 2
	// Inputs remain in exact original order.
	assert inv1.asset_at(0)!.path == 'z.v'
	assert inv1.asset_at(1)!.path == 'a.v'
	assert inv2.asset_at(0)!.path == 'a.v'
	assert inv2.asset_at(1)!.path == 'z.v'
	assert inv1.unknown_at(0)!.path == 'z.v'
	assert inv1.unknown_at(1)!.path == 'a.v'
	assert inv2.unknown_at(0)!.path == 'a.v'
	assert inv2.unknown_at(1)!.path == 'z.v'
	// Idempotent destroy.
	d_id.destroy()
	d_id.destroy()
	assert !d_id.is_valid()
	assert !d_id.is_empty()

	// End-to-end scan_project -> diff_inventories parity.
	mut proj1 := make_sample_project()!
	defer {
		proj1.destroy()
	}
	s2_inputs := [
		inspect.SourceInput{
			path:    'app.v'
			content: 'module app\n\nimport crypto.sha256\nimport crypto.ed25519\nimport crypto.custom_legacy\n\nfn run() {\n\t_ = ed25519.new_key()\n}\n'
		},
	]
	defer {
		unsafe { s2_inputs.free() }
	}
	mut proj2 := inspect.parse_project(sample_pin(), s2_inputs, sample_source_limits())!
	defer {
		proj2.destroy()
	}
	mut s_inv1 := scan_project(&proj1, lim)!
	defer {
		s_inv1.destroy()
	}
	mut s_inv2 := scan_project(&proj2, lim)!
	defer {
		s_inv2.destroy()
	}
	mut s_diff := diff_inventories(&s_inv1, &s_inv2)!
	defer {
		s_diff.destroy()
	}
	assert s_diff.removed_asset_count() == 1
	assert s_diff.removed_asset_at(0)!.algorithm == .legacy_md5
	assert s_diff.added_asset_count() == 1
	assert s_diff.added_asset_at(0)!.algorithm == .sha256
	assert s_diff.unchanged_asset_count() == 1
	assert s_diff.removed_unknown_count() == 1
	assert s_diff.added_unknown_count() == 0
	assert s_diff.unchanged_unknown_count() == 1
}

fn test_diff_inventories_provenance_duplicates_and_moves() ! {
	dig := sample_digest('diff-prov')
	lim := default_diff_limits()

	// 1. Same site/symbol with different source_evidence and UnknownAsset.reason must be distinct.
	a_before := [
		CryptoAsset{
			path:            'app.v'
			line:            10
			symbol:          'crypto.ed25519'
			algorithm:       .ed25519
			role:            .signature
			quantum_status:  .quantum_vulnerable
			source_evidence: 'import'
		},
		// Duplicate multiplicity: 3 copies in before, 1 in after -> 2 removed, 1 unchanged.
		CryptoAsset{
			path:            'dup.v'
			line:            5
			symbol:          'ml_kem_768'
			algorithm:       .ml_kem_768
			role:            .kem
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
		CryptoAsset{
			path:            'dup.v'
			line:            5
			symbol:          'ml_kem_768'
			algorithm:       .ml_kem_768
			role:            .kem
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
		CryptoAsset{
			path:            'dup.v'
			line:            5
			symbol:          'ml_kem_768'
			algorithm:       .ml_kem_768
			role:            .kem
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
		// Moved asset: old.v:4 -> new.v:12 (represented explicitly as remove+add).
		CryptoAsset{
			path:            'old.v'
			line:            4
			symbol:          'crypto.md5'
			algorithm:       .legacy_md5
			role:            .hash
			quantum_status:  .legacy_broken
			source_evidence: 'import'
		},
	]
	a_after := [
		CryptoAsset{
			path:            'app.v'
			line:            10
			symbol:          'crypto.ed25519'
			algorithm:       .ed25519
			role:            .signature
			quantum_status:  .quantum_vulnerable
			source_evidence: 'call'
		},
		CryptoAsset{
			path:            'dup.v'
			line:            5
			symbol:          'ml_kem_768'
			algorithm:       .ml_kem_768
			role:            .kem
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
		CryptoAsset{
			path:            'new.v'
			line:            12
			symbol:          'crypto.md5'
			algorithm:       .legacy_md5
			role:            .hash
			quantum_status:  .legacy_broken
			source_evidence: 'import'
		},
		// Duplicate added multiplicity: 0 in before, 2 in after -> 2 added.
		CryptoAsset{
			path:            'added.v'
			line:            7
			symbol:          'aes_256_gcm'
			algorithm:       .aes_256_gcm
			role:            .aead
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
		CryptoAsset{
			path:            'added.v'
			line:            7
			symbol:          'aes_256_gcm'
			algorithm:       .aes_256_gcm
			role:            .aead
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
	]
	u_before := [
		UnknownAsset{
			path:   'ffi.v'
			line:   8
			symbol: 'C.EVP_DigestInit_ex'
			reason: 'external C FFI crypto declaration'
		},
		UnknownAsset{
			path:   'dup_u.v'
			line:   3
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
		UnknownAsset{
			path:   'dup_u.v'
			line:   3
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
	]
	u_after := [
		UnknownAsset{
			path:   'ffi.v'
			line:   8
			symbol: 'C.EVP_DigestInit_ex'
			reason: 'external C FFI crypto call'
		},
		UnknownAsset{
			path:   'dup_u.v'
			line:   3
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
		UnknownAsset{
			path:   'dup_u.v'
			line:   3
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
		UnknownAsset{
			path:   'dup_u.v'
			line:   3
			symbol: 'crypto.aes'
			reason: 'unrecognized crypto import'
		},
	]
	defer {
		unsafe {
			(&array(&a_before)).free()
			(&array(&a_after)).free()
			(&array(&u_before)).free()
			(&array(&u_after)).free()
		}
	}

	mut inv_b := new_inventory(dig, a_before, u_before, lim)!
	defer {
		inv_b.destroy()
	}
	mut inv_a := new_inventory(dig, a_after, u_after, lim)!
	defer {
		inv_a.destroy()
	}
	mut d := diff_inventories(&inv_b, &inv_a)!
	defer {
		d.destroy()
	}

	assert !d.is_empty()
	assert !d.infers_rename_identity()
	// Assets: unchanged=1 (dup.v), removed=4 (app.v import, 2x dup.v, old.v:4), added=4 (2x added.v, app.v call, new.v:12).
	assert d.unchanged_asset_count() == 1
	assert d.removed_asset_count() == 4
	assert d.added_asset_count() == 4
	// Canonical order on added_assets: added.v (x2), app.v (call), new.v:12.
	assert d.added_asset_at(0)!.path == 'added.v'
	assert d.added_asset_at(1)!.path == 'added.v'
	assert d.added_asset_at(2)!.path == 'app.v'
	assert d.added_asset_at(2)!.source_evidence == 'call'
	assert d.added_asset_at(3)!.path == 'new.v'
	assert d.added_asset_at(3)!.line == 12
	// Canonical order on removed_assets: app.v (import), dup.v (x2), old.v:4.
	assert d.removed_asset_at(0)!.path == 'app.v'
	assert d.removed_asset_at(0)!.source_evidence == 'import'
	assert d.removed_asset_at(1)!.path == 'dup.v'
	assert d.removed_asset_at(2)!.path == 'dup.v'
	assert d.removed_asset_at(3)!.path == 'old.v'
	assert d.removed_asset_at(3)!.line == 4

	// Unknowns: unchanged=2 (dup_u.v), removed=1 (ffi.v decl), added=2 (dup_u.v x1, ffi.v call).
	assert d.unchanged_unknown_count() == 2
	assert d.removed_unknown_count() == 1
	assert d.added_unknown_count() == 2
	assert d.removed_unknown_at(0)!.reason == 'external C FFI crypto declaration'
	assert d.added_unknown_at(0)!.path == 'dup_u.v'
	assert d.added_unknown_at(1)!.path == 'ffi.v'
	assert d.added_unknown_at(1)!.reason == 'external C FFI crypto call'
}

fn test_diff_inventories_fail_closed_and_bounds() ! {
	dig := sample_digest('fail-closed')
	lim := default_diff_limits()
	mut valid := new_inventory(dig, []CryptoAsset{}, []UnknownAsset{}, lim)!
	defer {
		valid.destroy()
	}
	uninit := CryptoInventory{}

	if mut d := diff_inventories(&uninit, &valid) {
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if mut d := diff_inventories(&valid, &uninit) {
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	empty_diff := InventoryDiff{}
	assert !empty_diff.is_valid()
	assert !empty_diff.is_empty()
	if _ := empty_diff.added_asset_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut d := diff_inventories(&valid, &valid)!
	defer {
		d.destroy()
	}
	if _ := d.added_asset_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := d.removed_unknown_at(-1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
}

fn diff_worker(before &CryptoInventory, after &CryptoInventory, rounds int) int {
	for _ in 0 .. rounds {
		mut d := diff_inventories(before, after) or {
			errors.destroy_error(err)
			return 1
		}
		ok := d.is_valid() && d.added_asset_count() == 1 && d.removed_asset_count() == 1
			&& d.unchanged_asset_count() == 1 && d.added_unknown_count() == 1
			&& d.removed_unknown_count() == 1
		d.destroy()
		if !ok {
			return 2
		}
	}
	return 0
}

fn test_diff_inventories_concurrent_reads_tsan() ! {
	dig := sample_digest('tsan-diff')
	lim := default_diff_limits()
	ab := [
		CryptoAsset{
			path:            'a.v'
			line:            1
			symbol:          'crypto.sha256'
			algorithm:       .sha256
			role:            .hash
			quantum_status:  .quantum_safe
			source_evidence: 'import'
		},
		CryptoAsset{
			path:            'b.v'
			line:            2
			symbol:          'crypto.md5'
			algorithm:       .legacy_md5
			role:            .hash
			quantum_status:  .legacy_broken
			source_evidence: 'import'
		},
	]
	aa := [
		CryptoAsset{
			path:            'a.v'
			line:            1
			symbol:          'crypto.sha256'
			algorithm:       .sha256
			role:            .hash
			quantum_status:  .quantum_safe
			source_evidence: 'import'
		},
		CryptoAsset{
			path:            'c.v'
			line:            3
			symbol:          'ml_kem_768'
			algorithm:       .ml_kem_768
			role:            .kem
			quantum_status:  .quantum_safe
			source_evidence: 'call'
		},
	]
	ub := [
		UnknownAsset{
			path:   'x.v'
			line:   4
			symbol: 'C.EVP_Init'
			reason: 'external C FFI crypto declaration'
		},
	]
	ua := [
		UnknownAsset{
			path:   'x.v'
			line:   4
			symbol: 'C.EVP_Init'
			reason: 'external C FFI crypto call'
		},
	]
	defer {
		unsafe {
			(&array(&ab)).free()
			(&array(&aa)).free()
			(&array(&ub)).free()
			(&array(&ua)).free()
		}
	}
	mut inv_b := &CryptoInventory{}
	inv_b_val := new_inventory(dig, ab, ub, lim) or {
		unsafe { free(inv_b) }
		return err
	}
	unsafe {
		*inv_b = inv_b_val
	}
	defer {
		inv_b.destroy()
		unsafe { free(inv_b) }
	}
	mut inv_a := &CryptoInventory{}
	inv_a_val := new_inventory(dig, aa, ua, lim) or {
		unsafe { free(inv_a) }
		return err
	}
	unsafe {
		*inv_a = inv_a_val
	}
	defer {
		inv_a.destroy()
		unsafe { free(inv_a) }
	}
	mut threads := []thread int{cap: 4}
	unsafe { threads.flags.set(.noslices) }
	defer {
		unsafe { threads.free() }
	}
	for _ in 0 .. 4 {
		threads << spawn diff_worker(inv_b, inv_a, 16)
	}
	mut results := []int{len: 4, cap: 4}
	defer {
		unsafe { results.free() }
	}
	for i := 0; i < threads.len; i++ {
		results[i] = threads[i].wait()
	}
	for res in results {
		assert res == 0
	}
}
