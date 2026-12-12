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
