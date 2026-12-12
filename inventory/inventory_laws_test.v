module inventory

import inspect

fn test_law_deterministic_scan_and_cbom() {
	src := 'module app
import crypto.sha256
import crypto.ed25519
import crypto.weird
'
	inputs := [
		inspect.SourceInput{
			path:    'main.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    '0123456789abcdef0123456789abcdef01234567'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	slimits := inspect.SourceLimits{
		max_files:      8
		max_file_bytes: 32768
		max_tokens:     2048
		max_decls:      128
		max_calls:      256
		max_imports:    64
		max_body_facts: 256
		max_findings:   64
	}
	mut proj := inspect.parse_project(pin, inputs, slimits)!
	defer {
		proj.destroy()
	}
	ilimits := InventoryLimits{
		max_assets:     16
		max_unknowns:   16
		max_json_bytes: 8192
	}
	mut inv1 := scan_project(&proj, ilimits)!
	defer {
		inv1.destroy()
	}
	mut inv2 := scan_project(&proj, ilimits)!
	defer {
		inv2.destroy()
	}
	assert inv1.asset_count() == inv2.asset_count()
	assert inv1.unknown_count() == inv2.unknown_count()
	j1 := inv1.export_cbom_json(ilimits)!
	defer {
		unsafe { j1.free() }
	}
	j2 := inv2.export_cbom_json(ilimits)!
	defer {
		unsafe { j2.free() }
	}
	assert j1 == j2
}

fn test_law_retention_horizon_monotonicity() {
	for h := 1; h <= 20; h++ {
		mut seen_true := false
		for d := 1; d <= 25; d++ {
			rp := RetentionPolicy{
				data_retention_years:       d
				harvest_risk_horizon_years: h
			}
			req := rp.requires_pqc_now()
			if seen_true {
				assert req
			}
			if req {
				seen_true = true
			}
		}
	}
}
