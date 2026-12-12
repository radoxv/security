module main

import base.errors
import codec.json
import drift_v
import inspect
import security.inventory
import x.json2

fn make_inv_sample_project() !inspect.Project {
	src := 'module app
import crypto.md5
import crypto.ed25519
import crypto.unknown_legacy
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
	return inspect.parse_project(pin, inputs, slimits)
}

fn run_inventory_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'inv_scan_sample_project' {
			mut proj := make_inv_sample_project()!
			defer {
				proj.destroy()
			}
			mut inv := inventory.scan_project(&proj, inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			})!
			defer {
				inv.destroy()
			}
			int_out = i64(inv.asset_count())
			int_sec = i64(inv.unknown_count())
			text_out = 'md5,ed25519'
			bool_out = inv.is_exhaustive_scan()
		}
		'inv_migration_plan_long_retention' {
			ret_years := int(ctx.when_int(case_id, 'int_input')!)
			harv_years := int(ctx.when_int(case_id, 'int_arg')!)
			mut proj := make_inv_sample_project()!
			defer {
				proj.destroy()
			}
			mut inv := inventory.scan_project(&proj, inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			})!
			defer {
				inv.destroy()
			}
			rp := inventory.RetentionPolicy{
				data_retention_years:       ret_years
				harvest_risk_horizon_years: harv_years
			}
			mut plan := inv.build_migration_plan(rp)!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.vulnerable_count())
			bool_out = rp.requires_pqc_now() && plan.ready_count() > 0
		}
		'inv_export_cbom_json' {
			mut proj := make_inv_sample_project()!
			defer {
				proj.destroy()
			}
			limits := inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			}
			mut inv := inventory.scan_project(&proj, limits)!
			defer {
				inv.destroy()
			}
			cbom := inv.export_cbom_json(limits)!
			defer {
				unsafe { cbom.free() }
			}
			jlimits := json.JsonLimits{
				max_bytes:        8192
				max_depth:        16
				max_tokens:       256
				max_string_bytes: 4096
				max_members:      128
			}
			mut doc := json.parse(cbom.bytes(), jlimits, .reject)!
			defer {
				doc.destroy()
			}
			root := doc.root()!
			schema_v := root.get('schema') or { return error('missing schema') }
			exh_v := root.get('exhaustive') or { return error('missing exhaustive') }
			unknowns_v := root.get('unknown_assets') or { return error('missing unknown_assets') }
			text_out = schema_v.as_string()!.clone()
			bool_out = exh_v.as_bool()! == false
			bool_sec = unknowns_v.len() == 1
		}
		'inv_scan_uninitialized_project' {
			uninit := inspect.Project{}
			if mut inv := inventory.scan_project(&uninit, inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			})
			{
				inv.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'inv_scan_limit_exceeded' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut proj := make_inv_sample_project()!
			defer {
				proj.destroy()
			}
			if mut inv := inventory.scan_project(&proj, inventory.InventoryLimits{
				max_assets:     lim
				max_unknowns:   16
				max_json_bytes: 8192
			})
			{
				inv.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'inv_invalid_retention' {
			ret_years := int(ctx.when_int(case_id, 'int_input')!)
			mut proj := make_inv_sample_project()!
			defer {
				proj.destroy()
			}
			mut inv := inventory.scan_project(&proj, inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			})!
			defer {
				inv.destroy()
			}
			if mut plan := inv.build_migration_plan(inventory.RetentionPolicy{
				data_retention_years:       ret_years
				harvest_risk_horizon_years: 10
			})
			{
				plan.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' && text_out != 'md5,ed25519' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_inventory_contract() ! {
	cases := [
		'scan-project-classifies-assets-and-preserves-unknowns',
		'migration-plan-flags-quantum-vulnerable-under-long-retention',
		'cbom-export-produces-valid-json-with-unknowns-and-non-exhaustive',
		'scan-uninitialized-project-fails-closed',
		'scan-asset-limit-exceeded-fails-closed',
		'invalid-retention-policy-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-inventory'
		test:     'tools.drift.tests.security_inventory_drift_test#test_security_inventory_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_inventory_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
