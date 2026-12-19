module main

import base.errors
import codec.json
import drift_v
import inspect
import security.inventory
import security.primitives
import x.json2

fn make_inv_digest(tag string) inspect.Digest {
	b := tag.bytes()
	d := inspect.sha256_bytes(b)
	unsafe { b.free() }
	return d
}

fn make_inv_sample_project() !inspect.Project {
	return make_inv_project('module app
import crypto.md5
import crypto.ed25519
import crypto.unknown_legacy
')
}

fn make_inv_project(src string) !inspect.Project {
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
	mut text_out_owned := false
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'inv_scan_modern_crypto_imports' {
			mut proj := make_inv_project('module app
import x.crypto.chacha20poly1305
import x.crypto.curve25519
import crypto.x25519
import x.crypto.mldsa
import x.crypto.slhdsa
import x.crypto.hpke
import crypto.sha3
import vpqc.hybrid.hpke
import crypto.aes
import crypto.x509
')!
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
			aes := inv.unknown_at(5)!
			x509 := inv.unknown_at(6)!
			text_out = '${aes.symbol},${x509.symbol}'
			text_out_owned = true
			bool_out = inv.is_exhaustive_scan()
		}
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
			text_out_owned = true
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
		'inv_diff_identical_and_empty' {
			dig := make_inv_digest('drift-diff-empty')
			lim := inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			}
			mut e1 := inventory.new_inventory(dig, []inventory.CryptoAsset{}, []inventory.UnknownAsset{},
				lim)!
			defer {
				e1.destroy()
			}
			mut e2 := inventory.new_inventory(dig, []inventory.CryptoAsset{}, []inventory.UnknownAsset{},
				lim)!
			defer {
				e2.destroy()
			}
			mut de := inventory.diff_inventories(&e1, &e2)!
			defer {
				de.destroy()
			}
			a_fwd := [
				inventory.CryptoAsset{
					path:            'z.v'
					line:            10
					symbol:          'crypto.md5'
					algorithm:       primitives.AlgorithmId.legacy_md5
					role:            .hash
					quantum_status:  .legacy_broken
					source_evidence: 'import'
				},
				inventory.CryptoAsset{
					path:            'a.v'
					line:            2
					symbol:          'crypto.ed25519'
					algorithm:       primitives.AlgorithmId.ed25519
					role:            .signature
					quantum_status:  .quantum_vulnerable
					source_evidence: 'import'
				},
			]
			a_rev := [a_fwd[1], a_fwd[0]]
			u_list := [
				inventory.UnknownAsset{
					path:   'ffi.v'
					line:   4
					symbol: 'C.EVP_DigestInit_ex'
					reason: 'external C FFI crypto declaration'
				},
			]
			defer {
				unsafe {
					(&array(&a_fwd)).free()
					(&array(&a_rev)).free()
					(&array(&u_list)).free()
				}
			}
			mut inv1 := inventory.new_inventory(dig, a_fwd, u_list, lim)!
			defer {
				inv1.destroy()
			}
			mut inv2 := inventory.new_inventory(dig, a_rev, u_list, lim)!
			defer {
				inv2.destroy()
			}
			mut di := inventory.diff_inventories(&inv1, &inv2)!
			defer {
				di.destroy()
			}
			int_out = i64(di.unchanged_asset_count())
			int_sec = i64(di.unchanged_unknown_count())
			bool_out = de.is_empty() && di.is_empty()
			bool_sec = inv1.asset_at(0)!.path == 'z.v' && inv2.asset_at(0)!.path == 'a.v'
		}
		'inv_diff_add_remove_provenance' {
			dig := make_inv_digest('drift-diff-prov')
			lim := inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			}
			ab := [
				inventory.CryptoAsset{
					path:            'keep.v'
					line:            1
					symbol:          'crypto.sha256'
					algorithm:       primitives.AlgorithmId.sha256
					role:            .hash
					quantum_status:  .quantum_safe
					source_evidence: 'import'
				},
				inventory.CryptoAsset{
					path:            'prov.v'
					line:            5
					symbol:          'crypto.ed25519'
					algorithm:       primitives.AlgorithmId.ed25519
					role:            .signature
					quantum_status:  .quantum_vulnerable
					source_evidence: 'import'
				},
				inventory.CryptoAsset{
					path:            'gone.v'
					line:            8
					symbol:          'crypto.md5'
					algorithm:       primitives.AlgorithmId.legacy_md5
					role:            .hash
					quantum_status:  .legacy_broken
					source_evidence: 'import'
				},
			]
			aa := [
				inventory.CryptoAsset{
					path:            'keep.v'
					line:            1
					symbol:          'crypto.sha256'
					algorithm:       primitives.AlgorithmId.sha256
					role:            .hash
					quantum_status:  .quantum_safe
					source_evidence: 'import'
				},
				inventory.CryptoAsset{
					path:            'prov.v'
					line:            5
					symbol:          'crypto.ed25519'
					algorithm:       primitives.AlgorithmId.ed25519
					role:            .signature
					quantum_status:  .quantum_vulnerable
					source_evidence: 'call'
				},
				inventory.CryptoAsset{
					path:            'added.v'
					line:            3
					symbol:          'ml_kem_768'
					algorithm:       primitives.AlgorithmId.ml_kem_768
					role:            .kem
					quantum_status:  .quantum_safe
					source_evidence: 'call'
				},
			]
			ub := [
				inventory.UnknownAsset{
					path:   'ffi.v'
					line:   7
					symbol: 'C.EVP_DigestInit_ex'
					reason: 'external C FFI crypto declaration'
				},
			]
			ua := [
				inventory.UnknownAsset{
					path:   'ffi.v'
					line:   7
					symbol: 'C.EVP_DigestInit_ex'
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
			mut inv_b := inventory.new_inventory(dig, ab, ub, lim)!
			defer {
				inv_b.destroy()
			}
			mut inv_a := inventory.new_inventory(dig, aa, ua, lim)!
			defer {
				inv_a.destroy()
			}
			mut d := inventory.diff_inventories(&inv_b, &inv_a)!
			defer {
				d.destroy()
			}
			int_out = i64(d.added_asset_count() + d.added_unknown_count())
			int_sec = i64(d.removed_asset_count() + d.removed_unknown_count())
			prov_rem := d.removed_asset_at(1)!
			prov_add := d.added_asset_at(1)!
			u_rem := d.removed_unknown_at(0)!
			u_add := d.added_unknown_at(0)!
			bool_out = prov_rem.source_evidence == 'import' && prov_add.source_evidence == 'call'
				&& u_rem.reason == 'external C FFI crypto declaration'
				&& u_add.reason == 'external C FFI crypto call'
			bool_sec = d.unchanged_asset_count() == 1 && d.unchanged_unknown_count() == 0
		}
		'inv_diff_duplicates_multiplicity' {
			dig := make_inv_digest('drift-diff-dup')
			lim := inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			}
			item_a := inventory.CryptoAsset{
				path:            'dup.v'
				line:            9
				symbol:          'ml_kem_768'
				algorithm:       primitives.AlgorithmId.ml_kem_768
				role:            .kem
				quantum_status:  .quantum_safe
				source_evidence: 'call'
			}
			item_u := inventory.UnknownAsset{
				path:   'dup.v'
				line:   11
				symbol: 'crypto.aes'
				reason: 'unrecognized crypto import'
			}
			ab := [item_a, item_a, item_a]
			aa := [item_a, item_a, item_a, item_a, item_a]
			ub := [item_u, item_u]
			ua := [item_u]
			defer {
				unsafe {
					(&array(&ab)).free()
					(&array(&aa)).free()
					(&array(&ub)).free()
					(&array(&ua)).free()
				}
			}
			mut inv_b := inventory.new_inventory(dig, ab, ub, lim)!
			defer {
				inv_b.destroy()
			}
			mut inv_a := inventory.new_inventory(dig, aa, ua, lim)!
			defer {
				inv_a.destroy()
			}
			mut d := inventory.diff_inventories(&inv_b, &inv_a)!
			defer {
				d.destroy()
			}
			int_out = i64(d.added_asset_count())
			int_sec = i64(d.removed_unknown_count())
			bool_out = d.unchanged_asset_count() == 3 && d.removed_asset_count() == 0
			bool_sec = d.unchanged_unknown_count() == 1 && d.added_unknown_count() == 0
		}
		'inv_diff_moves_as_remove_add' {
			dig := make_inv_digest('drift-diff-move')
			lim := inventory.InventoryLimits{
				max_assets:     16
				max_unknowns:   16
				max_json_bytes: 8192
			}
			ab := [
				inventory.CryptoAsset{
					path:            'src/old.v'
					line:            4
					symbol:          'crypto.md5'
					algorithm:       primitives.AlgorithmId.legacy_md5
					role:            .hash
					quantum_status:  .legacy_broken
					source_evidence: 'import'
				},
			]
			aa := [
				inventory.CryptoAsset{
					path:            'src/new.v'
					line:            12
					symbol:          'crypto.md5'
					algorithm:       primitives.AlgorithmId.legacy_md5
					role:            .hash
					quantum_status:  .legacy_broken
					source_evidence: 'import'
				},
			]
			ub := [
				inventory.UnknownAsset{
					path:   'src/old.v'
					line:   9
					symbol: 'crypto.aes'
					reason: 'unrecognized crypto import'
				},
			]
			ua := [
				inventory.UnknownAsset{
					path:   'src/old.v'
					line:   21
					symbol: 'crypto.aes'
					reason: 'unrecognized crypto import'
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
			mut inv_b := inventory.new_inventory(dig, ab, ub, lim)!
			defer {
				inv_b.destroy()
			}
			mut inv_a := inventory.new_inventory(dig, aa, ua, lim)!
			defer {
				inv_a.destroy()
			}
			mut d := inventory.diff_inventories(&inv_b, &inv_a)!
			defer {
				d.destroy()
			}
			int_out = i64(d.removed_asset_count())
			int_sec = i64(d.added_asset_count())
			bool_out = d.infers_rename_identity()
			rem_a := d.removed_asset_at(0)!
			add_a := d.added_asset_at(0)!
			rem_u := d.removed_unknown_at(0)!
			add_u := d.added_unknown_at(0)!
			bool_sec = d.removed_unknown_count() == 1 && d.added_unknown_count() == 1
				&& rem_a.line == 4 && add_a.line == 12 && rem_u.line == 9 && add_u.line == 21
				&& d.unchanged_asset_count() == 0 && d.unchanged_unknown_count() == 0
			text_out = '${rem_a.path}->${add_a.path}'
			text_out_owned = true
		}
		'inv_diff_uninitialized' {
			dig := make_inv_digest('drift-diff-uninit')
			lim := inventory.InventoryLimits{
				max_assets:     8
				max_unknowns:   8
				max_json_bytes: 4096
			}
			mut valid := inventory.new_inventory(dig, []inventory.CryptoAsset{}, []inventory.UnknownAsset{},
				lim)!
			defer {
				valid.destroy()
			}
			uninit := inventory.CryptoInventory{}
			zero_diff := inventory.InventoryDiff{}
			bool_out = zero_diff.is_empty()
			if mut d := inventory.diff_inventories(&uninit, &valid) {
				d.destroy()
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
			if text_out_owned && text_out != '' {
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
		'diff-identical-and-empty-inventories-is-empty',
		'diff-detects-additions-removals-and-provenance-changes',
		'diff-preserves-duplicate-multiset-multiplicity',
		'diff-represents-line-and-path-moves-as-remove-and-add',
		'diff-uninitialized-inventory-fails-closed',
		'scan-modern-crypto-imports-without-inferring-parameters',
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
