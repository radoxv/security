module main

import base.context as bctx
import base.errors
import drift_v
import inspect
import math
import security.privacy_compute
import x.json2

fn pc_drift_selftest(_ voidptr) ! {
	return
}

fn pc_drift_eval(_ voidptr, mut ctx bctx.Context, _ privacy_compute.ProtocolSpec, _ string, input_ct []u8, mut dst []u8) !int {
	ctx.check()!
	for i := 0; i < input_ct.len; i++ {
		dst[i] = input_ct[i] ^ u8(0x33)
	}
	return input_ct.len
}

fn run_privacy_compute_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	match op {
		'pc_budget_seq_and_parallel' {
			mut b := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
				max_epsilon: 2.0
				max_delta:   0.001
			})!
			defer {
				b.destroy()
			}
			b.spend_sequential(0.5, 0.0001)!
			mut parts := []privacy_compute.DisjointPartitionSpend{cap: 2}
			unsafe { parts.flags.set(.noslices) }
			parts << privacy_compute.DisjointPartitionSpend{
				partition_id: 'p1'
				epsilon:      0.3
				delta:        0.0001
			}
			parts << privacy_compute.DisjointPartitionSpend{
				partition_id: 'p2'
				epsilon:      0.8
				delta:        0.0002
			}
			defer {
				unsafe { parts.free() }
			}
			b.spend_parallel_batch(parts)!
			int_out = i64(math.round(b.spent_epsilon() * 100.0))
			bool_out = b.is_exhausted()
		}
		'pc_budget_overspend_atomic' {
			mut b := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
				max_epsilon: 1.0
				max_delta:   0.001
			})!
			defer {
				b.destroy()
			}
			b.spend_sequential(0.8, 0.0001)!
			if _ := b.spend_sequential(0.5, 0.0001) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(math.round(b.spent_epsilon() * 100.0))
		}
		'pc_budget_reject_nan' {
			mut b := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
				max_epsilon: 1.0
				max_delta:   0.001
			})!
			defer {
				b.destroy()
			}
			if _ := b.spend_sequential(math.nan(), 0.0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_mpc_single_participant_rejected' {
			spec := privacy_compute.ProtocolSpec{
				name:              'mpc-sum'
				mechanism:         .mpc
				threat_model:      .semi_honest
				participants:      1
				parameter_set:     'spdz-128'
				disclosed_leakage: 'output-only'
			}
			if _ := spec.validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_accuracy_report' {
			mut refr := []f64{cap: 4}
			mut noisy := []f64{cap: 4}
			unsafe {
				refr.flags.set(.noslices)
				noisy.flags.set(.noslices)
			}
			refr << 10.0
			refr << 20.0
			refr << 30.0
			refr << 40.0
			noisy << 11.0
			noisy << 19.0
			noisy << 32.0
			noisy << 38.0
			defer {
				unsafe {
					refr.free()
					noisy.free()
				}
			}
			rep := privacy_compute.compute_accuracy_report(refr, noisy)!
			int_out = i64(rep.sample_count)
			bool_out = math.abs(rep.mean_abs_error - 1.5) < 1e-12
				&& math.abs(rep.max_abs_error - 2.0) < 1e-12
				&& math.abs(rep.rmse - math.sqrt(2.5)) < 1e-12 && math.abs(rep.bias) < 1e-12
		}
		'pc_provider_evaluate_ok' {
			mut pdata := []u8{len: 4, cap: 4, init: u8(0x11)}
			mut ct := []u8{len: 4, cap: 4, init: u8(0x22)}
			unsafe {
				pdata.flags.set(.noslices)
				ct.flags.set(.noslices)
			}
			defer {
				unsafe {
					pdata.free()
					ct.free()
				}
			}
			pdig := inspect.sha256_bytes(pdata)
			prov := privacy_compute.open_provider(privacy_compute.PrivacyComputeProviderRef{
				self:                      unsafe { nil }
				provider_id:               'ext-fhe'
				mechanism:                 .fhe
				accepted_parameter_digest: pdig
				accepted_format_tag:       'bfv-v1'
				max_in_bytes:              64
				max_out_bytes:             64
				eval_fn:                   pc_drift_eval
				self_test_fn:              pc_drift_selftest
			})!
			mut ev := privacy_compute.new_encrypted_value('ext-fhe', pdig, 'bfv-v1',
				ct, 64)!
			defer {
				ev.destroy()
			}
			spec := privacy_compute.ProtocolSpec{
				name:              'add'
				mechanism:         .fhe
				threat_model:      .semi_honest
				participants:      2
				parameter_set:     'bfv-128'
				disclosed_leakage: 'size'
			}
			mut bctx_bg := bctx.background()
			mut out := prov.evaluate(mut bctx_bg, spec, 'add', &ev)!
			defer {
				out.destroy()
			}
			int_out = i64(out.ciphertext.len)
			bool_out = privacy_compute.has_builtin_production_fhe()
		}
		'pc_provider_protocol_mismatch' {
			mut pdata := []u8{len: 4, cap: 4, init: u8(0x11)}
			mut ct := []u8{len: 4, cap: 4, init: u8(0x22)}
			unsafe {
				pdata.flags.set(.noslices)
				ct.flags.set(.noslices)
			}
			defer {
				unsafe {
					pdata.free()
					ct.free()
				}
			}
			pdig := inspect.sha256_bytes(pdata)
			prov := privacy_compute.open_provider(privacy_compute.PrivacyComputeProviderRef{
				self:                      unsafe { nil }
				provider_id:               'ext-fhe'
				mechanism:                 .fhe
				accepted_parameter_digest: pdig
				accepted_format_tag:       'bfv-v1'
				max_in_bytes:              64
				max_out_bytes:             64
				eval_fn:                   pc_drift_eval
				self_test_fn:              pc_drift_selftest
			})!
			mut ev := privacy_compute.new_encrypted_value('ext-fhe', pdig, 'bfv-v1',
				ct, 64)!
			defer {
				ev.destroy()
			}
			spec := privacy_compute.ProtocolSpec{
				name:              'mpc'
				mechanism:         .mpc
				threat_model:      .semi_honest
				participants:      2
				parameter_set:     'spdz'
				disclosed_leakage: 'size'
			}
			mut bctx_bg := bctx.background()
			if mut out := prov.evaluate(mut bctx_bg, spec, 'add', &ev) {
				out.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_provider_canceled' {
			mut pdata := []u8{len: 4, cap: 4, init: u8(0x11)}
			mut ct := []u8{len: 4, cap: 4, init: u8(0x22)}
			unsafe {
				pdata.flags.set(.noslices)
				ct.flags.set(.noslices)
			}
			defer {
				unsafe {
					pdata.free()
					ct.free()
				}
			}
			pdig := inspect.sha256_bytes(pdata)
			prov := privacy_compute.open_provider(privacy_compute.PrivacyComputeProviderRef{
				self:                      unsafe { nil }
				provider_id:               'ext-fhe'
				mechanism:                 .fhe
				accepted_parameter_digest: pdig
				accepted_format_tag:       'bfv-v1'
				max_in_bytes:              64
				max_out_bytes:             64
				eval_fn:                   pc_drift_eval
				self_test_fn:              pc_drift_selftest
			})!
			mut ev := privacy_compute.new_encrypted_value('ext-fhe', pdig, 'bfv-v1',
				ct, 64)!
			defer {
				ev.destroy()
			}
			spec := privacy_compute.ProtocolSpec{
				name:              'add'
				mechanism:         .fhe
				threat_model:      .semi_honest
				participants:      2
				parameter_set:     'bfv-128'
				disclosed_leakage: 'size'
			}
			mut root_ctx := bctx.background()
			mut cctx, mut cancel := bctx.with_cancel_bounded(mut root_ctx, 4, 4)!
			defer {
				cctx.destroy()
				cancel.close()
			}
			cancel.cancel()
			if mut out := prov.evaluate(mut cctx, spec, 'add', &ev) {
				out.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_budget_duplicate_partition' {
			mut b := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
				max_epsilon: 2.0
				max_delta:   0.001
			})!
			defer {
				b.destroy()
			}
			mut parts := []privacy_compute.DisjointPartitionSpend{cap: 2}
			unsafe { parts.flags.set(.noslices) }
			parts << privacy_compute.DisjointPartitionSpend{
				partition_id: 'dup'
				epsilon:      0.3
				delta:        0.0
			}
			parts << privacy_compute.DisjointPartitionSpend{
				partition_id: 'dup'
				epsilon:      0.4
				delta:        0.0
			}
			defer {
				unsafe { parts.free() }
			}
			if _ := b.spend_parallel_batch(parts) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_budget_pure_dp_rejects_delta' {
			mut b := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
				max_epsilon: 1.0
				max_delta:   0.0
			})!
			defer {
				b.destroy()
			}
			if _ := b.spend_sequential(0.1, 1e-6) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pc_provider_param_digest_mismatch' {
			mut pdata1 := []u8{len: 4, cap: 4, init: u8(0x11)}
			mut pdata2 := []u8{len: 4, cap: 4, init: u8(0x99)}
			mut ct := []u8{len: 4, cap: 4, init: u8(0x22)}
			unsafe {
				pdata1.flags.set(.noslices)
				pdata2.flags.set(.noslices)
				ct.flags.set(.noslices)
			}
			defer {
				unsafe {
					pdata1.free()
					pdata2.free()
					ct.free()
				}
			}
			pdig1 := inspect.sha256_bytes(pdata1)
			pdig2 := inspect.sha256_bytes(pdata2)
			prov := privacy_compute.open_provider(privacy_compute.PrivacyComputeProviderRef{
				self:                      unsafe { nil }
				provider_id:               'ext-fhe'
				mechanism:                 .fhe
				accepted_parameter_digest: pdig1
				accepted_format_tag:       'bfv-v1'
				max_in_bytes:              64
				max_out_bytes:             64
				eval_fn:                   pc_drift_eval
				self_test_fn:              pc_drift_selftest
			})!
			mut ev := privacy_compute.new_encrypted_value('ext-fhe', pdig2, 'bfv-v1',
				ct, 64)!
			defer {
				ev.destroy()
			}
			spec := privacy_compute.ProtocolSpec{
				name:              'add'
				mechanism:         .fhe
				threat_model:      .semi_honest
				participants:      2
				parameter_set:     'bfv-128'
				disclosed_leakage: 'size'
			}
			mut bctx_bg := bctx.background()
			if mut out := prov.evaluate(mut bctx_bg, spec, 'add', &ev) {
				out.destroy()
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
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_privacy_compute_contract() ! {
	cases := [
		'privacy-budget-sequential-and-parallel-batch-exact',
		'privacy-budget-overspend-fails-atomic',
		'privacy-budget-rejects-nan-and-inf',
		'mpc-protocol-requires-two-participants-and-leakage-disclosure',
		'accuracy-report-matches-independent-oracle',
		'provider-evaluates-matching-protocol-and-discloses-no-builtin-fhe',
		'provider-rejects-mechanism-mismatch',
		'provider-rejects-canceled-context',
		'parallel-batch-duplicate-partition-id-rejected',
		'pure-dp-zero-delta-rejects-positive-delta',
		'provider-rejects-encrypted-value-parameter-digest-mismatch',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-privacy-compute'
		test:     'tools.drift.tests.security_privacy_compute_drift_test#test_security_privacy_compute_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_privacy_compute_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
