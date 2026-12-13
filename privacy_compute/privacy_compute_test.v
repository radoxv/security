module privacy_compute

import base.context as bctx
import base.errors
import inspect
import math

fn pc_test_selftest(_ voidptr) ! {
	return
}

fn pc_test_eval(_ voidptr, mut ctx bctx.Context, _ ProtocolSpec, _ string, input_ct []u8, mut dst []u8) !int {
	ctx.check()!
	for i := 0; i < input_ct.len; i++ {
		dst[i] = input_ct[i] ^ u8(0x5a)
	}
	return input_ct.len
}

fn test_privacy_budget_and_accuracy() ! {
	assert !has_builtin_production_fhe()

	mut b := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 2.0
		max_delta:   0.001
	})!
	defer {
		b.destroy()
	}

	b.spend_sequential(0.5, 0.0002)!
	mut parts := []DisjointPartitionSpend{cap: 2}
	unsafe { parts.flags.set(.noslices) }
	parts << DisjointPartitionSpend{
		partition_id: 'p1'
		epsilon:      0.3
		delta:        0.0001
	}
	parts << DisjointPartitionSpend{
		partition_id: 'p2'
		epsilon:      0.8
		delta:        0.0004
	}
	defer {
		unsafe { parts.free() }
	}
	b.spend_parallel_batch(parts)!

	assert math.abs(b.spent_epsilon() - 1.3) < 1e-9
	assert math.abs(b.remaining_epsilon() - 0.7) < 1e-9
	assert !b.is_exhausted()

	if _ := b.spend_sequential(0.8, 0.0) {
		assert false
	} else {
		assert errors.code_of(err) == err_budget_exhausted
		errors.destroy_error(err)
	}
	assert math.abs(b.spent_epsilon() - 1.3) < 1e-9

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
	rep := compute_accuracy_report(refr, noisy)!
	assert rep.sample_count == 4
	assert math.abs(rep.mean_abs_error - 1.5) < 1e-12
	assert math.abs(rep.max_abs_error - 2.0) < 1e-12
	assert math.abs(rep.bias - 0.0) < 1e-12
	assert math.abs(rep.rmse - math.sqrt(2.5)) < 1e-12
}

fn test_privacy_compute_provider_and_encrypted_value() ! {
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

	prov := open_provider(PrivacyComputeProviderRef{
		self:                      unsafe { nil }
		provider_id:               'ext-fhe-1'
		mechanism:                 .fhe
		accepted_parameter_digest: pdig
		accepted_format_tag:       'bfv-v1'
		max_in_bytes:              64
		max_out_bytes:             64
		eval_fn:                   pc_test_eval
		self_test_fn:              pc_test_selftest
	})!

	mut ev := new_encrypted_value('ext-fhe-1', pdig, 'bfv-v1', ct, 64)!
	defer {
		ev.destroy()
	}
	mut ev_clone := ev.clone()!
	defer {
		ev_clone.destroy()
	}
	assert ev_clone.ciphertext == ev.ciphertext

	spec := ProtocolSpec{
		name:              'sum'
		mechanism:         .fhe
		threat_model:      .semi_honest
		participants:      2
		parameter_set:     'bfv-128'
		disclosed_leakage: 'ciphertext-size'
	}
	mut ctx := bctx.background()
	mut out := prov.evaluate(mut ctx, spec, 'add', &ev)!
	defer {
		out.destroy()
	}
	assert out.ciphertext.len == 4
	assert out.ciphertext[0] == u8(0x22 ^ 0x5a)

	mut root_ctx := bctx.background()
	mut cctx, mut cancel := bctx.with_cancel_bounded(mut root_ctx, 4, 4)!
	defer {
		cctx.destroy()
		cancel.close()
	}
	cancel.cancel()
	if mut out2 := prov.evaluate(mut cctx, spec, 'add', &ev) {
		out2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
}

fn test_privacy_budget_overflow_and_sub_nano_delta() ! {
	// Standard DP delta ceiling 1e-12 must NOT be rounded up to 1e-9.
	mut b := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 1.0
		max_delta:   1e-12
	})!
	defer {
		b.destroy()
	}
	b.spend_sequential(0.1, 5e-13)!
	if _ := b.spend_sequential(0.1, 1e-9) {
		assert false
	} else {
		assert errors.code_of(err) == err_budget_exhausted
		errors.destroy_error(err)
	}
	// Huge finite spend exceeding u64 scale must fail atomically without UB.
	if _ := b.spend_sequential(1e30, 0.0) {
		assert false
	} else {
		assert errors.code_of(err) == err_budget_exhausted
		errors.destroy_error(err)
	}
	assert math.abs(b.spent_epsilon() - 0.1) < 1e-9
	assert math.abs(b.spent_delta() - 5e-13) < 1e-17

	// Positive ceilings below precision floor fail closed at construction.
	if _ := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 1e-12
		max_delta:   0.0
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 1.0
		max_delta:   1e-24
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

struct BudgetWorkerArgs {
mut:
	budget &PrivacyBudget = unsafe { nil }
	iters  int
	ok     bool
}

fn privacy_budget_worker(args &BudgetWorkerArgs) {
	mut a := unsafe { args }
	for i := 0; i < a.iters; i++ {
		a.budget.spend_sequential(0.05, 0.00001) or {
			errors.destroy_error(err)
			return
		}
		_ = a.budget.spent_epsilon()
		_ = a.budget.remaining_epsilon()
		_ = a.budget.spent_delta()
		_ = a.budget.remaining_delta()
		_ = a.budget.is_exhausted()
	}
	a.ok = true
}

fn test_privacy_budget_concurrent_spend_and_queries_tsan() ! {
	mut b := &PrivacyBudget{}
	b_val := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 10.0
		max_delta:   0.01
	}) or {
		unsafe { free(b) }
		return err
	}
	unsafe {
		*b = b_val
	}
	defer {
		b.destroy()
		unsafe { free(b) }
	}
	mut w0 := &BudgetWorkerArgs{
		budget: b
		iters:  25
	}
	mut w1 := &BudgetWorkerArgs{
		budget: b
		iters:  25
	}
	mut w2 := &BudgetWorkerArgs{
		budget: b
		iters:  25
	}
	mut w3 := &BudgetWorkerArgs{
		budget: b
		iters:  25
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
			free(w3)
		}
	}
	t0 := spawn privacy_budget_worker(w0)
	t1 := spawn privacy_budget_worker(w1)
	t2 := spawn privacy_budget_worker(w2)
	t3 := spawn privacy_budget_worker(w3)
	t0.wait()
	t1.wait()
	t2.wait()
	t3.wait()

	assert w0.ok && w1.ok && w2.ok && w3.ok
	assert math.abs(b.spent_epsilon() - 5.0) < 1e-9
	assert math.abs(b.remaining_epsilon() - 5.0) < 1e-9
	assert math.abs(b.spent_delta() - 0.001) < 1e-12
	assert !b.is_exhausted()
}
