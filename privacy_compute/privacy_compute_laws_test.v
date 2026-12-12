module privacy_compute

import base.errors
import math

fn test_law_budget_conservation_monotonicity_and_sub_ulp() ! {
	mut b := new_privacy_budget(PrivacyBudgetConfig{
		max_epsilon: 1.0
		max_delta:   0.001
	})!
	defer {
		b.destroy()
	}

	// Sub-ULP positive spend must charge at least 1 nano-unit, never 0
	b.spend_sequential(1e-15, 0.0)!
	assert b.spent_epsilon() > 0.0

	mut i := 0
	for i < 5 {
		b.spend_sequential(0.15, 0.0001)!
		assert math.abs(b.spent_epsilon() + b.remaining_epsilon() - 1.0) < 1e-8
		i++
	}
	spent_before := b.spent_epsilon()
	if _ := b.spend_sequential(0.5, 0.0) {
		assert false
	} else {
		assert errors.code_of(err) == err_budget_exhausted
		errors.destroy_error(err)
	}
	assert b.spent_epsilon() == spent_before
}

fn test_law_accuracy_oracle_parity_and_nan_rejection() ! {
	mut refr := []f64{cap: 5}
	mut noisy := []f64{cap: 5}
	unsafe {
		refr.flags.set(.noslices)
		noisy.flags.set(.noslices)
	}
	refr << 1.0
	refr << 2.5
	refr << -3.0
	refr << 4.0
	refr << 0.5
	noisy << 1.2
	noisy << 2.0
	noisy << -2.5
	noisy << 3.5
	noisy << 1.5
	defer {
		unsafe {
			refr.free()
			noisy.free()
		}
	}

	rep := compute_accuracy_report(refr, noisy)!
	mut sum_abs := 0.0
	mut sum_sq := 0.0
	mut sum_signed := 0.0
	mut max_abs := 0.0
	for i := 0; i < refr.len; i++ {
		d := noisy[i] - refr[i]
		a := math.abs(d)
		sum_signed += d
		sum_abs += a
		sum_sq += d * d
		if a > max_abs {
			max_abs = a
		}
	}
	assert rep.sample_count == u64(refr.len)
	assert math.abs(rep.mean_abs_error - sum_abs / f64(refr.len)) < 1e-12
	assert math.abs(rep.max_abs_error - max_abs) < 1e-12
	assert math.abs(rep.rmse - math.sqrt(sum_sq / f64(refr.len))) < 1e-12
	assert math.abs(rep.bias - sum_signed / f64(refr.len)) < 1e-12

	noisy[2] = math.nan()
	if _ := compute_accuracy_report(refr, noisy) {
		assert false
	} else {
		assert errors.code_of(err) == err_nan_or_inf
		errors.destroy_error(err)
	}
}
