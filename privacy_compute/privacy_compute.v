// Module privacy_compute implements the V6 `privacy.compute` surface:
// explicit-threat-model FHE/MPC/DP provider boundaries (zero custom FHE/MPC
// crypto, mandatory self_test()), conservative upward-rounded fixed-point
// (epsilon, delta) PrivacyBudget accounting, and kernels.stats-backed AccuracyReport.
module privacy_compute

import base.context as bctx
import base.errors
import inspect
import kernels
import kernels.stats
import math
import security.primitives
import sync

// Local stable error codes for module security.privacy_compute (121400..121499).
pub const err_invalid_config = 121401
pub const err_uninitialized = 121402
pub const err_invalid_input = 121403
pub const err_budget_exhausted = 121404
pub const err_nan_or_inf = 121405
pub const err_provider_unavailable = 121406
pub const err_protocol_mismatch = 121407
pub const err_canceled = 121408
pub const err_limit_exceeded = 121409
pub const err_kat_failed = 121410

// Fixed-point nano-unit scale (1e-9) for conservative ceiling-rounded budget accounting.
pub const budget_nano_scale = u64(1_000_000_000)
pub const max_budget_epsilon = f64(1_000_000.0)

// PrivacyMechanism selects the privacy-preserving computation paradigm. Zero value .unset fails closed.
pub enum PrivacyMechanism {
	unset
	fhe
	mpc
	differential_privacy
}

// ThreatModel declares the explicit adversary model assumed by a ProtocolSpec.
pub enum ThreatModel {
	unset
	semi_honest
	malicious_majority
	honest_majority
	central_dp
	local_dp
}

// has_builtin_production_fhe always returns false; FHE/MPC require audited external providers.
pub fn has_builtin_production_fhe() bool {
	return false
}

// ProtocolSpec declares mechanism, threat model, participants, parameter set, and disclosed leakage.
pub struct ProtocolSpec {
pub:
	name              string
	mechanism         PrivacyMechanism
	threat_model      ThreatModel
	participants      int
	parameter_set     string
	disclosed_leakage string
}

// validate enforces non-unset mechanism/threat_model, explicit leakage disclosure, and participants >= 2 for MPC.
pub fn (p ProtocolSpec) validate() ! {
	if p.name.len == 0 || p.mechanism == .unset || p.threat_model == .unset
		|| p.parameter_set.len == 0 || p.disclosed_leakage.len == 0 || p.participants < 1 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid privacy compute protocol spec')
	}
	if p.mechanism == .mpc && p.participants < 2 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'mpc protocol requires at least 2 participants')
	}
}

// EncryptedValue wraps an external provider's ciphertext with explicit parameter digest and format tag.
// Single owner; call destroy() idempotently under -gc none.
pub struct EncryptedValue {
pub:
	provider_id      string
	parameter_digest inspect.Digest
	format_tag       string
	ciphertext       []u8
mut:
	owned bool
}

// validate rejects empty provider_id, invalid parameter_digest, empty format_tag, or empty ciphertext.
pub fn (e EncryptedValue) validate() ! {
	if e.provider_id.len == 0 || !e.parameter_digest.is_valid() || e.format_tag.len == 0
		|| e.ciphertext.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid encrypted value')
	}
}

// new_encrypted_value constructs an owned deep-cloned EncryptedValue after validating bounds.
pub fn new_encrypted_value(provider_id string, parameter_digest inspect.Digest, format_tag string, ciphertext []u8, max_bytes int) !EncryptedValue {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be positive')
	}
	if ciphertext.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ciphertext exceeds max_bytes')
	}
	probe := EncryptedValue{
		provider_id:      provider_id
		parameter_digest: parameter_digest
		format_tag:       format_tag
		ciphertext:       ciphertext
	}
	probe.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// clone returns an independent owned copy of e.
pub fn (e &EncryptedValue) clone() !EncryptedValue {
	e.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned strings and ciphertext bytes idempotently under -gc none.
pub fn (mut e EncryptedValue) destroy() {
	if !e.owned {
		return
	}
	e.owned = false
	if e.provider_id.len > 0 {
		unsafe { e.provider_id.free() }
	}
	if e.format_tag.len > 0 {
		unsafe { e.format_tag.free() }
	}
	if e.ciphertext.cap > 0 {
		unsafe { e.ciphertext.free() }
	}
	e = EncryptedValue{}
}

// PrivacyBudgetConfig configures explicit finite differential-privacy (epsilon, delta) ceilings.
// Conservative upward-rounded fixed-point accounting in 1e-9 nano-units prevents sub-ULP float loss.
pub struct PrivacyBudgetConfig {
pub:
	max_epsilon f64
	max_delta   f64
}

// validate rejects NaN/Inf, max_epsilon outside (0, max_budget_epsilon], or max_delta outside [0, 1).
pub fn (c PrivacyBudgetConfig) validate() ! {
	if !math.is_finite(c.max_epsilon) || !math.is_finite(c.max_delta) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'privacy budget bounds must be finite')
	}
	if c.max_epsilon <= 0.0 || c.max_epsilon > max_budget_epsilon || c.max_delta < 0.0
		|| c.max_delta >= 1.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid privacy budget ceilings')
	}
}

// DisjointPartitionSpend declares one query's (epsilon, delta) spend over a uniquely identified disjoint partition.
// Note: physical record disjointness across distinct partition_ids is a caller-side data-partitioning invariant.
pub struct DisjointPartitionSpend {
pub:
	partition_id string
	epsilon      f64
	delta        f64
}

// validate rejects empty partition_id, non-finite values, or negative/zero spends.
pub fn (d DisjointPartitionSpend) validate() ! {
	if d.partition_id == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'partition_id must not be empty')
	}
	if !math.is_finite(d.epsilon) || !math.is_finite(d.delta) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite partition privacy spend')
	}
	if d.epsilon < 0.0 || d.delta < 0.0 || (d.epsilon == 0.0 && d.delta == 0.0) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid partition privacy spend amounts')
	}
}

// PrivacyBudget tracks cumulative (epsilon, delta) expenditure in conservative upward-rounded nano-units.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct PrivacyBudget {
mut:
	mtx          &sync.Mutex = unsafe { nil }
	max_eps_nano u64
	max_del_nano u64
	spent_eps_n  u64
	spent_del_n  u64
	initialized  bool
}

// new_privacy_budget constructs an initialized PrivacyBudget with zero spent budget.
pub fn new_privacy_budget(cfg PrivacyBudgetConfig) !PrivacyBudget {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether b is initialized.
pub fn (b &PrivacyBudget) is_valid() bool {
	return b.initialized && b.mtx != unsafe { nil }
}

// spend_sequential atomically charges ceiling-rounded (epsilon, delta) sequentially or fails closed with err_budget_exhausted.
pub fn (mut b PrivacyBudget) spend_sequential(epsilon f64, delta f64) ! {
	if !b.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized privacy budget')
	}
	if !math.is_finite(epsilon) || !math.is_finite(delta) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite privacy spend')
	}
	if epsilon < 0.0 || delta < 0.0 || (epsilon == 0.0 && delta == 0.0) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid privacy spend amounts')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// spend_parallel_batch validates unique partition_ids and atomically charges (max_i eps_i, max_i delta_i) sequentially.
pub fn (mut b PrivacyBudget) spend_parallel_batch(partitions []DisjointPartitionSpend) ! {
	if !b.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized privacy budget')
	}
	if partitions.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty parallel batch')
	}
	for i := 0; i < partitions.len; i++ {
		partitions[i].validate()!
		for j := i + 1; j < partitions.len; j++ {
			if partitions[i].partition_id == partitions[j].partition_id {
				return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate partition_id in parallel batch')
			}
		}
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// spent_epsilon returns cumulative spent epsilon under lock.
pub fn (mut b PrivacyBudget) spent_epsilon() f64 {
	if !b.is_valid() {
		return 0.0
	}
	b.mtx.lock()
	v := f64(b.spent_eps_n) / f64(budget_nano_scale)
	b.mtx.unlock()
	return v
}

// spent_delta returns cumulative spent delta under lock.
pub fn (mut b PrivacyBudget) spent_delta() f64 {
	if !b.is_valid() {
		return 0.0
	}
	b.mtx.lock()
	v := f64(b.spent_del_n) / f64(budget_nano_scale)
	b.mtx.unlock()
	return v
}

// remaining_epsilon returns non-negative remaining epsilon under lock.
pub fn (mut b PrivacyBudget) remaining_epsilon() f64 {
	if !b.is_valid() {
		return 0.0
	}
	b.mtx.lock()
	rem := if b.max_eps_nano > b.spent_eps_n { b.max_eps_nano - b.spent_eps_n } else { u64(0) }
	b.mtx.unlock()
	return f64(rem) / f64(budget_nano_scale)
}

// remaining_delta returns non-negative remaining delta under lock.
pub fn (mut b PrivacyBudget) remaining_delta() f64 {
	if !b.is_valid() {
		return 0.0
	}
	b.mtx.lock()
	rem := if b.max_del_nano > b.spent_del_n { b.max_del_nano - b.spent_del_n } else { u64(0) }
	b.mtx.unlock()
	return f64(rem) / f64(budget_nano_scale)
}

// is_exhausted reports under lock whether epsilon (or positive delta ceiling) has been exhausted.
pub fn (mut b PrivacyBudget) is_exhausted() bool {
	if !b.is_valid() {
		return false
	}
	b.mtx.lock()
	ex := b.spent_eps_n >= b.max_eps_nano || (b.max_del_nano > 0 && b.spent_del_n >= b.max_del_nano)
	b.mtx.unlock()
	return ex
}

// destroy releases the mutex idempotently under -gc none.
pub fn (mut b PrivacyBudget) destroy() {
	if !b.initialized {
		return
	}
	b.initialized = false
	if b.mtx != unsafe { nil } {
		b.mtx.destroy()
		unsafe { free(b.mtx) }
		b.mtx = unsafe { nil }
	}
}

// AccuracyReport quantifies measured privacy/utility error trade-off via kernels.stats.Moments.
pub struct AccuracyReport {
pub:
	sample_count   u64
	mean_abs_error f64
	max_abs_error  f64
	rmse           f64
	bias           f64
}

// compute_accuracy_report measures MAE, max error, RMSE, and bias between reference and noisy samples.
pub fn compute_accuracy_report(reference []f64, noisy []f64) !AccuracyReport {
	if reference.len == 0 || reference.len != noisy.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'reference and noisy slices must be non-empty and equal length')
	}
	_ = kernels.NanPolicy.reject
	_ = stats.err_nan_or_inf
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// PrivacyEvalFn delegates evaluation of operation to an audited external FHE/MPC/DP provider into dst, returning written length.
pub type PrivacyEvalFn = fn (self voidptr, mut ctx bctx.Context, spec ProtocolSpec, operation string, input_ciphertext []u8, mut dst []u8) !int

// PrivacyComputeProviderRef describes an audited external FHE/MPC/DP provider prior to self-test gating.
pub struct PrivacyComputeProviderRef {
pub:
	self                      voidptr
	provider_id               string
	mechanism                 PrivacyMechanism
	accepted_parameter_digest inspect.Digest
	accepted_format_tag       string
	max_in_bytes              int
	max_out_bytes             int
	eval_fn                   PrivacyEvalFn                 = unsafe { nil }
	self_test_fn              primitives.ProviderSelfTestFn = unsafe { nil }
}

// validate enforces provider identity, mechanism, parameter digest/format bindings, positive bounds, and non-nil callbacks.
pub fn (p PrivacyComputeProviderRef) validate() ! {
	if p.provider_id == '' || p.mechanism == .unset || !p.accepted_parameter_digest.is_valid()
		|| p.accepted_format_tag == '' || p.max_in_bytes <= 0 || p.max_out_bytes <= 0
		|| p.eval_fn == unsafe { nil } || p.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'incomplete privacy compute provider')
	}
}

// PrivacyComputeProvider is a self-tested operational handle created via open_provider().
pub struct PrivacyComputeProvider {
	ref         PrivacyComputeProviderRef
	self_tested bool
}

// open_provider validates ref and runs its mandatory KAT self_test().
pub fn open_provider(ref PrivacyComputeProviderRef) !PrivacyComputeProvider {
	ref.validate()!
	ref.self_test_fn(ref.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_kat_failed, .corrupt, 'privacy compute provider self_test failed')
	}
	return PrivacyComputeProvider{
		ref:         ref
		self_tested: true
	}
}

// is_valid reports whether p passed validation and mandatory self_test().
pub fn (p PrivacyComputeProvider) is_valid() bool {
	return p.self_tested && p.ref.eval_fn != unsafe { nil }
}

// evaluate checks ctx cancellation, spec/mechanism, EncryptedValue provider/parameter/format/size bindings, and stages output atomically.
pub fn (p PrivacyComputeProvider) evaluate(mut ctx bctx.Context, spec ProtocolSpec, operation string, input &EncryptedValue) !EncryptedValue {
	if !p.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized privacy compute provider')
	}
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	if operation == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty privacy compute operation')
	}
	spec.validate()!
	if spec.mechanism != p.ref.mechanism {
		return errors.new_literal(err_protocol_mismatch, .conflict, 'protocol mechanism does not match provider')
	}
	input.validate()!
	if input.provider_id != p.ref.provider_id || !input.parameter_digest.equal(p.ref.accepted_parameter_digest)
		|| input.format_tag != p.ref.accepted_format_tag {
		return errors.new_literal(err_protocol_mismatch, .conflict, 'encrypted value does not match provider bindings')
	}
	if input.ciphertext.len > p.ref.max_in_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'encrypted input exceeds max_in_bytes')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}
