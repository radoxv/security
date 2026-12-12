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

// Fixed-point scales: nano-units (1e-9) for epsilon, atto-units (1e-18) for delta (< 1.0)
// so standard DP delta ceilings down to 1e-18 (e.g. 1e-12) are represented conservatively without rounding up.
pub const budget_nano_scale = u64(1_000_000_000)
pub const budget_delta_atto_scale = u64(1_000_000_000_000_000_000)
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

fn clone_bytes(src []u8) []u8 {
	mut out := []u8{len: src.len, cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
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
	return EncryptedValue{
		provider_id:      provider_id.clone()
		parameter_digest: parameter_digest
		format_tag:       format_tag.clone()
		ciphertext:       clone_bytes(ciphertext)
		owned:            true
	}
}

// clone returns an independent owned copy of e.
pub fn (e &EncryptedValue) clone() !EncryptedValue {
	e.validate()!
	return EncryptedValue{
		provider_id:      e.provider_id.clone()
		parameter_digest: e.parameter_digest
		format_tag:       e.format_tag.clone()
		ciphertext:       clone_bytes(e.ciphertext)
		owned:            true
	}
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

// validate rejects NaN/Inf, max_epsilon outside (0, max_budget_epsilon], max_delta outside [0, 1),
// or positive ceilings smaller than the representable precision floor (1e-9 for epsilon, 1e-18 for delta).
pub fn (c PrivacyBudgetConfig) validate() ! {
	if !math.is_finite(c.max_epsilon) || !math.is_finite(c.max_delta) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'privacy budget bounds must be finite')
	}
	if c.max_epsilon <= 0.0 || c.max_epsilon > max_budget_epsilon || c.max_delta < 0.0
		|| c.max_delta >= 1.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid privacy budget ceilings')
	}
	if math.floor(c.max_epsilon * f64(budget_nano_scale)) < 1.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_epsilon below 1e-9 precision floor')
	}
	if c.max_delta > 0.0 && math.floor(c.max_delta * f64(budget_delta_atto_scale)) < 1.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'positive max_delta below 1e-18 precision floor')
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

fn to_eps_nano_ceil(x f64) !u64 {
	if x <= 0.0 {
		return u64(0)
	}
	if x > max_budget_epsilon {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'epsilon spend exceeds max budget ceiling')
	}
	scaled := math.ceil(x * f64(budget_nano_scale))
	if !math.is_finite(scaled) || scaled > f64(max_budget_epsilon * f64(budget_nano_scale)) {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'epsilon spend exceeds representable ceiling')
	}
	return if scaled < 1.0 { u64(1) } else { u64(scaled) }
}

fn to_del_atto_ceil(x f64) !u64 {
	if x <= 0.0 {
		return u64(0)
	}
	if x >= 1.0 {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'delta spend exceeds maximum bound')
	}
	scaled := math.ceil(x * f64(budget_delta_atto_scale))
	if !math.is_finite(scaled) || scaled >= f64(budget_delta_atto_scale) {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'delta spend exceeds maximum bound')
	}
	return if scaled < 1.0 { u64(1) } else { u64(scaled) }
}

fn to_eps_nano_floor(x f64) u64 {
	if x <= 0.0 {
		return u64(0)
	}
	scaled := math.floor(x * f64(budget_nano_scale))
	return if scaled < 0.0 { u64(0) } else { u64(scaled) }
}

fn to_del_atto_floor(x f64) u64 {
	if x <= 0.0 {
		return u64(0)
	}
	scaled := math.floor(x * f64(budget_delta_atto_scale))
	return if scaled < 0.0 { u64(0) } else { u64(scaled) }
}

// new_privacy_budget constructs an initialized PrivacyBudget with zero spent budget.
pub fn new_privacy_budget(cfg PrivacyBudgetConfig) !PrivacyBudget {
	cfg.validate()!
	return PrivacyBudget{
		mtx:          sync.new_mutex()
		max_eps_nano: to_eps_nano_floor(cfg.max_epsilon)
		max_del_nano: to_del_atto_floor(cfg.max_delta)
		spent_eps_n:  0
		spent_del_n:  0
		initialized:  true
	}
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
	ne := to_eps_nano_ceil(epsilon)!
	nd := to_del_atto_ceil(delta)!
	b.mtx.lock()
	defer {
		b.mtx.unlock()
	}
	if ne > b.max_eps_nano || b.spent_eps_n > b.max_eps_nano - ne {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'epsilon privacy budget exhausted')
	}
	if nd > b.max_del_nano || b.spent_del_n > b.max_del_nano - nd {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'delta privacy budget exhausted')
	}
	b.spent_eps_n += ne
	b.spent_del_n += nd
}

// spend_parallel_batch validates unique partition_ids and atomically charges (max_i eps_i, max_i delta_i) sequentially.
pub fn (mut b PrivacyBudget) spend_parallel_batch(partitions []DisjointPartitionSpend) ! {
	if !b.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized privacy budget')
	}
	if partitions.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty parallel batch')
	}
	mut max_ne := u64(0)
	mut max_nd := u64(0)
	for i := 0; i < partitions.len; i++ {
		partitions[i].validate()!
		for j := i + 1; j < partitions.len; j++ {
			if partitions[i].partition_id == partitions[j].partition_id {
				return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate partition_id in parallel batch')
			}
		}
		ne := to_eps_nano_ceil(partitions[i].epsilon)!
		nd := to_del_atto_ceil(partitions[i].delta)!
		if ne > max_ne {
			max_ne = ne
		}
		if nd > max_nd {
			max_nd = nd
		}
	}
	b.mtx.lock()
	defer {
		b.mtx.unlock()
	}
	if max_ne > b.max_eps_nano || b.spent_eps_n > b.max_eps_nano - max_ne {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'epsilon privacy budget exhausted')
	}
	if max_nd > b.max_del_nano || b.spent_del_n > b.max_del_nano - max_nd {
		return errors.new_literal(err_budget_exhausted, .limit_exceeded, 'delta privacy budget exhausted')
	}
	b.spent_eps_n += max_ne
	b.spent_del_n += max_nd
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
	v := f64(b.spent_del_n) / f64(budget_delta_atto_scale)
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
	return f64(rem) / f64(budget_delta_atto_scale)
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
	for i := 0; i < reference.len; i++ {
		if !math.is_finite(reference[i]) || !math.is_finite(noisy[i]) {
			return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite sample in accuracy report')
		}
	}
	mut m_signed := stats.new_moments(kernels.NanPolicy.reject)!
	mut m_abs := stats.new_moments(kernels.NanPolicy.reject)!
	mut m_sq := stats.new_moments(kernels.NanPolicy.reject)!
	for i := 0; i < reference.len; i++ {
		diff := noisy[i] - reference[i]
		if !math.is_finite(diff) {
			return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite error in accuracy report')
		}
		abs_err := math.abs(diff)
		sq_err := diff * diff
		if !math.is_finite(sq_err) {
			return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite squared error in accuracy report')
		}
		m_signed.add(diff) or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == stats.err_nan_or_inf {
				return errors.new_literal(err_nan_or_inf, .invalid_input, 'non-finite error')
			}
			return errors.new_literal(err_invalid_input, .invalid_input, 'failed to add signed error')
		}
		m_abs.add(abs_err)!
		m_sq.add(sq_err)!
	}
	mae := m_abs.mean()!
	max_ae := m_abs.max()!
	mse := m_sq.mean()!
	bias := m_signed.mean()!
	return AccuracyReport{
		sample_count:   u64(reference.len)
		mean_abs_error: mae
		max_abs_error:  max_ae
		rmse:           math.sqrt(mse)
		bias:           bias
	}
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
	ctx.check() or {
		errors.destroy_error(err)
		return errors.new_literal(err_canceled, .canceled, 'privacy compute evaluation canceled')
	}
	mut scratch := []u8{len: p.ref.max_out_bytes, cap: p.ref.max_out_bytes}
	unsafe { scratch.flags.set(.noslices) }
	defer {
		unsafe { scratch.free() }
	}
	n := p.ref.eval_fn(p.ref.self, mut ctx, spec, operation, input.ciphertext, mut scratch)!
	if n <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'provider produced empty output')
	}
	if n > p.ref.max_out_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'provider output exceeded max_out_bytes')
	}
	return new_encrypted_value(p.ref.provider_id, p.ref.accepted_parameter_digest,
		p.ref.accepted_format_tag, scratch[..n], p.ref.max_out_bytes)
}
