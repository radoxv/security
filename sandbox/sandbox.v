// Module sandbox implements the unified V6 `sandbox` and `security.isolation`
// boundary: explicit finite SandboxLimits, least-privilege MountRule, default-deny
// EgressPolicy, allowlisted HostCallPolicy, validated PluginManifest, fail-closed
// OS/WASI/VM IsolationProviderRef (never native in-process fallback), and ExitReport.
module sandbox

import base.context as bctx
import base.errors
import base.resources
import inspect
import observe
import security
import security.capabilities
import sync

// Local stable error codes for module security.sandbox (120800..120899).
pub const err_invalid_config = 120801
pub const err_uninitialized = 120802
pub const err_invalid_manifest = 120803
pub const err_provider_unavailable = 120804
pub const err_provider_incapable = 120805
pub const err_limit_exceeded = 120806
pub const err_hostcall_denied = 120807
pub const err_mount_denied = 120808
pub const err_egress_denied = 120809
pub const err_canceled = 120810
pub const err_timeout = 120811

// IsolationBackendKind identifies the external isolation boundary (no in-process native option).
pub enum IsolationBackendKind {
	unset
	os_process_cgroups
	os_job_object
	wasi_runtime
	microvm
}

// MountMode specifies read-only vs read-write filesystem mount access.
pub enum MountMode {
	unset
	read_only
	read_write
}

// EgressMode specifies default-deny vs explicit allowlist network egress policy.
pub enum EgressMode {
	unset
	deny_all
	allowlist_only
}

// EnforcementMode explicitly separates production OS-enforced isolation from test mocks (zero value .unset fails closed).
pub enum EnforcementMode {
	unset
	os_enforced_required
	test_mock_only
}

// ExitOutcome distinguishes normal exit, failure, timeout, OOM, fuel exhaustion, cancel, and provider fault.
pub enum ExitOutcome {
	unset
	exited_ok
	exited_error
	killed_timeout
	killed_oom
	killed_fuel
	canceled
	provider_fault
}

// SandboxLimits declares mandatory finite resource ceilings enforced by the isolation provider.
pub struct SandboxLimits {
pub:
	memory_bytes     resources.Limit
	cpu_ms           resources.Limit
	fuel             resources.Limit
	wall_timeout_ms  u64
	max_output_bytes u64
	max_open_fds     u32
}

// validate enforces strictly finite positive memory, CPU, fuel, timeout, output, and fd ceilings.
pub fn (l SandboxLimits) validate() ! {
	l.memory_bytes.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid memory_bytes limit')
	}
	l.cpu_ms.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid cpu_ms limit')
	}
	l.fuel.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid fuel limit')
	}
	if l.memory_bytes.kind() != .finite || l.memory_bytes.value() == 0
		|| l.cpu_ms.kind() != .finite || l.cpu_ms.value() == 0
		|| l.fuel.kind() != .finite || l.fuel.value() == 0
		|| l.wall_timeout_ms == 0 || l.max_output_bytes == 0 || l.max_open_fds == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sandbox limits must all be finite and positive')
	}
}

// MountRule declares one canonical host-to-guest mount binding with least-privilege mode.
pub struct MountRule {
pub:
	host_path  string
	guest_path string
	mode       MountMode
}

// validate rejects non-canonical paths or .unset MountMode fail-closed.
pub fn (m MountRule) validate() ! {
	if m.mode == .unset || !security.is_canonical_path(m.host_path)
		|| !security.is_canonical_path(m.guest_path) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sandbox mount rule')
	}
}

// EgressPolicy declares default-deny or explicit allowlist outbound network rules.
pub struct EgressPolicy {
pub:
	mode    EgressMode
	allowed []capabilities.EgressRule
}

// validate enforces explicit EgressMode and rejects empty allowlists or rules under .deny_all.
pub fn (p EgressPolicy) validate() ! {
	if p.mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unset egress policy mode')
	}
	if p.mode == .deny_all && p.allowed.len > 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'deny_all egress policy cannot carry allowlist rules')
	}
	if p.mode == .allowlist_only && p.allowed.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'allowlist_only egress policy requires at least one rule')
	}
	for r in p.allowed {
		r.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid egress rule in sandbox policy')
		}
	}
}

// HostCallPolicy declares the explicit allowlist of hostcalls a sandboxed plugin may invoke.
pub struct HostCallPolicy {
pub:
	allowed_calls []string
}

// validate verifies every allowlisted hostcall name is a non-empty safe identifier.
pub fn (p HostCallPolicy) validate() ! {
	for name in p.allowed_calls {
		if name.len == 0 || !observe.is_valid_utf8(name) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid hostcall name')
		}
		for i := 0; i < name.len; i++ {
			b := name[i]
			if b <= 0x20 || b >= 0x7f {
				return errors.new_literal(err_invalid_config, .invalid_input, 'control byte in hostcall name')
			}
		}
	}
}

// PluginManifest declares an untrusted plugin's identity, ABI version, digest, and requested privileges.
pub struct PluginManifest {
pub:
	name                string
	abi_version         u32
	artifact_digest     inspect.Digest
	required_backend    IsolationBackendKind
	requested_hostcalls []string
	requested_mounts    []MountRule
	needs_network       bool
}

// validate rejects empty name, zero ABI, invalid digest, .unset backend, or invalid requested mounts.
pub fn (m PluginManifest) validate() ! {
	if m.name.len == 0 || m.abi_version == 0 || !m.artifact_digest.is_valid()
		|| m.required_backend == .unset || !observe.is_valid_utf8(m.name) {
		return errors.new_literal(err_invalid_manifest, .invalid_input, 'invalid plugin manifest')
	}
	for hc in m.requested_hostcalls {
		if hc.len == 0 {
			return errors.new_literal(err_invalid_manifest, .invalid_input, 'empty hostcall in manifest')
		}
	}
	for mr in m.requested_mounts {
		mr.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_manifest, .invalid_input, 'invalid mount in manifest')
		}
	}
}

// SandboxConfig defines the isolation backend, ceilings, mounts, egress, hostcalls, TCB disclosure, and enforcement mode.
pub struct SandboxConfig {
pub:
	backend          IsolationBackendKind
	limits           SandboxLimits
	mounts           []MountRule
	egress           EgressPolicy
	hostcalls        HostCallPolicy
	tcb_boundary     string
	enforcement_mode EnforcementMode
}

// validate enforces all sandbox policies, ceilings, non-unset EnforcementMode, and non-empty TCB boundary description.
pub fn (c SandboxConfig) validate() ! {
	if c.backend == .unset || c.enforcement_mode == .unset || c.tcb_boundary == ''
		|| !observe.is_valid_utf8(c.tcb_boundary) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sandbox backend, enforcement_mode, or tcb_boundary')
	}
	c.limits.validate()!
	c.egress.validate()!
	c.hostcalls.validate()!
	for mr in c.mounts {
		mr.validate()!
	}
}

// EffectiveSandboxPolicy is the immutable, verified policy handed directly to the isolation provider for enforcement.
pub struct EffectiveSandboxPolicy {
pub:
	limits           SandboxLimits
	mounts           []MountRule
	egress           EgressPolicy
	hostcalls        HostCallPolicy
	artifact_digest  inspect.Digest
	has_deadline     bool
	deadline_mono_ns u64
}

// ProviderRunResult carries raw execution metrics returned by an external isolation provider.
pub struct ProviderRunResult {
pub:
	outcome           ExitOutcome
	exit_code         int
	output_len        int
	wall_elapsed_ms   u64
	memory_peak_bytes u64
	fuel_consumed     u64
}

// ProviderSupportsFn reports whether the provider genuinely enforces every limit, mount, egress rule, and hostcall in policy.
pub type ProviderSupportsFn = fn (self voidptr, policy EffectiveSandboxPolicy) bool

// ProviderRunFn executes verified artifact_bytes under policy and ctx within the isolation boundary, writing output into dst.
pub type ProviderRunFn = fn (self voidptr, mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, policy EffectiveSandboxPolicy, input []u8, mut dst []u8) !ProviderRunResult

// IsolationProviderRef is a borrowed vtable handle to an OS/WASI/VM isolation backend.
pub struct IsolationProviderRef {
pub:
	self                  voidptr
	name                  string
	backend               IsolationBackendKind
	enforces_os_isolation bool
	supports_policy_fn    ProviderSupportsFn = unsafe { nil }
	run_fn                ProviderRunFn      = unsafe { nil }
}

// validate rejects nil callbacks, empty name, or .unset backend with err_provider_unavailable.
pub fn (p IsolationProviderRef) validate() ! {
	if p.name == '' || p.backend == .unset || p.supports_policy_fn == unsafe { nil }
		|| p.run_fn == unsafe { nil } {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'missing or incomplete isolation provider')
	}
}

// ExitReport records the outcome, resource usage, bounded output, and honest TCB boundary of a run.
// Single owner; call destroy() idempotently under -gc none.
pub struct ExitReport {
pub:
	outcome           ExitOutcome
	exit_code         int
	output            []u8
	wall_elapsed_ms   u64
	memory_peak_bytes u64
	fuel_consumed     u64
	enforced_by_os    bool
	tcb_boundary      string
mut:
	initialized bool
}

// is_valid reports whether r holds an initialized ExitReport.
pub fn (r &ExitReport) is_valid() bool {
	return r.initialized && r.outcome != .unset
}

// destroy releases output bytes and tcb_boundary idempotently under -gc none.
pub fn (mut r ExitReport) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	if r.output.cap > 0 {
		unsafe { r.output.free() }
	}
	if r.tcb_boundary.len > 0 {
		unsafe { r.tcb_boundary.free() }
	}
	r = ExitReport{}
}

// Sandbox enforces policy checks, verifies artifact digests, and executes untrusted plugins strictly through an IsolationProviderRef.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct Sandbox {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	cfg         SandboxConfig
	provider    IsolationProviderRef
	initialized bool
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

// new_sandbox validates cfg and provider capability to enforce limits, mounts, egress, and hostcalls (zero native fallback).
pub fn new_sandbox(cfg SandboxConfig, provider IsolationProviderRef) !Sandbox {
	cfg.validate()!
	provider.validate()!
	if cfg.enforcement_mode == .os_enforced_required && !provider.enforces_os_isolation {
		return errors.new_literal(err_provider_incapable, .unsupported, 'isolation provider does not enforce os isolation')
	}
	eff := EffectiveSandboxPolicy{
		limits:    cfg.limits
		mounts:    cfg.mounts
		egress:    cfg.egress
		hostcalls: cfg.hostcalls
	}
	if provider.backend != cfg.backend || !provider.supports_policy_fn(provider.self, eff) {
		return errors.new_literal(err_provider_incapable, .unsupported, 'isolation provider cannot enforce backend or effective policy')
	}
	mut mounts_copy := []MountRule{cap: cfg.mounts.len}
	unsafe { mounts_copy.flags.set(.noslices) }
	for mr in cfg.mounts {
		mounts_copy << MountRule{
			host_path:  clone_str(mr.host_path)
			guest_path: clone_str(mr.guest_path)
			mode:       mr.mode
		}
	}
	mut egress_copy := []capabilities.EgressRule{cap: cfg.egress.allowed.len}
	unsafe { egress_copy.flags.set(.noslices) }
	for er in cfg.egress.allowed {
		egress_copy << capabilities.EgressRule{
			scheme: clone_str(er.scheme)
			host:   clone_str(er.host)
			port:   er.port
		}
	}
	mut calls_copy := []string{cap: cfg.hostcalls.allowed_calls.len}
	unsafe { calls_copy.flags.set(.noslices) }
	for hc in cfg.hostcalls.allowed_calls {
		calls_copy << clone_str(hc)
	}
	mut mtx := &sync.Mutex{}
	mtx.init()
	return Sandbox{
		mtx:         mtx
		cfg:         SandboxConfig{
			backend:          cfg.backend
			limits:           cfg.limits
			mounts:           mounts_copy
			egress:           EgressPolicy{
				mode:    cfg.egress.mode
				allowed: egress_copy
			}
			hostcalls:        HostCallPolicy{
				allowed_calls: calls_copy
			}
			tcb_boundary:     clone_str(cfg.tcb_boundary)
			enforcement_mode: cfg.enforcement_mode
		}
		provider:    provider
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s &Sandbox) is_valid() bool {
	return s.initialized && s.mtx != unsafe { nil }
}

fn context_outcome(ctx &bctx.Context) ExitOutcome {
	return match ctx.cause_code() {
		0 { .unset }
		bctx.err_deadline_exceeded { .killed_timeout }
		else { .canceled }
	}
}

fn context_error(outcome ExitOutcome) IError {
	if outcome == .killed_timeout {
		return errors.new_literal(err_timeout, .timeout, 'sandbox execution deadline exceeded')
	}
	return errors.new_literal(err_canceled, .canceled, 'sandbox execution canceled')
}

struct RunInterruption {
mut:
	outcome ExitOutcome
}

fn mount_allowed(allowed []MountRule, req MountRule) bool {
	for am in allowed {
		if security.path_contains(am.host_path, req.host_path)
			&& security.path_contains(am.guest_path, req.guest_path)
			&& !(am.mode == .read_only && req.mode == .read_write) {
			return true
		}
	}
	return false
}

// run enforces policy and delegates to the provider like run_reported, but
// returns err_canceled or err_timeout if the context is done after the provider returns.
pub fn (mut s Sandbox) run(mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, input []u8) !ExitReport {
	mut interrupted := RunInterruption{}
	mut report := s.run_internal(mut ctx, manifest, artifact_bytes, input, mut interrupted) or {
		if interrupted.outcome != .unset {
			errors.destroy_error(err)
			return context_error(interrupted.outcome)
		}
		return err
	}
	if interrupted.outcome != .unset {
		report.destroy()
		return context_error(interrupted.outcome)
	}
	return report
}

// run_reported verifies the artifact digest and enforces sandbox policy before
// delegating. If the provider returns a result with valid output bounds and ctx
// is then done, return its output and accounting with the context's outcome.
// Pre-execution cancellation/deadline and provider errors still return errors.
// The caller owns a successful report and must destroy it under -gc none.
pub fn (mut s Sandbox) run_reported(mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, input []u8) !ExitReport {
	mut interrupted := RunInterruption{}
	return s.run_internal(mut ctx, manifest, artifact_bytes, input, mut interrupted)
}

fn (mut s Sandbox) run_internal(mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, input []u8, mut interrupted RunInterruption) !ExitReport {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized sandbox')
	}
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	preflight := context_outcome(&ctx)
	if preflight != .unset {
		return context_error(preflight)
	}
	manifest.validate()!
	if manifest.required_backend != s.cfg.backend {
		return errors.new_literal(err_provider_incapable, .unsupported, 'manifest required_backend does not match sandbox backend')
	}
	if artifact_bytes.len == 0 || !inspect.sha256_bytes(artifact_bytes).equal(manifest.artifact_digest) {
		return errors.new_literal(err_invalid_manifest, .invalid_input, 'artifact digest does not match plugin manifest')
	}
	for hc in manifest.requested_hostcalls {
		if hc !in s.cfg.hostcalls.allowed_calls {
			return errors.new_literal(err_hostcall_denied, .conflict, 'requested hostcall not in allowlist')
		}
	}
	for rm in manifest.requested_mounts {
		if !mount_allowed(s.cfg.mounts, rm) {
			return errors.new_literal(err_mount_denied, .conflict, 'requested mount denied by sandbox policy')
		}
	}
	if manifest.needs_network && s.cfg.egress.mode == .deny_all {
		return errors.new_literal(err_egress_denied, .conflict, 'network access denied under deny_all egress policy')
	}
	if s.cfg.limits.max_output_bytes > u64(0x7fffffff) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_output_bytes exceeds addressable buffer size')
	}
	mut has_deadline := false
	mut deadline_ns := u64(0)
	if dl := ctx.deadline_ns() {
		has_deadline = true
		deadline_ns = dl
	}
	eff_egress := if manifest.needs_network {
		s.cfg.egress
	} else {
		EgressPolicy{
			mode:    .deny_all
			allowed: []capabilities.EgressRule{}
		}
	}
	eff := EffectiveSandboxPolicy{
		limits:           s.cfg.limits
		mounts:           manifest.requested_mounts
		egress:           eff_egress
		hostcalls:        HostCallPolicy{
			allowed_calls: manifest.requested_hostcalls
		}
		artifact_digest:  manifest.artifact_digest
		has_deadline:     has_deadline
		deadline_mono_ns: deadline_ns
	}
	out_cap := int(s.cfg.limits.max_output_bytes)
	mut scratch := []u8{len: out_cap, cap: out_cap}
	defer {
		unsafe { scratch.free() }
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	res := s.provider.run_fn(s.provider.self, mut ctx, manifest, artifact_bytes, eff,
		input, mut scratch)!
	interrupted.outcome = context_outcome(&ctx)
	outcome := if interrupted.outcome == .unset { res.outcome } else { interrupted.outcome }
	if outcome == .unset {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'provider returned unset outcome')
	}
	if res.output_len < 0 || res.output_len > scratch.len {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'provider output length exceeds max_output_bytes')
	}
	mut out := []u8{len: res.output_len, cap: res.output_len}
	for i := 0; i < res.output_len; i++ {
		out[i] = scratch[i]
	}
	return ExitReport{
		outcome:           outcome
		exit_code:         res.exit_code
		output:            out
		wall_elapsed_ms:   res.wall_elapsed_ms
		memory_peak_bytes: res.memory_peak_bytes
		fuel_consumed:     res.fuel_consumed
		enforced_by_os:    s.provider.enforces_os_isolation
		tcb_boundary:      clone_str(s.cfg.tcb_boundary)
		initialized:       true
	}
}

// destroy releases owned policy slices and mutex idempotently under -gc none.
pub fn (mut s Sandbox) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	if s.cfg.tcb_boundary.len > 0 {
		unsafe { s.cfg.tcb_boundary.free() }
	}
	for i := 0; i < s.cfg.mounts.len; i++ {
		if s.cfg.mounts[i].host_path.len > 0 {
			unsafe { s.cfg.mounts[i].host_path.free() }
		}
		if s.cfg.mounts[i].guest_path.len > 0 {
			unsafe { s.cfg.mounts[i].guest_path.free() }
		}
	}
	if s.cfg.mounts.cap > 0 {
		unsafe { s.cfg.mounts.free() }
	}
	for i := 0; i < s.cfg.egress.allowed.len; i++ {
		if s.cfg.egress.allowed[i].scheme.len > 0 {
			unsafe { s.cfg.egress.allowed[i].scheme.free() }
		}
		if s.cfg.egress.allowed[i].host.len > 0 {
			unsafe { s.cfg.egress.allowed[i].host.free() }
		}
	}
	if s.cfg.egress.allowed.cap > 0 {
		unsafe { s.cfg.egress.allowed.free() }
	}
	if s.cfg.hostcalls.allowed_calls.cap > 0 {
		unsafe { s.cfg.hostcalls.allowed_calls.free() }
	}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
}
