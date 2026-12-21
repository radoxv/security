module sandbox

import base.context as bctx
import base.errors
import base.resources
import inspect
import security.capabilities

struct MockProviderState {
mut:
	called           bool
	saw_egress_count int
	saw_egress_mode  EgressMode
	saw_first_egress string
	saw_mount_count  int
	saw_mount_mode   MountMode
	saw_hc_count     int
}

fn mock_supports(self voidptr, policy EffectiveSandboxPolicy) bool {
	_ = self
	_ = policy
	return true
}

fn mock_incapable(self voidptr, policy EffectiveSandboxPolicy) bool {
	_ = self
	_ = policy
	return false
}

fn mock_run(self voidptr, mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, policy EffectiveSandboxPolicy, input []u8, mut dst []u8) !ProviderRunResult {
	_ = ctx
	_ = manifest
	_ = artifact_bytes
	if self != unsafe { nil } {
		mut st := unsafe { &MockProviderState(self) }
		st.called = true
		st.saw_egress_mode = policy.egress.mode
		st.saw_egress_count = policy.egress.allowed.len
		if policy.egress.allowed.len > 0 {
			st.saw_first_egress = '${policy.egress.allowed[0].host}:${policy.egress.allowed[0].port}'
		}
		st.saw_mount_count = policy.mounts.len
		if policy.mounts.len > 0 {
			st.saw_mount_mode = policy.mounts[0].mode
		}
		st.saw_hc_count = policy.hostcalls.allowed_calls.len
	}
	n := if input.len <= dst.len { input.len } else { dst.len }
	for i := 0; i < n; i++ {
		dst[i] = input[i]
	}
	return ProviderRunResult{
		outcome:           .exited_ok
		exit_code:         0
		output_len:        n
		wall_elapsed_ms:   1
		memory_peak_bytes: 1024
		fuel_consumed:     10
	}
}

struct InterruptingProviderState {
mut:
	cancel &bctx.Cancel = unsafe { nil }
	now    u64
}

fn interruption_clock(self voidptr) u64 {
	return unsafe { (&InterruptingProviderState(self)).now }
}

fn interrupting_run(self voidptr, mut ctx bctx.Context, _ PluginManifest, _ []u8, _ EffectiveSandboxPolicy, _ []u8, mut dst []u8) !ProviderRunResult {
	assert ctx.cause_code() == 0
	mut state := unsafe { &InterruptingProviderState(self) }
	if state.cancel != unsafe { nil } {
		state.cancel.cancel()
	} else {
		state.now = 100
	}
	dst[0] = `x`
	return ProviderRunResult{
		outcome:           .exited_error
		exit_code:         17
		output_len:        1
		wall_elapsed_ms:   42
		memory_peak_bytes: 4096
		fuel_consumed:     123
	}
}

fn test_run_reported_retains_accounting_after_cancellation_and_timeout() ! {
	for timeout in [false, true]! {
		assert_mid_run_interruption(timeout, false)!
		assert_mid_run_interruption(timeout, true)!
	}
}

fn assert_mid_run_interruption(timeout bool, legacy bool) ! {
	mut state := InterruptingProviderState{}
	src := bctx.new_monotonic_source(interruption_clock, &state, 1)!
	mut root := bctx.background_with_clock(src)!
	defer {
		root.destroy()
	}
	mut ctx, mut cancel := bctx.with_deadline_bounded(mut root, 100, 4, 4)!
	defer {
		cancel.close()
		ctx.destroy()
	}
	if !timeout {
		state.cancel = &cancel
	}
	mut sb := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, IsolationProviderRef{
		self:                  &state
		name:                  'interrupting-mock'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    mock_supports
		run_fn:                interrupting_run
	})!
	defer {
		sb.destroy()
	}
	artifact := [u8(1)]
	defer {
		unsafe { artifact.free() }
	}
	manifest := PluginManifest{
		name:             'p1'
		abi_version:      1
		artifact_digest:  inspect.sha256_bytes(artifact)
		required_backend: .os_process_cgroups
	}
	if legacy {
		if mut unexpected := sb.run(mut ctx, manifest, artifact, artifact) {
			unexpected.destroy()
			assert false
		} else {
			assert errors.code_of(err) == (if timeout { err_timeout } else { err_canceled })
			errors.destroy_error(err)
		}
		return
	}
	mut report := sb.run_reported(mut ctx, manifest, artifact, artifact)!
	defer {
		report.destroy()
	}
	assert report.is_valid()
	assert report.outcome == (if timeout {
		ExitOutcome.killed_timeout
	} else {
		ExitOutcome.canceled
	})
	assert report.exit_code == 17
	assert report.output.len == 1
	assert report.output[0] == `x`
	assert report.wall_elapsed_ms == 42
	assert report.memory_peak_bytes == 4096
	assert report.fuel_consumed == 123
	assert report.enforced_by_os
	assert report.tcb_boundary == 'linux-ns-cgroup-v2'
}

fn valid_limits() SandboxLimits {
	return SandboxLimits{
		memory_bytes:     resources.finite_limit(64 * 1024 * 1024)
		cpu_ms:           resources.finite_limit(1000)
		fuel:             resources.finite_limit(100000)
		wall_timeout_ms:  1000
		max_output_bytes: 1024
		max_open_fds:     8
	}
}

fn test_provider_validation_and_run() ! {
	if _ := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, IsolationProviderRef{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_unavailable
		errors.destroy_error(err)
	}

	if _ := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, IsolationProviderRef{
		name:                  'incapable'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    mock_incapable
		run_fn:                mock_run
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_incapable
		errors.destroy_error(err)
	}

	mut st := MockProviderState{}
	mounts := [MountRule{
		host_path:  '/srv/ro'
		guest_path: '/in'
		mode:       .read_only
	}]
	calls := ['log']
	defer {
		unsafe {
			(&array(&mounts)).free()
			(&array(&calls)).free()
		}
	}
	mut sb := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		mounts:           mounts
		egress:           EgressPolicy{ mode: .deny_all }
		hostcalls:        HostCallPolicy{ allowed_calls: calls }
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, IsolationProviderRef{
		self:                  &st
		name:                  'mock-os'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    mock_supports
		run_fn:                mock_run
	})!
	defer {
		sb.destroy()
	}

	art := [u8(1), 2, 3, 4]
	inp := [u8(65), 66]
	defer {
		unsafe {
			art.free()
			inp.free()
		}
	}
	dig := inspect.sha256_bytes(art)
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut rep := sb.run(mut ctx, PluginManifest{
		name:                'p1'
		abi_version:         1
		artifact_digest:     dig
		required_backend:    .os_process_cgroups
		requested_hostcalls: calls
		requested_mounts:    mounts
		needs_network:       false
	}, art, inp)!
	defer {
		rep.destroy()
	}
	assert rep.is_valid()
	assert rep.outcome == .exited_ok
	assert rep.enforced_by_os
	assert rep.tcb_boundary == 'linux-ns-cgroup-v2'
	assert rep.output.len == 2

	// Disallowed hostcall
	st.called = false
	bad_calls := ['exec']
	defer {
		unsafe { (&array(&bad_calls)).free() }
	}
	if _ := sb.run(mut ctx, PluginManifest{
		name:                'p1'
		abi_version:         1
		artifact_digest:     dig
		required_backend:    .os_process_cgroups
		requested_hostcalls: bad_calls
	}, art, inp) {
		assert false
	} else {
		assert errors.code_of(err) == err_hostcall_denied
		errors.destroy_error(err)
	}
	assert !st.called

	// Mount escalation
	rw_mounts := [MountRule{
		host_path:  '/srv/ro'
		guest_path: '/in'
		mode:       .read_write
	}]
	defer {
		unsafe { (&array(&rw_mounts)).free() }
	}
	if _ := sb.run(mut ctx, PluginManifest{
		name:             'p1'
		abi_version:      1
		artifact_digest:  dig
		required_backend: .os_process_cgroups
		requested_mounts: rw_mounts
	}, art, inp) {
		assert false
	} else {
		assert errors.code_of(err) == err_mount_denied
		errors.destroy_error(err)
	}

	// Network under deny_all
	if _ := sb.run(mut ctx, PluginManifest{
		name:             'p1'
		abi_version:      1
		artifact_digest:  dig
		required_backend: .os_process_cgroups
		needs_network:    true
	}, art, inp) {
		assert false
	} else {
		assert errors.code_of(err) == err_egress_denied
		errors.destroy_error(err)
	}

	// Canceled context
	mut cctx, mut cancel := bctx.with_cancel_bounded(mut ctx, 4, 4)!
	defer {
		cancel.close()
		cctx.destroy()
	}
	cancel.cancel()
	if _ := sb.run(mut cctx, PluginManifest{
		name:             'p1'
		abi_version:      1
		artifact_digest:  dig
		required_backend: .os_process_cgroups
	}, art, inp) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
}

fn test_effective_policy_narrowed_to_manifest_requests() ! {
	mut st := MockProviderState{}
	prov := IsolationProviderRef{
		self:                  unsafe { voidptr(&st) }
		name:                  'narrow-mock'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    mock_supports
		run_fn:                mock_run
	}
	cfg_mounts := [
		MountRule{
			host_path:  '/srv/work'
			guest_path: '/work'
			mode:       .read_write
		},
	]
	defer {
		unsafe { cfg_mounts.free() }
	}
	cfg_hcs := ['clock_read', 'fs_read', 'net_connect']
	defer {
		unsafe { (&array(&cfg_hcs)).free() }
	}
	cfg_egress := [
		capabilities.EgressRule{
			scheme: 'https'
			host:   'api.acme.test'
			port:   443
		},
	]
	defer {
		unsafe { cfg_egress.free() }
	}
	mut sb := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		mounts:           cfg_mounts
		egress:           EgressPolicy{
			mode:    .allowlist_only
			allowed: cfg_egress
		}
		hostcalls:        HostCallPolicy{
			allowed_calls: cfg_hcs
		}
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, prov)!
	defer {
		sb.destroy()
	}

	art := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { art.free() }
	}
	inp := [u8(1), 2]
	defer {
		unsafe { inp.free() }
	}
	req_mounts := [
		MountRule{
			host_path:  '/srv/work/sub'
			guest_path: '/work/sub'
			mode:       .read_only
		},
	]
	defer {
		unsafe { req_mounts.free() }
	}
	req_hcs := ['clock_read']
	defer {
		unsafe { (&array(&req_hcs)).free() }
	}
	mut ctx := bctx.background()
	mut rep := sb.run(mut ctx, PluginManifest{
		name:                'least-priv'
		abi_version:         1
		artifact_digest:     inspect.sha256_bytes(art)
		required_backend:    .os_process_cgroups
		requested_hostcalls: req_hcs
		requested_mounts:    req_mounts
		needs_network:       false
	}, art, inp)!
	defer {
		rep.destroy()
	}
	assert st.called
	assert st.saw_egress_mode == .deny_all
	assert st.saw_egress_count == 0
	assert st.saw_mount_count == 1
	assert st.saw_mount_mode == .read_only
	assert st.saw_hc_count == 1
}

struct SerializedRunCounter {
mut:
	calls int
}

fn counting_mock_run(self voidptr, mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, policy EffectiveSandboxPolicy, input []u8, mut dst []u8) !ProviderRunResult {
	_ = ctx
	_ = manifest
	_ = artifact_bytes
	_ = policy
	// Unsynchronized increment intentionally verifies Sandbox.mtx serializes provider.run_fn under TSan.
	mut st := unsafe { &SerializedRunCounter(self) }
	st.calls++
	n := if input.len <= dst.len { input.len } else { dst.len }
	for i := 0; i < n; i++ {
		dst[i] = input[i]
	}
	return ProviderRunResult{
		outcome:           .exited_ok
		exit_code:         0
		output_len:        n
		wall_elapsed_ms:   1
		memory_peak_bytes: 1024
		fuel_consumed:     10
	}
}

struct SandboxWorkerArgs {
mut:
	sb    &Sandbox = unsafe { nil }
	art   []u8
	dig   inspect.Digest
	iters int
	ok    bool
}

fn sandbox_concurrent_worker(args &SandboxWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	mut inp := [u8(0x11), 0x22]
	defer {
		unsafe { inp.free() }
	}
	manifest := PluginManifest{
		name:             'conc-plug'
		abi_version:      1
		artifact_digest:  a.dig
		required_backend: .os_process_cgroups
		needs_network:    false
	}
	for i := 0; i < a.iters; i++ {
		mut rep := a.sb.run(mut ctx, manifest, a.art, inp) or {
			errors.destroy_error(err)
			return
		}
		valid := rep.is_valid() && rep.output.len == 2 && rep.output[0] == 0x11
		rep.destroy()
		if !valid {
			return
		}
	}
	a.ok = true
}

fn test_sandbox_concurrent_run_tsan() ! {
	mut cnt := &SerializedRunCounter{}
	defer {
		unsafe { free(cnt) }
	}
	prov := IsolationProviderRef{
		self:                  voidptr(cnt)
		name:                  'serialized-mock'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    mock_supports
		run_fn:                counting_mock_run
	}
	mut sb := &Sandbox{}
	sb_val := new_sandbox(SandboxConfig{
		backend:          .os_process_cgroups
		limits:           valid_limits()
		egress:           EgressPolicy{
			mode: .deny_all
		}
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, prov) or {
		unsafe { free(sb) }
		return err
	}
	unsafe {
		*sb = sb_val
	}
	defer {
		sb.destroy()
		unsafe { free(sb) }
	}
	art := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)

	mut w0 := &SandboxWorkerArgs{
		sb:    sb
		art:   art
		dig:   dig
		iters: 16
	}
	mut w1 := &SandboxWorkerArgs{
		sb:    sb
		art:   art
		dig:   dig
		iters: 16
	}
	mut w2 := &SandboxWorkerArgs{
		sb:    sb
		art:   art
		dig:   dig
		iters: 16
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn sandbox_concurrent_worker(w0)
	t1 := spawn sandbox_concurrent_worker(w1)
	t2 := spawn sandbox_concurrent_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
	assert cnt.calls == 48
}
