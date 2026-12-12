module sandbox

import base.context as bctx
import base.errors
import base.resources
import inspect

fn law_supports(self voidptr, policy EffectiveSandboxPolicy) bool {
	_ = self
	_ = policy
	return true
}

fn law_run(self voidptr, mut ctx bctx.Context, manifest PluginManifest, artifact_bytes []u8, policy EffectiveSandboxPolicy, input []u8, mut dst []u8) !ProviderRunResult {
	_ = self
	_ = ctx
	_ = manifest
	_ = artifact_bytes
	_ = policy
	_ = input
	_ = dst
	return ProviderRunResult{
		outcome:    .exited_ok
		exit_code:  0
		output_len: 0
	}
}

fn test_law_no_fallback_and_least_privilege() ! {
	limits := SandboxLimits{
		memory_bytes:     resources.finite_limit(32 * 1024 * 1024)
		cpu_ms:           resources.finite_limit(500)
		fuel:             resources.finite_limit(50000)
		wall_timeout_ms:  500
		max_output_bytes: 256
		max_open_fds:     4
	}
	// os_enforced_required with enforces_os_isolation=false must fail closed
	if _ := new_sandbox(SandboxConfig{
		backend:          .wasi_runtime
		limits:           limits
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'wasi-test'
		enforcement_mode: .os_enforced_required
	}, IsolationProviderRef{
		name:                  'mock'
		backend:               .wasi_runtime
		enforces_os_isolation: false
		supports_policy_fn:    law_supports
		run_fn:                law_run
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_incapable
		errors.destroy_error(err)
	}

	// Backend mismatch must fail closed
	if _ := new_sandbox(SandboxConfig{
		backend:          .microvm
		limits:           limits
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'firecracker'
		enforcement_mode: .test_mock_only
	}, IsolationProviderRef{
		name:                  'wasi'
		backend:               .wasi_runtime
		enforces_os_isolation: false
		supports_policy_fn:    law_supports
		run_fn:                law_run
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_provider_incapable
		errors.destroy_error(err)
	}

	mut sb := new_sandbox(SandboxConfig{
		backend:          .wasi_runtime
		limits:           limits
		egress:           EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'wasi-mock'
		enforcement_mode: .test_mock_only
	}, IsolationProviderRef{
		name:                  'wasi'
		backend:               .wasi_runtime
		enforces_os_isolation: false
		supports_policy_fn:    law_supports
		run_fn:                law_run
	})!
	defer {
		sb.destroy()
	}
	art := [u8(9), 8, 7]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut rep := sb.run(mut ctx, PluginManifest{
		name:             'law-plugin'
		abi_version:      1
		artifact_digest:  dig
		required_backend: .wasi_runtime
	}, art, []u8{})!
	defer {
		rep.destroy()
	}
	assert !rep.enforced_by_os
	assert rep.tcb_boundary == 'wasi-mock'
}
