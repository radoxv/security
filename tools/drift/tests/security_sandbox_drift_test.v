module main

import base.context as bctx
import base.errors
import base.resources
import drift_v
import inspect
import security.capabilities
import security.sandbox
import x.json2

struct SbDriftState {
mut:
	called           bool
	saw_egress_count int
	saw_first_egress string
	saw_digest_match bool
	expected_digest  inspect.Digest
}

fn sb_drift_supports(self voidptr, policy sandbox.EffectiveSandboxPolicy) bool {
	_ = self
	_ = policy
	return true
}

fn sb_drift_incapable(self voidptr, policy sandbox.EffectiveSandboxPolicy) bool {
	_ = self
	_ = policy
	return false
}

fn sb_drift_run(self voidptr, mut ctx bctx.Context, manifest sandbox.PluginManifest, artifact_bytes []u8, policy sandbox.EffectiveSandboxPolicy, input []u8, mut dst []u8) !sandbox.ProviderRunResult {
	_ = ctx
	_ = manifest
	_ = artifact_bytes
	_ = input
	_ = dst
	if self != unsafe { nil } {
		mut st := unsafe { &SbDriftState(self) }
		st.called = true
		st.saw_egress_count = policy.egress.allowed.len
		if policy.egress.allowed.len > 0 {
			st.saw_first_egress = '${policy.egress.allowed[0].host}:${policy.egress.allowed[0].port}'
		}
		st.saw_digest_match = policy.artifact_digest.equal(st.expected_digest)
	}
	return sandbox.ProviderRunResult{
		outcome:    .exited_ok
		exit_code:  0
		output_len: 0
	}
}

fn sb_drift_limits() sandbox.SandboxLimits {
	return sandbox.SandboxLimits{
		memory_bytes:     resources.finite_limit(64 * 1024 * 1024)
		cpu_ms:           resources.finite_limit(1000)
		fuel:             resources.finite_limit(100000)
		wall_timeout_ms:  1000
		max_output_bytes: 1024
		max_open_fds:     8
	}
}

struct ReportedInterruptionState {
mut:
	now    u64
	cancel &bctx.Cancel = unsafe { nil }
}

fn reported_interruption_clock(self voidptr) u64 {
	return unsafe { (&ReportedInterruptionState(self)).now }
}

fn reported_interruption_provider(self voidptr, mut ctx bctx.Context, _ sandbox.PluginManifest, _ []u8, _ sandbox.EffectiveSandboxPolicy, _ []u8, mut dst []u8) !sandbox.ProviderRunResult {
	if ctx.cause_code() != 0 {
		return error('provider invoked with an already interrupted context')
	}
	mut state := unsafe { &ReportedInterruptionState(self) }
	if state.cancel == unsafe { nil } {
		state.now = 100
	} else {
		state.cancel.cancel()
	}
	dst[0] = `x`
	return sandbox.ProviderRunResult{
		outcome:           .exited_error
		exit_code:         17
		output_len:        1
		wall_elapsed_ms:   42
		memory_peak_bytes: 4096
		fuel_consumed:     123
	}
}

fn run_interrupted_provider(timeout bool, legacy bool) !sandbox.ExitReport {
	mut state := ReportedInterruptionState{}
	clock := bctx.new_monotonic_source(reported_interruption_clock, &state, 1)!
	mut root := bctx.background_with_clock(clock)!
	defer {
		root.destroy()
	}
	mut bctx_run, mut cancel := bctx.with_deadline_bounded(mut root, 100, 4, 4)!
	defer {
		cancel.close()
		bctx_run.destroy()
	}
	if !timeout {
		state.cancel = &cancel
	}
	mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
		backend:          .os_process_cgroups
		limits:           sb_drift_limits()
		egress:           sandbox.EgressPolicy{ mode: .deny_all }
		tcb_boundary:     'linux-ns-cgroup-v2'
		enforcement_mode: .os_enforced_required
	}, sandbox.IsolationProviderRef{
		self:                  &state
		name:                  'interrupting-mock'
		backend:               .os_process_cgroups
		enforces_os_isolation: true
		supports_policy_fn:    sb_drift_supports
		run_fn:                reported_interruption_provider
	})!
	defer {
		sb.destroy()
	}
	artifact := [u8(1)]
	defer {
		unsafe { artifact.free() }
	}
	manifest := sandbox.PluginManifest{
		name:             'p1'
		abi_version:      1
		artifact_digest:  inspect.sha256_bytes(artifact)
		required_backend: .os_process_cgroups
	}
	if legacy {
		return sb.run(mut bctx_run, manifest, artifact, []u8{})
	}
	return sb.run_reported(mut bctx_run, manifest, artifact, []u8{})
}

fn legacy_interruption_code(timeout bool) int {
	if mut report := run_interrupted_provider(timeout, true) {
		report.destroy()
		return 0
	} else {
		code := errors.code_of(err)
		errors.destroy_error(err)
		return code
	}
}

fn observe_sandbox_interruption(mut ctx drift_v.DriftContext, case_id string) ! {
	mut canceled := run_interrupted_provider(false, false)!
	defer {
		canceled.destroy()
	}
	mut timed_out := run_interrupted_provider(true, false)!
	defer {
		timed_out.destroy()
	}
	output := canceled.output.bytestr()
	timeout_output := timed_out.output.bytestr()
	defer {
		unsafe {
			output.free()
			timeout_output.free()
		}
	}
	obs := json2.Any({
		'ok':                        json2.Any(canceled.is_valid() && timed_out.is_valid())
		'status':                    json2.Any(canceled.outcome.str())
		'timeout_status':            json2.Any(timed_out.outcome.str())
		'text_output':               json2.Any(output)
		'timeout_output':            json2.Any(timeout_output)
		'exit_code':                 json2.Any(canceled.exit_code)
		'wall_elapsed_ms':           json2.Any(canceled.wall_elapsed_ms)
		'memory_peak_bytes':         json2.Any(canceled.memory_peak_bytes)
		'fuel_consumed':             json2.Any(canceled.fuel_consumed)
		'timeout_exit_code':         json2.Any(timed_out.exit_code)
		'timeout_wall_elapsed_ms':   json2.Any(timed_out.wall_elapsed_ms)
		'timeout_memory_peak_bytes': json2.Any(timed_out.memory_peak_bytes)
		'timeout_fuel_consumed':     json2.Any(timed_out.fuel_consumed)
		'canceled_legacy_code':      json2.Any(legacy_interruption_code(false))
		'timeout_legacy_code':       json2.Any(legacy_interruption_code(true))
	})
	encoded := obs.json_str()
	defer {
		unsafe { encoded.free() }
	}
	ctx.check_projection(case_id, encoded)!
	if !ctx.in_mutation {
		ctx.record_observation_with_writes(case_id, json2.decode[json2.Any](encoded)!, []string{})
	}
}

fn run_sandbox_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	if op == 'sb_reported_interruption' {
		observe_sandbox_interruption(mut ctx, case_id)!
		return
	}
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
		'sb_missing_provider' {
			if _ := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sb_incapable_provider' {
			if _ := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				name:                  'incapable'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_incapable
				run_fn:                sb_drift_run
			}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sb_run_valid_manifest' {
			mut st := SbDriftState{}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut rep := sb.run(mut bctx_val, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
			}, art, []u8{})!
			defer {
				rep.destroy()
			}
			status = 'exited_ok'
			int_out = i64(rep.exit_code)
			bool_out = rep.enforced_by_os
			text_out = if rep.tcb_boundary == '' { '' } else { rep.tcb_boundary.clone() }
		}
		'sb_hostcall_denied' {
			mut st := SbDriftState{}
			allowed := ['log']
			bad := ['exec']
			defer {
				unsafe {
					(&array(&allowed)).free()
					(&array(&bad)).free()
				}
			}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				hostcalls:        sandbox.HostCallPolicy{ allowed_calls: allowed }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			if _ := sb.run(mut bctx_val, sandbox.PluginManifest{
				name:                'p1'
				abi_version:         1
				artifact_digest:     dig
				required_backend:    .os_process_cgroups
				requested_hostcalls: bad
			}, art, []u8{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = st.called
		}
		'sb_mount_escalation_denied' {
			mut st := SbDriftState{}
			mounts := [
				sandbox.MountRule{
					host_path:  '/srv/ro'
					guest_path: '/in'
					mode:       .read_only
				},
			]
			req_mounts := [
				sandbox.MountRule{
					host_path:  '/srv/ro'
					guest_path: '/in'
					mode:       .read_write
				},
			]
			defer {
				unsafe {
					(&array(&mounts)).free()
					(&array(&req_mounts)).free()
				}
			}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				mounts:           mounts
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			if _ := sb.run(mut bctx_val, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
				requested_mounts: req_mounts
			}, art, []u8{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = st.called
		}
		'sb_egress_denied' {
			mut st := SbDriftState{}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			if _ := sb.run(mut bctx_val, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
				needs_network:    true
			}, art, []u8{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = st.called
		}
		'sb_canceled_context' {
			mut st := SbDriftState{}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut root_ctx := bctx.background()
			defer {
				root_ctx.destroy()
			}
			mut cctx, mut cancel := bctx.with_cancel_bounded(mut root_ctx, 4, 4)!
			defer {
				cancel.close()
				cctx.destroy()
			}
			cancel.cancel()
			if _ := sb.run(mut cctx, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
			}, art, []u8{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = st.called
		}
		'sb_unlimited_memory_rejected' {
			bad_limits := sandbox.SandboxLimits{
				memory_bytes:     resources.unlimited_limit()
				cpu_ms:           resources.finite_limit(1000)
				fuel:             resources.finite_limit(100000)
				wall_timeout_ms:  1000
				max_output_bytes: 1024
				max_open_fds:     8
			}
			if _ := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           bad_limits
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sb_deadline_timeout' {
			mut st := SbDriftState{}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			art := [u8(1), 2, 3, 4]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut root_ctx := bctx.background()
			defer {
				root_ctx.destroy()
			}
			mut dctx, mut cancel := bctx.with_deadline_bounded(mut root_ctx, 1, 4, 4)!
			defer {
				cancel.close()
				dctx.destroy()
			}
			if _ := sb.run(mut dctx, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
			}, art, []u8{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sb_provider_receives_egress_allowlist' {
			art := [u8(5), 6, 7, 8]
			defer {
				unsafe { art.free() }
			}
			dig := inspect.sha256_bytes(art)
			mut st := SbDriftState{
				expected_digest: dig
			}
			egress_rules := [
				capabilities.EgressRule{
					scheme: 'https'
					host:   'api.acme.test'
					port:   443
				},
			]
			defer {
				unsafe { (&array(&egress_rules)).free() }
			}
			mut sb := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{
					mode:    .allowlist_only
					allowed: egress_rules
				}
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .os_enforced_required
			}, sandbox.IsolationProviderRef{
				self:                  &st
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			})!
			defer {
				sb.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut rep := sb.run(mut bctx_val, sandbox.PluginManifest{
				name:             'p1'
				abi_version:      1
				artifact_digest:  dig
				required_backend: .os_process_cgroups
				needs_network:    true
			}, art, []u8{})!
			defer {
				rep.destroy()
			}
			int_out = i64(st.saw_egress_count)
			text_out = st.saw_first_egress
			bool_out = st.saw_digest_match
		}
		'sb_unset_enforcement_mode' {
			if _ := sandbox.new_sandbox(sandbox.SandboxConfig{
				backend:          .os_process_cgroups
				limits:           sb_drift_limits()
				egress:           sandbox.EgressPolicy{ mode: .deny_all }
				tcb_boundary:     'linux-ns-cgroup-v2'
				enforcement_mode: .unset
			}, sandbox.IsolationProviderRef{
				name:                  'os-prov'
				backend:               .os_process_cgroups
				enforces_os_isolation: true
				supports_policy_fn:    sb_drift_supports
				run_fn:                sb_drift_run
			}) {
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
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_security_sandbox_contract() ! {
	cases := [
		'missing-provider-fails-closed-no-native-fallback',
		'incapable-provider-fails-closed',
		'valid-manifest-runs-through-provider-and-reports-tcb',
		'disallowed-hostcall-rejected-before-provider-invocation',
		'mount-escalation-readonly-to-readwrite-rejected',
		'network-request-under-deny-all-egress-rejected',
		'canceled-context-aborts-before-execution',
		'unlimited-memory-limit-fails-closed',
		'deadline-exceeded-returns-timeout',
		'provider-receives-effective-egress-allowlist-and-verified-artifact',
		'unset-enforcement-mode-fails-closed',
		'reported-interruption-keeps-provider-accounting-and-legacy-errors',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-sandbox'
		test:     'tools.drift.tests.security_sandbox_drift_test#test_security_sandbox_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_sandbox_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
