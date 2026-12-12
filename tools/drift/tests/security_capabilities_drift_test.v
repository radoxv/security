module main

import base.clock
import base.errors
import drift_v
import observe
import security.capabilities
import time
import x.json2

fn run_capabilities_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut hex_out := ''
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	match op {
		'cap_delegate_valid' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			root := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv/data'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_write | capabilities.right_delegate
				expires_at_unix: 1700000200
			})!
			child := reg.delegate(root, capabilities.CapabilitySpec{
				scope:           '/srv/data/reports'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000100
			})!
			reg.check(child, capabilities.right_read, '/srv/data/reports/q1.csv')!
			if _ := reg.check(child, capabilities.right_write, '/srv/data/reports/q1.csv') {
				bool_out = true
			} else {
				bool_out = false
				errors.destroy_error(err)
			}
		}
		'cap_delegate_amplify_rights' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			root := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv/data'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_delegate
				expires_at_unix: 1700000200
			})!
			if _ := reg.delegate(root, capabilities.CapabilitySpec{
				scope:           '/srv/data/reports'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_write
				expires_at_unix: 1700000100
			}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_delegate_widen_scope' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			root := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv/data'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_delegate
				expires_at_unix: 1700000200
			})!
			if _ := reg.delegate(root, capabilities.CapabilitySpec{
				scope:           '/srv/data2'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000100
			}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_cascading_revoke' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			root := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_delegate
				expires_at_unix: 1700000200
			})!
			b1 := reg.delegate(root, capabilities.CapabilitySpec{
				scope:           '/srv/a'
				tenant_id:       'acme'
				rights:          capabilities.right_read | capabilities.right_delegate
				expires_at_unix: 1700000200
			})!
			b1_child := reg.delegate(b1, capabilities.CapabilitySpec{
				scope:           '/srv/a/sub'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000200
			})!
			b2 := reg.delegate(root, capabilities.CapabilitySpec{
				scope:           '/srv/b'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000200
			})!
			int_out = i64(reg.revoke(b1)!)
			bool_out = reg.is_revoked(b1_child)!
			bool_sec = reg.is_revoked(b2)!
		}
		'cap_cross_store_rejected' {
			mut reg1 := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg1.destroy()
			}
			mut reg2 := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg2.destroy()
			}
			tok := reg1.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000200
			})!
			if _ := reg2.check(tok, capabilities.right_read, '/srv') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_expired_rejected' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 3
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			tok := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000050
			})!
			mc.set_wall(clock.from_v_time(time.unix(1700000050), .manual)!)!
			if _ := reg.check(tok, capabilities.right_read, '/srv') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_file_jail_escape' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 2
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			tok := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv/data'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000200
			})!
			mut fcap := reg.open_file_read_capability(tok, '/srv/data')!
			defer {
				fcap.destroy()
			}
			text_out = fcap.resolve_relative_path(mut reg, 'reports/q1.csv')!
			if _ := fcap.resolve_relative_path(mut reg, '../etc/passwd') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_egress_default_deny' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 2
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			tok := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/net/egress'
				tenant_id:       'acme'
				rights:          capabilities.right_network_egress
				expires_at_unix: 1700000200
			})!
			rules := [
				capabilities.EgressRule{
					scheme: 'https'
					host:   'api.acme.test'
					port:   443
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ncap := reg.open_network_egress_capability(tok, '/net/egress', rules)!
			defer {
				ncap.destroy()
			}
			ncap.authorize_destination(mut reg, 'https', 'api.acme.test', 443)!
			bool_out = true
			if _ := ncap.authorize_destination(mut reg, 'https', 'evil.test', 443) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'cap_file_revoked_live_rejected' {
			mut reg := capabilities.new_registry(capabilities.RegistryConfig{
				max_capabilities:     8
				max_delegation_depth: 2
				clock:                clk
			})!
			defer {
				reg.destroy()
			}
			tok := reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/srv/data'
				tenant_id:       'acme'
				rights:          capabilities.right_read
				expires_at_unix: 1700000200
			})!
			mut fcap := reg.open_file_read_capability(tok, '/srv/data')!
			defer {
				fcap.destroy()
			}
			_ = reg.revoke(tok)!
			if _ := fcap.resolve_relative_path(mut reg, 'reports/q1.csv') {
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

fn test_security_capabilities_contract() ! {
	cases := [
		'attenuated-delegation-and-scope-check-succeed',
		'delegation-rights-amplification-rejected-atomic',
		'delegation-scope-widening-rejected',
		'cascading-revocation-revokes-descendants-only',
		'cross-store-token-rejected',
		'expired-capability-rejected',
		'file-read-capability-jails-and-blocks-traversal',
		'network-egress-capability-default-deny',
		'file-read-capability-enforces-live-revocation',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-capabilities'
		test:     'tools.drift.tests.security_capabilities_drift_test#test_security_capabilities_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_capabilities_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
