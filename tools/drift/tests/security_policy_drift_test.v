module main

import base.clock
import base.errors
import drift_v
import observe
import security
import security.policy
import time
import x.json2

fn reason_str(r security.DecisionReason) string {
	return match r {
		.default_deny { 'default_deny' }
		.explicit_allow { 'explicit_allow' }
		.explicit_deny { 'explicit_deny' }
		.tenant_mismatch { 'tenant_mismatch' }
		else { 'other' }
	}
}

fn run_policy_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	limits := policy.PolicyLimits{
		max_rules:               16
		max_roles_per_principal: 8
	}
	ver := policy.PolicyVersion{
		id:       'pol-v1'
		revision: 1
	}

	match op {
		'pol_default_deny' {
			empty_rules := []policy.PolicyRule{}
			mut ps := policy.new_policy_set(ver, empty_rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/file'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
		}
		'pol_explicit_allow' {
			rules := [
				policy.PolicyRule{
					id:              'allow-reader'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .exact_role
					required_role:   'reader'
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			roles := ['reader']
			defer {
				unsafe { (&array(&roles)).free() }
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
					roles:     roles
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/file'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
			text_out = if d.matched_rule_id == '' { '' } else { d.matched_rule_id.clone() }
		}
		'pol_deny_overrides_allow' {
			rules := [
				policy.PolicyRule{
					id:              'allow-reader'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
				policy.PolicyRule{
					id:              'deny-sensitive'
					effect:          .deny
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data/secret'
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/secret/k'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
			text_out = if d.matched_rule_id == '' { '' } else { d.matched_rule_id.clone() }
		}
		'pol_cross_tenant_denied' {
			rules := [
				policy.PolicyRule{
					id:              'allow-reader'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'other'
					path:      '/data/file'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
		}
		'pol_expired_rule_ignored' {
			rules := [
				policy.PolicyRule{
					id:              'allow-expired'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
					not_after_unix:  1699999999
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/file'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
		}
		'pol_digest_order_invariant_and_sensitive' {
			r1 := policy.PolicyRule{
				id:              'r1'
				effect:          .allow
				issuer:          'https://idp.acme.test'
				tenant_id:       'acme'
				subject_match:   .any_authenticated_in_tenant
				role_match:      .any_role
				action_verb:     'read'
				resource_kind:   'doc'
				resource_prefix: '/data'
			}
			r2 := policy.PolicyRule{
				id:              'r2'
				effect:          .deny
				issuer:          'https://idp.acme.test'
				tenant_id:       'acme'
				subject_match:   .any_authenticated_in_tenant
				role_match:      .any_role
				action_verb:     'write'
				resource_kind:   'doc'
				resource_prefix: '/data'
			}
			r2_mod := policy.PolicyRule{
				id:              'r2'
				effect:          .allow
				issuer:          'https://idp.acme.test'
				tenant_id:       'acme'
				subject_match:   .any_authenticated_in_tenant
				role_match:      .any_role
				action_verb:     'write'
				resource_kind:   'doc'
				resource_prefix: '/data'
			}
			a1 := [r1, r2]
			a2 := [r2, r1]
			a3 := [r1, r2_mod]
			defer {
				unsafe {
					(&array(&a1)).free()
					(&array(&a2)).free()
					(&array(&a3)).free()
				}
			}
			mut ps1 := policy.new_policy_set(ver, a1, limits)!
			defer {
				ps1.destroy()
			}
			mut ps2 := policy.new_policy_set(ver, a2, limits)!
			defer {
				ps2.destroy()
			}
			mut ps3 := policy.new_policy_set(ver, a3, limits)!
			defer {
				ps3.destroy()
			}
			bool_out = ps1.digest().equal(ps2.digest())
			bool_sec = !ps1.digest().equal(ps3.digest())
		}
		'pol_duplicate_rule_id' {
			rules := [
				policy.PolicyRule{
					id:              'dup'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
				policy.PolicyRule{
					id:              'dup'
					effect:          .deny
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			if _ := policy.new_policy_set(ver, rules, limits) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'pol_cross_issuer_denied' {
			rules := [
				policy.PolicyRule{
					id:              'allow-idp1'
					effect:          .allow
					issuer:          'https://idp1.acme.test'
					tenant_id:       'acme'
					subject_match:   .exact_subject
					subject:         'alice'
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: '/data'
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp2.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/file'
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
		}
		'pol_prefix_boundary_data2' {
			pfx := ctx.when_str(case_id, 'text_arg')!
			tgt := ctx.when_str(case_id, 'text_secondary')!
			rules := [
				policy.PolicyRule{
					id:              'allow-pfx'
					effect:          .allow
					issuer:          'https://idp.acme.test'
					tenant_id:       'acme'
					subject_match:   .any_authenticated_in_tenant
					role_match:      .any_role
					action_verb:     'read'
					resource_kind:   'doc'
					resource_prefix: pfx
				},
			]
			defer {
				unsafe { (&array(&rules)).free() }
			}
			mut ps := policy.new_policy_set(ver, rules, limits)!
			defer {
				ps.destroy()
			}
			req := policy.PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.acme.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      tgt
				}
			}
			mut d := policy.authorize(&ps, &req, clk)!
			defer {
				d.destroy()
			}
			bool_out = d.is_allowed()
			status = reason_str(d.reason)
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

fn test_security_policy_contract() ! {
	cases := [
		'empty-policy-set-denies-by-default',
		'matching-allow-rule-grants-with-audit-metadata',
		'explicit-deny-overrides-matching-allow',
		'cross-tenant-request-denied-even-with-matching-verb',
		'expired-allow-rule-ignored-falls-back-to-default-deny',
		'permuted-rule-order-produces-identical-canonical-digest-and-mutation-changes-it',
		'duplicate-rule-id-fails-closed',
		'cross-issuer-same-subject-and-tenant-denied',
		'prefix-segment-boundary-blocks-sibling-data2',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'security-policy'
		test:     'tools.drift.tests.security_policy_drift_test#test_security_policy_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_policy_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
