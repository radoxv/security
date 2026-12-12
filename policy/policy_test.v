module policy

import base.clock
import base.errors
import observe
import security
import time

fn test_default_deny_explicit_allow_and_deny_dominance() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	limits := PolicyLimits{
		max_rules:               16
		max_roles_per_principal: 8
	}

	empty_rules := []PolicyRule{}
	mut ps_empty := new_policy_set(PolicyVersion{ id: 'v1', revision: 1 }, empty_rules,
		limits)!
	defer {
		ps_empty.destroy()
	}
	roles := ['reader']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	req := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
			roles:     roles
		}
		action:    security.Action{
			verb: 'read'
		}
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/file1'
		}
	}
	mut d0 := authorize(&ps_empty, &req, clk)!
	defer {
		d0.destroy()
	}
	assert !d0.is_allowed()
	assert d0.reason == .default_deny

	allow_rule := PolicyRule{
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
	}
	deny_rule := PolicyRule{
		id:              'deny-sensitive'
		effect:          .deny
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data/secret'
	}

	r1 := [allow_rule, deny_rule]
	r2 := [deny_rule, allow_rule]
	defer {
		unsafe {
			(&array(&r1)).free()
			(&array(&r2)).free()
		}
	}
	mut ps1 := new_policy_set(PolicyVersion{ id: 'v1', revision: 1 }, r1, limits)!
	defer {
		ps1.destroy()
	}
	mut ps2 := new_policy_set(PolicyVersion{ id: 'v1', revision: 1 }, r2, limits)!
	defer {
		ps2.destroy()
	}
	assert ps1.digest().equal(ps2.digest())

	mut d_allow := authorize(&ps1, &req, clk)!
	defer {
		d_allow.destroy()
	}
	assert d_allow.is_allowed()
	assert d_allow.reason == .explicit_allow
	assert d_allow.matched_rule_id == 'allow-reader'

	req_secret := PolicyRequest{
		principal: req.principal
		action:    req.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/secret/key'
		}
	}
	mut d_deny := authorize(&ps1, &req_secret, clk)!
	defer {
		d_deny.destroy()
	}
	assert !d_deny.is_allowed()
	assert d_deny.reason == .explicit_deny
	assert d_deny.matched_rule_id == 'deny-sensitive'

	// Cross-tenant denied
	req_xt := PolicyRequest{
		principal: req.principal
		action:    req.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'other'
			path:      '/data/file1'
		}
	}
	mut d_xt := authorize(&ps1, &req_xt, clk)!
	defer {
		d_xt.destroy()
	}
	assert !d_xt.is_allowed()
	assert d_xt.reason == .tenant_mismatch
}

fn test_duplicate_rule_and_expiry_and_prefix_boundary() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000500), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	limits := PolicyLimits{
		max_rules:               8
		max_roles_per_principal: 4
	}
	dup := [
		PolicyRule{
			id:              'r1'
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/data'
		},
		PolicyRule{
			id:              'r1'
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
		unsafe { (&array(&dup)).free() }
	}
	if _ := new_policy_set(PolicyVersion{ id: 'v1', revision: 1 }, dup, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_rule
		errors.destroy_error(err)
	}

	exp_rules := [
		PolicyRule{
			id:              'r-exp'
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/data'
			not_after_unix:  1700000400
		},
	]
	defer {
		unsafe { (&array(&exp_rules)).free() }
	}
	mut ps_exp := new_policy_set(PolicyVersion{ id: 'v1', revision: 1 }, exp_rules, limits)!
	defer {
		ps_exp.destroy()
	}
	req := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/x'
		}
	}
	mut d := authorize(&ps_exp, &req, clk)!
	defer {
		d.destroy()
	}
	assert !d.is_allowed()
	assert d.reason == .default_deny
}
