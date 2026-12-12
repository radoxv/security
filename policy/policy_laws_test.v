module policy

import base.clock
import observe
import security
import time

fn test_law_digest_order_invariance_and_deny_dominance() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	limits := PolicyLimits{
		max_rules:               16
		max_roles_per_principal: 8
	}
	r_a := PolicyRule{
		id:              'r-a'
		effect:          .allow
		issuer:          'https://idp.law.test'
		tenant_id:       't1'
		subject_match:   .exact_subject
		subject:         'alice'
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
	}
	r_b := PolicyRule{
		id:              'r-b'
		effect:          .allow
		issuer:          'https://idp.law.test'
		tenant_id:       't1'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .exact_role
		required_role:   'auditor'
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/audit'
	}
	r_c := PolicyRule{
		id:              'r-c'
		effect:          .deny
		issuer:          'https://idp.law.test'
		tenant_id:       't1'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
	}

	s1 := [r_a, r_b, r_c]
	s2 := [r_c, r_a, r_b]
	s3 := [r_b, r_c, r_a]
	defer {
		unsafe {
			(&array(&s1)).free()
			(&array(&s2)).free()
			(&array(&s3)).free()
		}
	}
	ver := PolicyVersion{
		id:       'law-v1'
		revision: 1
	}
	mut ps1 := new_policy_set(ver, s1, limits)!
	defer {
		ps1.destroy()
	}
	mut ps2 := new_policy_set(ver, s2, limits)!
	defer {
		ps2.destroy()
	}
	mut ps3 := new_policy_set(ver, s3, limits)!
	defer {
		ps3.destroy()
	}
	assert ps1.digest().equal(ps2.digest())
	assert ps1.digest().equal(ps3.digest())

	req := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.law.test'
			tenant_id: 't1'
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 't1'
			path:      '/data/x'
		}
	}
	ptrs := [&ps1, &ps2, &ps3]
	defer {
		unsafe { (&array(&ptrs)).free() }
	}
	for ps_ptr in ptrs {
		mut d := authorize(ps_ptr, &req, clk)!
		assert !d.is_allowed()
		assert d.reason == .explicit_deny
		d.destroy()
	}
}
