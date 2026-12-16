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

fn synth_idx_rule_id(i int) string {
	return 'idx-r-${i:03d}'
}

fn synth_tsan_role_rule_id(i int) string {
	return 'role-rule-${i:02d}'
}

fn synth_tsan_role(i int) string {
	return 'r${i}'
}

fn synth_tsan_bulk_id(i int) string {
	return 'bulk-${i:03d}'
}

fn synth_tsan_bulk_pfx(i int) string {
	return '/bulk/p-${i}'
}

fn free_test_str_elems(xs []string) {
	for i := 0; i < xs.len; i++ {
		if xs[i].len > 0 {
			unsafe { xs[i].free() }
		}
	}
}

fn test_indexed_error_precedence_and_idempotent_destroy() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1_700_000_000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	// Build an indexed (> 32 rules) PolicySet and verify error precedence and double destroy().
	mut owned_ids := []string{cap: 70}
	unsafe { owned_ids.flags.set(.noslices) }
	defer {
		free_test_str_elems(owned_ids)
		unsafe { (&array(&owned_ids)).free() }
	}
	mut rules := []PolicyRule{cap: 64}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}
	for i := 0; i < 64; i++ {
		id := synth_idx_rule_id(i)
		owned_ids << id
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/data'
		}
	}
	ver := PolicyVersion{
		id:       'idx-v1'
		revision: 1
	}
	limits := PolicyLimits{
		max_rules:               64
		max_roles_per_principal: 2
	}

	// Duplicate detection on large (> 32) set fails closed with err_duplicate_rule and zero leaks.
	mut dup_rules := []PolicyRule{cap: 64}
	unsafe { dup_rules.flags.set(.noslices) }
	for i := 0; i < 63; i++ {
		dup_rules << rules[i]
	}
	dup_rules << rules[17]
	defer {
		unsafe { dup_rules.free() }
	}
	if _ := new_policy_set(ver, dup_rules, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_rule
		errors.destroy_error(err)
	}

	mut ps := new_policy_set(ver, rules, limits)!
	defer {
		ps.destroy()
	}
	assert ps.idx.active
	assert ps.rule_count() == 64

	// Uninitialized zero PolicySet fails with err_uninitialized.
	zero_ps := PolicySet{}
	valid_req := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/item'
		}
	}
	if _ := authorize(&zero_ps, &valid_req, clk) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Invalid clock fails with err_invalid_config.
	bad_clk := observe.ClockRef{}
	if _ := authorize(&ps, &valid_req, bad_clk) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Invalid request fails with security.err_invalid_input.
	bad_req := PolicyRequest{
		principal: valid_req.principal
		action:    valid_req.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/../etc/passwd'
		}
	}
	if _ := authorize(&ps, &bad_req, clk) {
		assert false
	} else {
		assert errors.code_of(err) == security.err_invalid_input
		errors.destroy_error(err)
	}

	// Role count over limit fails with err_limit_exceeded.
	too_many_roles := ['r1', 'r2', 'r3']
	defer {
		unsafe { (&array(&too_many_roles)).free() }
	}
	over_req := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
			roles:     too_many_roles
		}
		action:    valid_req.action
		resource:  valid_req.resource
	}
	if _ := authorize(&ps, &over_req, clk) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Exercise all 3 index safety-cap fallback exits (rules_cap, words_cap, postings_cap)
	// and verify zero-leak teardown and fallback linear-scan parity.
	// Build a 200-rule slice with both dense (c=198) and sparse-spread (c=2, span=4) slots
	// to exercise rules_cap, words_cap == 0, and postings_cap == 0 fallback paths.
	mut sp_owned := []string{cap: 210}
	unsafe { sp_owned.flags.set(.noslices) }
	defer {
		free_test_str_elems(sp_owned)
		unsafe { (&array(&sp_owned)).free() }
	}
	mut sp_rules := []PolicyRule{cap: 200}
	unsafe { sp_rules.flags.set(.noslices) }
	defer {
		unsafe { sp_rules.free() }
	}
	sp_rules << PolicyRule{
		id:              '000-sp'
		effect:          .deny
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .exact_subject
		subject:         'sp-u'
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
	}
	for i := 0; i < 198; i++ {
		id := synth_idx_rule_id(i)
		sp_owned << id
		sp_rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/data'
		}
	}
	sp_rules << PolicyRule{
		id:              'zzz-sp'
		effect:          .allow
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .exact_subject
		subject:         'sp-u'
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
	}
	// Exercise all 3 index safety-cap fallback exits (rules_cap, words_cap, postings_cap),
	// verifying zero-leak teardown AND exact authorize() decision parity on each fallback PolicySet.
	mut ps_sp := new_policy_set(ver, sp_rules, PolicyLimits{
		max_rules:               256
		max_roles_per_principal: 4
	})!
	defer {
		ps_sp.destroy()
	}
	assert ps_sp.idx.active

	req_sp_deny := PolicyRequest{
		principal: security.Principal{
			subject:   'sp-u'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/data/item'
		}
	}
	req_sp_allow := PolicyRequest{
		principal: security.Principal{
			subject:   'other-u'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
		}
		action:    req_sp_deny.action
		resource:  req_sp_deny.resource
	}
	mut ref_deny := authorize(&ps_sp, &req_sp_deny, clk)!
	defer {
		ref_deny.destroy()
	}
	mut ref_allow := authorize(&ps_sp, &req_sp_allow, clk)!
	defer {
		ref_allow.destroy()
	}
	assert ref_deny.reason == .explicit_deny && ref_deny.matched_rule_id == '000-sp'
	assert ref_allow.reason == .explicit_allow && ref_allow.matched_rule_id == 'idx-r-000'

	// Replace ps_sp.idx with each forced-inactive cap fallback and verify full 5-field parity.
	ps_sp.idx.destroy()
	ps_sp.idx = build_policy_index_with_caps(ps_sp.rules, 32, max_index_words, max_index_postings)
	assert !ps_sp.idx.active
	mut fb_r_d := authorize(&ps_sp, &req_sp_deny, clk)!
	defer {
		fb_r_d.destroy()
	}
	mut fb_r_a := authorize(&ps_sp, &req_sp_allow, clk)!
	defer {
		fb_r_a.destroy()
	}
	assert fb_r_d.effect == ref_deny.effect && fb_r_d.reason == ref_deny.reason
		&& fb_r_d.matched_rule_id == ref_deny.matched_rule_id
		&& fb_r_d.policy_version == ref_deny.policy_version && fb_r_d.detail == ref_deny.detail
	assert fb_r_a.effect == ref_allow.effect && fb_r_a.reason == ref_allow.reason
		&& fb_r_a.matched_rule_id == ref_allow.matched_rule_id
		&& fb_r_a.policy_version == ref_allow.policy_version && fb_r_a.detail == ref_allow.detail

	ps_sp.idx = build_policy_index_with_caps(ps_sp.rules, max_index_rules, 0, max_index_postings)
	assert !ps_sp.idx.active
	mut fb_w_d := authorize(&ps_sp, &req_sp_deny, clk)!
	defer {
		fb_w_d.destroy()
	}
	mut fb_w_a := authorize(&ps_sp, &req_sp_allow, clk)!
	defer {
		fb_w_a.destroy()
	}
	assert fb_w_d.effect == ref_deny.effect && fb_w_d.reason == ref_deny.reason
		&& fb_w_d.matched_rule_id == ref_deny.matched_rule_id
		&& fb_w_d.policy_version == ref_deny.policy_version && fb_w_d.detail == ref_deny.detail
	assert fb_w_a.effect == ref_allow.effect && fb_w_a.reason == ref_allow.reason
		&& fb_w_a.matched_rule_id == ref_allow.matched_rule_id
		&& fb_w_a.policy_version == ref_allow.policy_version && fb_w_a.detail == ref_allow.detail

	ps_sp.idx = build_policy_index_with_caps(ps_sp.rules, max_index_rules, max_index_words,
		0)
	assert !ps_sp.idx.active
	mut fb_p_d := authorize(&ps_sp, &req_sp_deny, clk)!
	defer {
		fb_p_d.destroy()
	}
	mut fb_p_a := authorize(&ps_sp, &req_sp_allow, clk)!
	defer {
		fb_p_a.destroy()
	}
	assert fb_p_d.effect == ref_deny.effect && fb_p_d.reason == ref_deny.reason
		&& fb_p_d.matched_rule_id == ref_deny.matched_rule_id
		&& fb_p_d.policy_version == ref_deny.policy_version && fb_p_d.detail == ref_deny.detail
	assert fb_p_a.effect == ref_allow.effect && fb_p_a.reason == ref_allow.reason
		&& fb_p_a.matched_rule_id == ref_allow.matched_rule_id
		&& fb_p_a.policy_version == ref_allow.policy_version && fb_p_a.detail == ref_allow.detail

	// Double destroy() is idempotent and subsequent authorize fails closed.
	ps.destroy()
	ps.destroy()
	assert !ps.is_valid()
	assert ps.rule_count() == 0
	if _ := authorize(&ps, &valid_req, clk) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn synth_tsan_deep_id(i int) string {
	return 'deep-tsan-${i:02d}'
}

fn synth_tsan_seg(i int) string {
	return '/d${i}'
}

fn synth_tsan_join(a string, b string) string {
	return '${a}${b}'
}

fn policy_reader_worker(ps &PolicySet, clk observe.ClockRef, deep_path string, worker_id int) int {
	roles_ok := ['reader', 'role-01']
	roles_many := ['r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12',
		'r13', 'r14', 'r15', 'r16', 'r17', 'reader']
	defer {
		unsafe {
			(&array(&roles_ok)).free()
			(&array(&roles_many)).free()
		}
	}
	for iter := 0; iter < 60; iter++ {
		mode := (worker_id + iter) % 6
		if mode == 0 {
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
					roles:     roles_ok
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/public/doc1'
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 1
			}
			ok := d.is_allowed() && d.reason == .explicit_allow
				&& d.matched_rule_id == 'allow-000'
			d.destroy()
			if !ok {
				return 2
			}
		} else if mode == 1 {
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
					roles:     roles_many
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data/secret/vault'
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 3
			}
			ok := !d.is_allowed() && d.reason == .explicit_deny
				&& d.matched_rule_id == 'deny-000'
			d.destroy()
			if !ok {
				return 4
			}
		} else if mode == 2 {
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'bob'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'delete' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'acme'
					path:      '/data2/file'
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 5
			}
			ok := !d.is_allowed() && d.reason == .default_deny && d.matched_rule_id == ''
			d.destroy()
			if !ok {
				return 6
			}
		} else if mode == 3 {
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'read' }
				resource:  security.ResourceRef{
					kind:      'doc'
					tenant_id: 'other'
					path:      '/data/public/doc1'
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 7
			}
			ok := !d.is_allowed() && d.reason == .tenant_mismatch
			d.destroy()
			if !ok {
				return 8
			}
		} else if mode == 4 {
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'only-worker'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'audit' }
				resource:  security.ResourceRef{
					kind:      'log'
					tenant_id: 'acme'
					path:      '/audit/2026'
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 9
			}
			ok := d.is_allowed() && d.reason == .explicit_allow
				&& d.matched_rule_id == 'single-audit'
			d.destroy()
			if !ok {
				return 10
			}
		} else {
			// Exercise > 16 matched ancestor prefixes (pfx_extra path) concurrently.
			req := PolicyRequest{
				principal: security.Principal{
					subject:   'alice'
					issuer:    'https://idp.tsan.test'
					tenant_id: 'acme'
				}
				action:    security.Action{ verb: 'deep' }
				resource:  security.ResourceRef{
					kind:      'tree'
					tenant_id: 'acme'
					path:      deep_path
				}
			}
			mut d := authorize(ps, &req, clk) or {
				errors.destroy_error(err)
				return 11
			}
			ok := d.is_allowed() && d.reason == .explicit_allow
				&& d.matched_rule_id == 'deep-tsan-00'
			d.destroy()
			if !ok {
				return 12
			}
		}
	}
	return 0
}

fn test_policy_set_concurrent_authorize_tsan() ! {
	now := i64(1_700_000_000)
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(now), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut owned_strs := []string{cap: 580}
	unsafe { owned_strs.flags.set(.noslices) }
	defer {
		free_test_str_elems(owned_strs)
		unsafe { (&array(&owned_strs)).free() }
	}
	mut rules := []PolicyRule{cap: 280}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}

	rules << PolicyRule{
		id:              'allow-000'
		effect:          .allow
		issuer:          'https://idp.tsan.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .exact_role
		required_role:   'reader'
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
	}
	rules << PolicyRule{
		id:              'deny-000'
		effect:          .deny
		issuer:          'https://idp.tsan.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data/secret'
	}
	rules << PolicyRule{
		id:              'single-audit'
		effect:          .allow
		issuer:          'https://idp.tsan.test'
		tenant_id:       'acme'
		subject_match:   .exact_subject
		subject:         'only-worker'
		role_match:      .any_role
		action_verb:     'audit'
		resource_kind:   'log'
		resource_prefix: '/audit'
	}
	for i := 0; i < 18; i++ {
		id := synth_tsan_role_rule_id(i)
		rname := synth_tsan_role(i)
		owned_strs << id
		owned_strs << rname
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.tsan.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .exact_role
			required_role:   rname
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/data/secret'
		}
	}
	for i := 0; i < 235; i++ {
		id := synth_tsan_bulk_id(i)
		pfx := synth_tsan_bulk_pfx(i % 32)
		owned_strs << id
		owned_strs << pfx
		rules << PolicyRule{
			id:              id
			effect:          if i % 10 == 0 {
				security.DecisionEffect.deny
			} else {
				security.DecisionEffect.allow
			}
			issuer:          'https://idp.tsan.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'write'
			resource_kind:   'doc'
			resource_prefix: pfx
		}
	}

	mut deep_acc := ''
	for i := 0; i < 19; i++ {
		seg := synth_tsan_seg(i)
		next_p := if deep_acc == '' { clone_str(seg) } else { synth_tsan_join(deep_acc, seg) }
		unsafe { seg.free() }
		owned_strs << next_p
		deep_acc = next_p
		id := synth_tsan_deep_id(i)
		owned_strs << id
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.tsan.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'deep'
			resource_kind:   'tree'
			resource_prefix: next_p
		}
	}
	deep_path := deep_acc

	mut ps := &PolicySet{}
	unsafe {
		*ps = new_policy_set(PolicyVersion{
			id:       'tsan-v1'
			revision: 1
		}, rules, PolicyLimits{
			max_rules:               280
			max_roles_per_principal: 32
		})!
	}
	defer {
		ps.destroy()
		ps.destroy()
		unsafe { free(ps) }
	}
	assert ps.idx.active

	mut threads := []thread int{cap: 8}
	unsafe { threads.flags.set(.noslices) }
	defer {
		unsafe { threads.free() }
	}
	for wid := 0; wid < 8; wid++ {
		threads << spawn policy_reader_worker(ps, clk, deep_path, wid)
	}
	// Join every worker before asserting so ps outlives all readers even on failure.
	mut results := []int{len: 8, cap: 8}
	defer {
		unsafe { results.free() }
	}
	for i := 0; i < threads.len; i++ {
		results[i] = threads[i].wait()
	}
	for res in results {
		assert res == 0
	}
}

fn verify_policy_cutoff_unicode_case(target_n int, expect_indexed bool, clk observe.ClockRef) ! {
	mut owned := []string{cap: target_n + 4}
	unsafe { owned.flags.set(.noslices) }
	defer {
		free_test_str_elems(owned)
		unsafe { (&array(&owned)).free() }
	}
	mut rules := []PolicyRule{cap: target_n}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}

	// Last rule alphabetically ('zzz-boundary') lands on bit 63 for R==64 and bit 0 of word 1 for R==65.
	rules << PolicyRule{
		id:              'zzz-boundary'
		effect:          .allow
		issuer:          'https://idp.uni.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/café/naïve'
	}
	rules << PolicyRule{
		id:              '000-deny-unicode'
		effect:          .deny
		issuer:          'https://idp.uni.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/café/naïve/秘密'
	}
	rules << PolicyRule{
		id:              'aaa-root-allow'
		effect:          .allow
		issuer:          'https://idp.uni.test'
		tenant_id:       'acme'
		subject_match:   .exact_subject
		subject:         'root-user'
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/'
	}
	for i := 0; i < target_n - 3; i++ {
		id := synth_idx_rule_id(i)
		owned << id
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.uni.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'write'
			resource_kind:   'doc'
			resource_prefix: '/other'
		}
	}

	mut ps := new_policy_set(PolicyVersion{
		id:       'uni-v1'
		revision: 1
	}, rules, PolicyLimits{
		max_rules:               128
		max_roles_per_principal: 8
	})!
	defer {
		ps.destroy()
	}
	assert ps.idx.active == expect_indexed

	// 1. Exact UTF-8 prefix match ('/café/naïve') and descendant ('/café/naïve/doc/extra/deep') allow via zzz-boundary.
	req_uni_exact := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.uni.test'
			tenant_id: 'acme'
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/café/naïve'
		}
	}
	mut d_exact := authorize(&ps, &req_uni_exact, clk)!
	defer {
		d_exact.destroy()
	}
	assert d_exact.is_allowed() && d_exact.matched_rule_id == 'zzz-boundary'

	req_uni_child := PolicyRequest{
		principal: req_uni_exact.principal
		action:    req_uni_exact.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/café/naïve/doc/extra/deep'
		}
	}
	mut d_child := authorize(&ps, &req_uni_child, clk)!
	defer {
		d_child.destroy()
	}
	assert d_child.is_allowed() && d_child.matched_rule_id == 'zzz-boundary'

	// 2. Exact longest-prefix boundary ('/café/naïve/秘密' == max_prefix_len) and descendant deny dominate allow.
	req_uni_exact_max := PolicyRequest{
		principal: req_uni_exact.principal
		action:    req_uni_exact.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/café/naïve/秘密'
		}
	}
	mut d_deny_exact := authorize(&ps, &req_uni_exact_max, clk)!
	defer {
		d_deny_exact.destroy()
	}
	assert !d_deny_exact.is_allowed() && d_deny_exact.reason == .explicit_deny
		&& d_deny_exact.matched_rule_id == '000-deny-unicode'

	req_uni_deny := PolicyRequest{
		principal: req_uni_exact.principal
		action:    req_uni_exact.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/café/naïve/秘密/k1'
		}
	}
	mut d_deny := authorize(&ps, &req_uni_deny, clk)!
	defer {
		d_deny.destroy()
	}
	assert !d_deny.is_allowed() && d_deny.reason == .explicit_deny
		&& d_deny.matched_rule_id == '000-deny-unicode'

	// 3. Sibling prefix '/café/naïve2' MUST NOT match '/café/naïve'.
	req_uni_sib := PolicyRequest{
		principal: req_uni_exact.principal
		action:    req_uni_exact.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/café/naïve2'
		}
	}
	mut d_sib := authorize(&ps, &req_uni_sib, clk)!
	defer {
		d_sib.destroy()
	}
	assert !d_sib.is_allowed() && d_sib.reason == .default_deny

	// 4. Root path '/' matches '/' rule only for authorized subject, and denies others.
	req_root_ok := PolicyRequest{
		principal: security.Principal{
			subject:   'root-user'
			issuer:    'https://idp.uni.test'
			tenant_id: 'acme'
		}
		action:    req_uni_exact.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'acme'
			path:      '/'
		}
	}
	mut d_root := authorize(&ps, &req_root_ok, clk)!
	defer {
		d_root.destroy()
	}
	assert d_root.is_allowed() && d_root.matched_rule_id == 'aaa-root-allow'

	req_root_deny := PolicyRequest{
		principal: req_uni_exact.principal
		action:    req_uni_exact.action
		resource:  req_root_ok.resource
	}
	mut d_rdeny := authorize(&ps, &req_root_deny, clk)!
	defer {
		d_rdeny.destroy()
	}
	assert !d_rdeny.is_allowed() && d_rdeny.reason == .default_deny
}

fn test_policy_bitmap_cutoff_word_boundary_unicode_and_slash_paths() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1_700_000_000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	// Pin adaptive cutoff (32 => linear, 33 => indexed) and word boundary (64/65 => indexed) independently.
	verify_policy_cutoff_unicode_case(32, false, clk)!
	verify_policy_cutoff_unicode_case(33, true, clk)!
	verify_policy_cutoff_unicode_case(64, true, clk)!
	verify_policy_cutoff_unicode_case(65, true, clk)!
}
