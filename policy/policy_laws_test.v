module policy

import base.clock
import observe
import security
import time

struct OracleDecision {
	effect          security.DecisionEffect
	reason          security.DecisionReason
	policy_version  string
	matched_rule_id string
	detail          string
}

// Completely independent brute-force linear reference oracle operating directly
// on the caller's unpartitioned input rule slice and security.path_contains.
fn oracle_authorize(ver_id string, rules []PolicyRule, req &PolicyRequest, now i64) OracleDecision {
	if req.principal.tenant_id != req.resource.tenant_id {
		return OracleDecision{
			effect:          .deny
			reason:          .tenant_mismatch
			policy_version:  ver_id
			matched_rule_id: ''
			detail:          'principal tenant does not match resource tenant'
		}
	}
	mut best_deny := -1
	mut best_allow := -1
	for i := 0; i < rules.len; i++ {
		r := rules[i]
		if r.not_after_unix != 0 && now > r.not_after_unix {
			continue
		}
		if r.issuer != req.principal.issuer || r.tenant_id != req.principal.tenant_id {
			continue
		}
		if r.subject_match == .exact_subject && r.subject != req.principal.subject {
			continue
		}
		if r.role_match == .exact_role && r.required_role !in req.principal.roles {
			continue
		}
		if r.action_verb != req.action.verb || r.resource_kind != req.resource.kind {
			continue
		}
		if !security.path_contains(r.resource_prefix, req.resource.path) {
			continue
		}
		if r.effect == .deny {
			if best_deny < 0 || r.id < rules[best_deny].id {
				best_deny = i
			}
		} else if r.effect == .allow {
			if best_allow < 0 || r.id < rules[best_allow].id {
				best_allow = i
			}
		}
	}
	if best_deny >= 0 {
		return OracleDecision{
			effect:          .deny
			reason:          .explicit_deny
			policy_version:  ver_id
			matched_rule_id: rules[best_deny].id
			detail:          'denied by explicit deny rule'
		}
	}
	if best_allow >= 0 {
		return OracleDecision{
			effect:          .allow
			reason:          .explicit_allow
			policy_version:  ver_id
			matched_rule_id: rules[best_allow].id
			detail:          'allowed by matching policy rule'
		}
	}
	return OracleDecision{
		effect:          .deny
		reason:          .default_deny
		policy_version:  ver_id
		matched_rule_id: ''
		detail:          'no matching allow rule'
	}
}

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next() u64 {
	mut x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * u64(2685821657736338717)
}

fn (mut r LawRng) intn(n int) int {
	return int(r.next() % u64(n))
}

fn assert_decision_parity(got &security.Decision, want OracleDecision) {
	assert got.effect == want.effect
	assert got.reason == want.reason
	assert got.policy_version == want.policy_version
	assert got.matched_rule_id == want.matched_rule_id
	assert got.detail == want.detail
}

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

fn synth_law_rule_id(id_num int, i int) string {
	return 'rule-${id_num:05d}-${i:03d}'
}

fn synth_law_user(n int) string {
	return 'u-${n}'
}

fn synth_law_path_sib(base_p string) string {
	return '${base_p}2'
}

fn synth_law_path_leaf(base_p string) string {
	return '${base_p}/leaf'
}

fn synth_fill_id(i int) string {
	return 'fill-${i:03d}'
}

fn synth_deep_seg(d int) string {
	return '/s${d}'
}

fn synth_join_path(pfx string, seg string) string {
	return '${pfx}${seg}'
}

fn synth_deep_pid(d int) string {
	return 'deep-p-${d:02d}'
}

fn synth_deep_rid(d int) string {
	return 'deep-r-${d:02d}'
}

fn synth_role_name(d int) string {
	return 'role-${d:02d}'
}

fn synth_mid_id(i int) string {
	return 'mid-${i:03d}'
}

fn free_str_elems(xs []string) {
	for i := 0; i < xs.len; i++ {
		if xs[i].len > 0 {
			unsafe { xs[i].free() }
		}
	}
}

struct ParityStats {
mut:
	allows        int
	explicit_deny int
	default_deny  int
	tenant_mis    int
}

fn check_single_differential_query(ps &PolicySet, ps_rev &PolicySet, clk observe.ClockRef, ver_id string, rules []PolicyRule, issuers []string, tenants []string, actions []string, kinds []string, roles_pool []string, prefixes []string, now i64, q int, mut rng LawRng, mut stats ParityStats) ! {
	// Derive 60% of queries from an existing rule (mutating 0 or 1 field) so allow,
	// explicit-deny, and allow+deny conflict paths are richly exercised (never vacuous).
	derive := rules.len > 0 && (q % 5 < 3)
	base_rule := if derive { rules[rng.intn(rules.len)] } else { PolicyRule{} }
	mut iss := if derive {
		base_rule.issuer
	} else if q == 0 {
		'https://unknown.test'
	} else {
		issuers[rng.intn(issuers.len)]
	}
	mut ten := if derive { base_rule.tenant_id } else { tenants[rng.intn(tenants.len)] }
	mut res_ten := if q % 13 == 0 { 'other-tenant' } else { ten }
	mut subj_owned := false
	mut subj := 'unknown-user'
	if derive {
		if base_rule.subject_match == .exact_subject {
			subj = base_rule.subject
		} else {
			subj_owned = true
			subj = synth_law_user(rng.intn(12))
		}
	} else if q % 7 != 0 {
		subj_owned = true
		subj = synth_law_user(rng.intn(12))
	}
	defer {
		if subj_owned {
			unsafe { subj.free() }
		}
	}
	mut qroles := []string{cap: 4}
	unsafe { qroles.flags.set(.noslices) }
	defer {
		unsafe { (&array(&qroles)).free() }
	}
	if derive && base_rule.role_match == .exact_role {
		qroles << base_rule.required_role
		if rng.intn(2) == 0 {
			qroles << roles_pool[rng.intn(roles_pool.len)]
		}
	} else {
		rc := rng.intn(4)
		for _ in 0 .. rc {
			qroles << roles_pool[rng.intn(roles_pool.len)]
		}
	}
	base_p := if derive { base_rule.resource_prefix } else { prefixes[rng.intn(prefixes.len)] }
	// For derived queries, mutate prefix to sibling on q%11==0 to test segment boundaries.
	mut_sib := if derive { q % 11 == 0 } else { q % 5 == 0 }
	path_owned := (q % 9 != 0 || derive) && base_p != '/'
	path := if !derive && q % 9 == 0 {
		'/'
	} else if base_p == '/' {
		'/leaf'
	} else if mut_sib {
		synth_law_path_sib(base_p)
	} else {
		synth_law_path_leaf(base_p)
	}
	defer {
		if path_owned {
			unsafe { path.free() }
		}
	}
	verb := if derive {
		base_rule.action_verb
	} else if q == 1 {
		'unknown'
	} else {
		actions[rng.intn(actions.len)]
	}
	rkind := if derive {
		base_rule.resource_kind
	} else if q == 2 {
		'unknown'
	} else {
		kinds[rng.intn(kinds.len)]
	}
	req := PolicyRequest{
		principal: security.Principal{
			subject:   subj
			issuer:    iss
			tenant_id: ten
			roles:     qroles
		}
		action:    security.Action{
			verb: verb
		}
		resource:  security.ResourceRef{
			kind:      rkind
			tenant_id: res_ten
			path:      path
		}
	}
	want := oracle_authorize(ver_id, rules, &req, now)
	mut d1 := authorize(ps, &req, clk)!
	defer {
		d1.destroy()
	}
	mut d2 := authorize(ps_rev, &req, clk)!
	defer {
		d2.destroy()
	}
	assert_decision_parity(&d1, want)
	assert_decision_parity(&d2, want)
	match want.reason {
		.explicit_allow { stats.allows++ }
		.explicit_deny { stats.explicit_deny++ }
		.default_deny { stats.default_deny++ }
		.tenant_mismatch { stats.tenant_mis++ }
		else {}
	}
}

fn run_differential_parity_for_size(r_cnt int, clk observe.ClockRef, now i64, issuers []string, tenants []string, actions []string, kinds []string, roles_pool []string, prefixes []string, mut stats ParityStats) ! {
	mut rng := LawRng{
		state: u64(0x9e3779b97f4a7c15) ^ u64(r_cnt * 7919 + 17)
	}
	mut owned_ids := []string{cap: r_cnt * 2 + 64}
	unsafe { owned_ids.flags.set(.noslices) }
	defer {
		free_str_elems(owned_ids)
		unsafe { (&array(&owned_ids)).free() }
	}
	mut rules := []PolicyRule{cap: r_cnt}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}
	for i := 0; i < r_cnt; i++ {
		id_num := (i * 37 + 13) % (r_cnt + 1) + i * 3
		id := synth_law_rule_id(id_num, i)
		owned_ids << id
		eff := if rng.intn(4) == 0 {
			security.DecisionEffect.deny
		} else {
			security.DecisionEffect.allow
		}
		// Exercise single-issuer (slot_all) when r_cnt == 64, multi-issuer otherwise.
		iss := if r_cnt == 64 { issuers[0] } else { issuers[rng.intn(issuers.len)] }
		ten := if r_cnt == 64 { tenants[0] } else { tenants[rng.intn(tenants.len)] }
		mut sm := SubjectMatchKind.any_authenticated_in_tenant
		mut subj := ''
		if rng.intn(2) == 0 {
			sm = .exact_subject
			u := synth_law_user(rng.intn(12))
			owned_ids << u
			subj = u
		}
		mut rm := RoleMatchKind.any_role
		mut req_role := ''
		if rng.intn(3) != 0 {
			rm = .exact_role
			req_role = roles_pool[rng.intn(roles_pool.len)]
		}
		mut exp := i64(0)
		ex_pick := rng.intn(6)
		if ex_pick == 0 {
			exp = now - 1
		} else if ex_pick == 1 {
			exp = now
		} else if ex_pick == 2 {
			exp = now + 1
		}
		rules << PolicyRule{
			id:              id
			effect:          eff
			issuer:          iss
			tenant_id:       ten
			subject_match:   sm
			subject:         subj
			role_match:      rm
			required_role:   req_role
			action_verb:     actions[rng.intn(actions.len)]
			resource_kind:   kinds[rng.intn(kinds.len)]
			resource_prefix: prefixes[rng.intn(prefixes.len)]
			not_after_unix:  exp
		}
	}

	ver := PolicyVersion{
		id:       'diff-v1'
		revision: u64(r_cnt + 1)
	}
	limits := PolicyLimits{
		max_rules:               if r_cnt > 16 { r_cnt } else { 16 }
		max_roles_per_principal: 8
	}
	mut ps := new_policy_set(ver, rules, limits)!
	defer {
		ps.destroy()
	}
	assert ps.idx.active == (r_cnt > bitmap_index_threshold)

	mut rev_rules := []PolicyRule{cap: r_cnt}
	unsafe { rev_rules.flags.set(.noslices) }
	defer {
		unsafe { rev_rules.free() }
	}
	for i := r_cnt - 1; i >= 0; i-- {
		rev_rules << rules[i]
	}
	mut ps_rev := new_policy_set(ver, rev_rules, limits)!
	defer {
		ps_rev.destroy()
	}
	assert ps.digest().equal(ps_rev.digest())

	for q := 0; q < 64; q++ {
		check_single_differential_query(&ps, &ps_rev, clk, ver.id, rules, issuers, tenants,
			actions, kinds, roles_pool, prefixes, now, q, mut rng, mut stats)!
	}
}

fn test_law_differential_parity_across_cutoff_and_word_boundaries() ! {
	// Exhaustive 64-bit verification of De Bruijn ctz64 across all bit positions.
	for bit := 0; bit < 64; bit++ {
		assert ctz64(u64(1) << u64(bit)) == bit
		if bit < 63 {
			assert ctz64((u64(1) << u64(bit)) | (u64(1) << u64(63))) == bit
		}
	}

	now := i64(1_700_000_000)
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(now), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	issuers := ['https://idp0.test', 'https://idp1.test', 'https://idp2.test']
	tenants := ['t0', 't1', 't2', 't3']
	actions := ['read', 'write', 'delete', 'list', 'admin']
	kinds := ['doc', 'bucket', 'secret', 'db']
	roles_pool := ['r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7']
	prefixes := ['/', '/data', '/data/pub', '/data/secret', '/data2', '/org', '/org/eng', '/org/fin']
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&tenants)).free()
			(&array(&actions)).free()
			(&array(&kinds)).free()
			(&array(&roles_pool)).free()
			(&array(&prefixes)).free()
		}
	}

	// Cover empty, single, below/at cutoff (32), just above cutoff (33),
	// exact 64-bit word boundaries (63, 64, 65), and multi-word sets up to 1024.
	sizes := [0, 1, 16, 32, 33, 63, 64, 65, 128, 256, 1024]
	defer {
		unsafe { sizes.free() }
	}
	mut stats := ParityStats{}
	for r_cnt in sizes {
		run_differential_parity_for_size(r_cnt, clk, now, issuers, tenants, actions, kinds,
			roles_pool, prefixes, mut stats)!
	}
	// Non-vacuity guard: confirm every decision class was substantially exercised.
	assert stats.allows >= 100
	assert stats.explicit_deny >= 40
	assert stats.default_deny >= 100
	assert stats.tenant_mis >= 40
}

fn test_law_expiry_boundaries_deny_dominance_and_lexicographic_ids_indexed() ! {
	base_t := i64(1_700_000_000)
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(base_t), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	// 69 rules spans 2 u64 words so bitmap index is active across multiple words.
	mut owned_strs := []string{cap: 80}
	unsafe { owned_strs.flags.set(.noslices) }
	defer {
		free_str_elems(owned_strs)
		unsafe { (&array(&owned_strs)).free() }
	}
	mut rules := []PolicyRule{cap: 75}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}

	for i := 0; i < 65; i++ {
		id := synth_fill_id(i)
		owned_strs << id
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .any_role
			action_verb:     'list'
			resource_kind:   'doc'
			resource_prefix: '/other'
		}
	}
	rules << PolicyRule{
		id:              'b-allow-1'
		effect:          .allow
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
		not_after_unix:  0
	}
	rules << PolicyRule{
		id:              'a-allow-0'
		effect:          .allow
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data'
		not_after_unix:  0
	}
	rules << PolicyRule{
		id:              'z-deny-exp1'
		effect:          .deny
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data/secret'
		not_after_unix:  base_t + 1
	}
	rules << PolicyRule{
		id:              'x-deny-exp0'
		effect:          .deny
		issuer:          'https://idp.acme.test'
		tenant_id:       'acme'
		subject_match:   .any_authenticated_in_tenant
		role_match:      .any_role
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/data/secret'
		not_after_unix:  base_t
	}

	ver := PolicyVersion{
		id:       'exp-v1'
		revision: 1
	}
	mut ps := new_policy_set(ver, rules, PolicyLimits{
		max_rules:               128
		max_roles_per_principal: 8
	})!
	defer {
		ps.destroy()
	}
	assert ps.idx.active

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
			path:      '/data/secret/file'
		}
	}

	// now == base_t: x-deny-exp0 is still active (strict `>` expiry) and beats z-deny-exp1 and a-allow-0.
	mut d0 := authorize(&ps, &req, clk)!
	defer {
		d0.destroy()
	}
	assert_decision_parity(&d0, oracle_authorize(ver.id, rules, &req, base_t))
	assert d0.reason == .explicit_deny && d0.matched_rule_id == 'x-deny-exp0'

	// now == base_t + 1: x-deny-exp0 expired, z-deny-exp1 still active (beats a-allow-0 despite 'z' > 'a').
	mc.advance(1 * time.second)!
	mut d1 := authorize(&ps, &req, clk)!
	defer {
		d1.destroy()
	}
	assert_decision_parity(&d1, oracle_authorize(ver.id, rules, &req, base_t + 1))
	assert d1.reason == .explicit_deny && d1.matched_rule_id == 'z-deny-exp1'

	// now == base_t + 2: both denies expired, lexicographically smallest allow 'a-allow-0' wins.
	mc.advance(1 * time.second)!
	mut d2 := authorize(&ps, &req, clk)!
	defer {
		d2.destroy()
	}
	assert_decision_parity(&d2, oracle_authorize(ver.id, rules, &req, base_t + 2))
	assert d2.reason == .explicit_allow && d2.matched_rule_id == 'a-allow-0'
}

fn test_law_overflow_roles_deep_prefixes_and_all_slot_kinds() ! {
	now := i64(1_700_000_000)
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(now), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut owned_strs := []string{cap: 300}
	unsafe { owned_strs.flags.set(.noslices) }
	defer {
		free_str_elems(owned_strs)
		unsafe { (&array(&owned_strs)).free() }
	}
	mut rules := []PolicyRule{cap: 220}
	unsafe { rules.flags.set(.noslices) }
	defer {
		unsafe { rules.free() }
	}

	mut pfx_acc := ''
	for d := 0; d < 20; d++ {
		seg := synth_deep_seg(d)
		next_p := if pfx_acc == '' { clone_str(seg) } else { synth_join_path(pfx_acc, seg) }
		unsafe { seg.free() }
		owned_strs << next_p
		pfx_acc = next_p
		id := synth_deep_pid(d)
		owned_strs << id
		role_name := synth_role_name(d)
		owned_strs << role_name
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.deep.test'
			tenant_id:       'deep-t'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .exact_role
			required_role:   role_name
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: next_p
		}
	}
	deep_path := pfx_acc
	for d := 20; d < 22; d++ {
		id := synth_deep_rid(d)
		owned_strs << id
		role_name := synth_role_name(d)
		owned_strs << role_name
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.deep.test'
			tenant_id:       'deep-t'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .exact_role
			required_role:   role_name
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/s0'
		}
	}
	// Sparse spread pair (slot_sparse: count=2 across word 0 and word 3).
	rules << PolicyRule{
		id:              '000-sparse-deny'
		effect:          .deny
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'sparse-user'
		role_match:      .exact_role
		required_role:   'sparse-role'
		action_verb:     'write'
		resource_kind:   'vault'
		resource_prefix: '/sparse/a'
	}
	rules << PolicyRule{
		id:              'zzz-sparse-allow'
		effect:          .allow
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'sparse-user'
		role_match:      .exact_role
		required_role:   'sparse-role'
		action_verb:     'write'
		resource_kind:   'vault'
		resource_prefix: '/sparse/b'
	}
	// Sparse spread pair on dense action='read'/kind='doc' so slot_word() exercises
	// the slot_sparse OR-combined branch inside the word-intersection loop (not only fast-path).
	// Also add a parent '/wlsparse' rule so '/wlsparse/allow/item' matches 2 prefix slots (pfx_n == 2),
	// preventing the pfx_n == 1 fast-path from bypassing the word loop.
	rules << PolicyRule{
		id:              '001-wordloop-sparse-deny'
		effect:          .deny
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'wl-sparse-user'
		role_match:      .exact_role
		required_role:   'wl-sparse-role'
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/wlsparse/deny'
	}
	rules << PolicyRule{
		id:              'wlsparse-parent-other'
		effect:          .allow
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'unrelated-user'
		role_match:      .exact_role
		required_role:   'filler'
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/wlsparse'
	}
	rules << PolicyRule{
		id:              'zzz-wordloop-sparse-allow'
		effect:          .allow
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'wl-sparse-user'
		role_match:      .exact_role
		required_role:   'wl-sparse-role'
		action_verb:     'read'
		resource_kind:   'doc'
		resource_prefix: '/wlsparse/allow'
	}
	// Single-rule exact subject & action (slot_single).
	rules << PolicyRule{
		id:              'single-allow'
		effect:          .allow
		issuer:          'https://idp.deep.test'
		tenant_id:       'deep-t'
		subject_match:   .exact_subject
		subject:         'only-bob'
		role_match:      .any_role
		action_verb:     'export'
		resource_kind:   'report'
		resource_prefix: '/reports'
	}
	for i := 0; i < 175; i++ {
		id := synth_mid_id(i)
		owned_strs << id
		rules << PolicyRule{
			id:              id
			effect:          .allow
			issuer:          'https://idp.deep.test'
			tenant_id:       'deep-t'
			subject_match:   .any_authenticated_in_tenant
			role_match:      .exact_role
			required_role:   'filler'
			action_verb:     'read'
			resource_kind:   'doc'
			resource_prefix: '/filler'
		}
	}

	ver := PolicyVersion{
		id:       'slots-v1'
		revision: 1
	}
	mut ps := new_policy_set(ver, rules, PolicyLimits{
		max_rules:               256
		max_roles_per_principal: 32
	})!
	defer {
		ps.destroy()
	}
	assert ps.idx.active

	// Query 1: 22 roles + 2 duplicates (24 total > 16) + 20-segment path (> 16).
	mut many_roles := []string{cap: 24}
	unsafe { many_roles.flags.set(.noslices) }
	defer {
		free_str_elems(many_roles)
		unsafe { (&array(&many_roles)).free() }
	}
	for d := 0; d < 22; d++ {
		many_roles << synth_role_name(d)
	}
	many_roles << clone_str('role-00')
	many_roles << clone_str('role-19')
	req_deep := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     many_roles
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      deep_path
		}
	}
	mut d_deep := authorize(&ps, &req_deep, clk)!
	defer {
		d_deep.destroy()
	}
	assert_decision_parity(&d_deep, oracle_authorize(ver.id, rules, &req_deep, now))
	assert d_deep.reason == .explicit_allow && d_deep.matched_rule_id == 'deep-p-00'

	// Query 2: sibling path '/s0/s1x' must not match '/s0/s1'.
	only_r1 := ['role-01']
	defer {
		unsafe { (&array(&only_r1)).free() }
	}
	req_sib := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     only_r1
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      '/s0/s1x'
		}
	}
	mut d_sib := authorize(&ps, &req_sib, clk)!
	defer {
		d_sib.destroy()
	}
	assert_decision_parity(&d_sib, oracle_authorize(ver.id, rules, &req_sib, now))
	assert d_sib.reason == .default_deny

	// Query 3: sparse spread slot ('sparse-user' / 'sparse-role') hitting word 0 deny and word 3 allow.
	sp_roles := ['sparse-role']
	defer {
		unsafe { (&array(&sp_roles)).free() }
	}
	req_sp_deny := PolicyRequest{
		principal: security.Principal{
			subject:   'sparse-user'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     sp_roles
		}
		action:    security.Action{ verb: 'write' }
		resource:  security.ResourceRef{
			kind:      'vault'
			tenant_id: 'deep-t'
			path:      '/sparse/a/k'
		}
	}
	mut d_spd := authorize(&ps, &req_sp_deny, clk)!
	defer {
		d_spd.destroy()
	}
	assert_decision_parity(&d_spd, oracle_authorize(ver.id, rules, &req_sp_deny, now))
	assert d_spd.reason == .explicit_deny && d_spd.matched_rule_id == '000-sparse-deny'

	req_sp_allow := PolicyRequest{
		principal: req_sp_deny.principal
		action:    req_sp_deny.action
		resource:  security.ResourceRef{
			kind:      'vault'
			tenant_id: 'deep-t'
			path:      '/sparse/b/k'
		}
	}
	mut d_spa := authorize(&ps, &req_sp_allow, clk)!
	defer {
		d_spa.destroy()
	}
	assert_decision_parity(&d_spa, oracle_authorize(ver.id, rules, &req_sp_allow, now))
	assert d_spa.reason == .explicit_allow && d_spa.matched_rule_id == 'zzz-sparse-allow'

	// Query 4: slot_single fast-path hit and miss.
	req_single_hit := PolicyRequest{
		principal: security.Principal{
			subject:   'only-bob'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
		}
		action:    security.Action{ verb: 'export' }
		resource:  security.ResourceRef{
			kind:      'report'
			tenant_id: 'deep-t'
			path:      '/reports/q4'
		}
	}
	mut d_sh := authorize(&ps, &req_single_hit, clk)!
	defer {
		d_sh.destroy()
	}
	assert_decision_parity(&d_sh, oracle_authorize(ver.id, rules, &req_single_hit, now))
	assert d_sh.reason == .explicit_allow && d_sh.matched_rule_id == 'single-allow'

	req_single_miss := PolicyRequest{
		principal: req_single_hit.principal
		action:    req_single_hit.action
		resource:  security.ResourceRef{
			kind:      'report'
			tenant_id: 'deep-t'
			path:      '/reports2'
		}
	}
	mut d_sm := authorize(&ps, &req_single_miss, clk)!
	defer {
		d_sm.destroy()
	}
	assert_decision_parity(&d_sm, oracle_authorize(ver.id, rules, &req_single_miss, now))
	assert d_sm.reason == .default_deny

	// Query 5: force slot_word()'s slot_sparse branch inside the word loop
	// (dense issuer/tenant/action='read'/kind='doc', wildcard subject present,
	// rol_n == 2, AND pfx_n == 2 via '/wlsparse' + '/wlsparse/allow').
	wl_sub_slot := ps.idx.by_subject.get('wl-sparse-user')
	wl_rol_slot := ps.idx.by_role.get('wl-sparse-role')
	assert wl_sub_slot != 0 && ps.idx.metas[wl_sub_slot].kind == slot_sparse
	assert wl_rol_slot != 0 && ps.idx.metas[wl_rol_slot].kind == slot_sparse
	wl_roles := ['wl-sparse-role', 'filler']
	defer {
		unsafe { (&array(&wl_roles)).free() }
	}
	req_wl_allow := PolicyRequest{
		principal: security.Principal{
			subject:   'wl-sparse-user'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     wl_roles
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      '/wlsparse/allow/item'
		}
	}
	mut d_wla := authorize(&ps, &req_wl_allow, clk)!
	defer {
		d_wla.destroy()
	}
	assert_decision_parity(&d_wla, oracle_authorize(ver.id, rules, &req_wl_allow, now))
	assert d_wla.reason == .explicit_allow && d_wla.matched_rule_id == 'zzz-wordloop-sparse-allow'

	req_wl_deny := PolicyRequest{
		principal: req_wl_allow.principal
		action:    req_wl_allow.action
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      '/wlsparse/deny/item'
		}
	}
	mut d_wld := authorize(&ps, &req_wl_deny, clk)!
	defer {
		d_wld.destroy()
	}
	assert_decision_parity(&d_wld, oracle_authorize(ver.id, rules, &req_wl_deny, now))
	assert d_wld.reason == .explicit_deny && d_wld.matched_rule_id == '001-wordloop-sparse-deny'

	// Query 6 (ADV-02): winner requires an entry in rol_extra (role index >= 16) ONLY.
	// Put 17 matched roles for '/s2'..'role-18' first (none matching '/s0' except deep-r-21 at pos 17).
	mut ov_role_only := []string{cap: 18}
	unsafe { ov_role_only.flags.set(.noslices) }
	defer {
		free_str_elems(ov_role_only)
		unsafe { (&array(&ov_role_only)).free() }
	}
	for d := 2; d < 19; d++ {
		ov_role_only << synth_role_name(d)
	}
	ov_role_only << clone_str('role-21') // 18th matched role -> lands in rol_extra[1], matches '/s0'!
	req_ov_role := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     ov_role_only
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      '/s0/only-top'
		}
	}
	mut d_ovr := authorize(&ps, &req_ov_role, clk)!
	defer {
		d_ovr.destroy()
	}
	assert_decision_parity(&d_ovr, oracle_authorize(ver.id, rules, &req_ov_role, now))
	assert d_ovr.reason == .explicit_allow && d_ovr.matched_rule_id == 'deep-r-21'

	// Query 7 (ADV-02): winner requires an entry in pfx_extra (prefix segment >= 16) ONLY.
	// Single inline role 'role-18' matches only '/s0/.../s18' (19th ancestor -> pfx_extra[2]).
	ov_pfx_role := ['role-18']
	defer {
		unsafe { (&array(&ov_pfx_role)).free() }
	}
	req_ov_pfx := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     ov_pfx_role
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      deep_path
		}
	}
	mut d_ovp := authorize(&ps, &req_ov_pfx, clk)!
	defer {
		d_ovp.destroy()
	}
	assert_decision_parity(&d_ovp, oracle_authorize(ver.id, rules, &req_ov_pfx, now))
	assert d_ovp.reason == .explicit_allow && d_ovp.matched_rule_id == 'deep-p-18'

	// Query 8 (ADV-02): winner requires BOTH rol_extra AND pfx_extra simultaneously.
	// First 17 matched roles are 'filler' (prefix '/filler', does not match deep_path);
	// 18th matched role is 'role-19' (in rol_extra[1]) matching 20th prefix '/s0/.../s19' (in pfx_extra[3]).
	mut ov_both_roles := []string{cap: 18}
	unsafe { ov_both_roles.flags.set(.noslices) }
	defer {
		free_str_elems(ov_both_roles)
		unsafe { (&array(&ov_both_roles)).free() }
	}
	for _ in 0 .. 17 {
		ov_both_roles << clone_str('filler')
	}
	ov_both_roles << clone_str('role-19')
	req_ov_both := PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.deep.test'
			tenant_id: 'deep-t'
			roles:     ov_both_roles
		}
		action:    security.Action{ verb: 'read' }
		resource:  security.ResourceRef{
			kind:      'doc'
			tenant_id: 'deep-t'
			path:      deep_path
		}
	}
	mut d_ovb := authorize(&ps, &req_ov_both, clk)!
	defer {
		d_ovb.destroy()
	}
	assert_decision_parity(&d_ovb, oracle_authorize(ver.id, rules, &req_ov_both, now))
	assert d_ovb.reason == .explicit_allow && d_ovb.matched_rule_id == 'deep-p-19'
}
