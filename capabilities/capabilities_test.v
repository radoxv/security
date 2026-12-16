module capabilities

import base.clock
import base.errors
import observe
import time

fn test_issue_delegate_and_non_amplification() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg := new_registry(RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 3
		clock:                clk
	})!
	defer {
		reg.destroy()
	}
	assert !reg.enforces_os_isolation()

	root := reg.issue_root(CapabilitySpec{
		scope:           '/srv/data'
		tenant_id:       'acme'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000200
	})!

	child := reg.delegate(root, CapabilitySpec{
		scope:           '/srv/data/reports'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000100
	})!
	reg.check(child, right_read, '/srv/data/reports/q1.csv')!

	// Rights amplification rejected atomically
	if _ := reg.delegate(root, CapabilitySpec{
		scope:           '/srv/data/reports'
		tenant_id:       'acme'
		rights:          right_read | right_write
		expires_at_unix: 1700000100
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_amplification_denied
		errors.destroy_error(err)
	}

	// Scope widening rejected
	if _ := reg.delegate(root, CapabilitySpec{
		scope:           '/srv/data2'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000100
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_amplification_denied
		errors.destroy_error(err)
	}

	// Tenant mismatch rejected
	if _ := reg.delegate(root, CapabilitySpec{
		scope:           '/srv/data/reports'
		tenant_id:       'other'
		rights:          right_read
		expires_at_unix: 1700000100
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_amplification_denied
		errors.destroy_error(err)
	}

	// Expiry extension rejected
	if _ := reg.delegate(root, CapabilitySpec{
		scope:           '/srv/data/reports'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000300
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_amplification_denied
		errors.destroy_error(err)
	}
}

fn verify_cascading_revoke_helper(mut reg1 CapabilityRegistry, b1 CapabilityToken, b1_child CapabilityToken, b2 CapabilityToken) ! {
	n := reg1.revoke(b1)!
	assert n == 2
	assert reg1.is_revoked(b1)!
	assert reg1.is_revoked(b1_child)!
	assert !reg1.is_revoked(b2)!
}

fn test_cascading_revoke_and_cross_store() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg1 := new_registry(RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 3
		clock:                clk
	})!
	defer {
		reg1.destroy()
	}
	mut reg2 := new_registry(RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 3
		clock:                clk
	})!
	defer {
		reg2.destroy()
	}

	root := reg1.issue_root(CapabilitySpec{
		scope:           '/srv'
		tenant_id:       'acme'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000200
	})!
	b1 := reg1.delegate(root, CapabilitySpec{
		scope:           '/srv/a'
		tenant_id:       'acme'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000200
	})!
	b1_child := reg1.delegate(b1, CapabilitySpec{
		scope:           '/srv/a/sub'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000200
	})!
	b2 := reg1.delegate(root, CapabilitySpec{
		scope:           '/srv/b'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000200
	})!

	// Cross store rejected
	if _ := reg2.check(root, right_read, '/srv') {
		assert false
	} else {
		assert errors.code_of(err) == err_store_mismatch
		errors.destroy_error(err)
	}

	verify_cascading_revoke_helper(mut reg1, b1, b1_child, b2)!
}

fn test_file_read_and_network_egress_capabilities() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg := new_registry(RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 2
		clock:                clk
	})!
	defer {
		reg.destroy()
	}

	ftok := reg.issue_root(CapabilitySpec{
		scope:           '/srv/data'
		tenant_id:       'acme'
		rights:          right_read
		expires_at_unix: 1700000200
	})!
	mut fcap := reg.open_file_read_capability(ftok, '/srv/data')!
	defer {
		fcap.destroy()
	}
	resolved := fcap.resolve_relative_path(mut reg, 'reports/q1.csv')!
	defer {
		unsafe { resolved.free() }
	}
	assert resolved == '/srv/data/reports/q1.csv'

	for bad in ['../etc/passwd', '/etc/passwd', 'a\\b', 'C:foo', '.', ''] {
		if _ := fcap.resolve_relative_path(mut reg, bad) {
			assert false
		} else {
			assert errors.code_of(err) == err_path_escape
			errors.destroy_error(err)
		}
	}

	// Live revocation check
	_ = reg.revoke(ftok)!
	if _ := fcap.resolve_relative_path(mut reg, 'reports/q1.csv') {
		assert false
	} else {
		assert errors.code_of(err) == err_revoked
		errors.destroy_error(err)
	}

	ntok := reg.issue_root(CapabilitySpec{
		scope:           '/net/egress'
		tenant_id:       'acme'
		rights:          right_network_egress
		expires_at_unix: 1700000200
	})!
	rules := [EgressRule{
		scheme: 'https'
		host:   'api.acme.test'
		port:   443
	}]
	defer {
		unsafe { (&array(&rules)).free() }
	}
	mut ncap := reg.open_network_egress_capability(ntok, '/net/egress', rules)!
	defer {
		ncap.destroy()
	}
	ncap.authorize_destination(mut reg, 'https', 'api.acme.test', 443)!
	if _ := ncap.authorize_destination(mut reg, 'https', 'evil.test', 443) {
		assert false
	} else {
		assert errors.code_of(err) == err_egress_denied
		errors.destroy_error(err)
	}
}

struct CapWorkerArgs {
mut:
	reg   &CapabilityRegistry = unsafe { nil }
	root  CapabilityToken
	scope string
	iters int
	ok    bool
}

fn cap_concurrent_worker(args &CapWorkerArgs) {
	mut a := unsafe { args }
	for i := 0; i < a.iters; i++ {
		child := a.reg.delegate(a.root, CapabilitySpec{
			scope:           a.scope
			tenant_id:       'acme'
			rights:          right_read
			expires_at_unix: 1700000150
		}) or {
			errors.destroy_error(err)
			return
		}
		a.reg.check(child, right_read, a.scope) or {
			errors.destroy_error(err)
			return
		}
		rev_before := a.reg.is_revoked(child) or {
			errors.destroy_error(err)
			return
		}
		if rev_before {
			return
		}
		cnt := a.reg.revoke(child) or {
			errors.destroy_error(err)
			return
		}
		if cnt != 1 {
			return
		}
		rev_after := a.reg.is_revoked(child) or {
			errors.destroy_error(err)
			return
		}
		if !rev_after {
			return
		}
	}
	a.ok = true
}

fn is_cap_revoked_checked(mut r CapabilityRegistry, tok CapabilityToken) bool {
	rev := r.is_revoked(tok) or {
		errors.destroy_error(err)
		return false
	}
	return rev
}

fn test_capability_registry_concurrent_delegate_check_revoke_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg := &CapabilityRegistry{}
	reg_val := new_registry(RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 3
		clock:                clk
	}) or {
		unsafe { free(reg) }
		return err
	}
	unsafe {
		*reg = reg_val
	}
	defer {
		reg.destroy()
		unsafe { free(reg) }
	}
	root := reg.issue_root(CapabilitySpec{
		scope:           '/srv/data'
		tenant_id:       'acme'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000200
	})!

	mut w0 := &CapWorkerArgs{
		reg:   reg
		root:  root
		scope: '/srv/data/w0'
		iters: 15
	}
	mut w1 := &CapWorkerArgs{
		reg:   reg
		root:  root
		scope: '/srv/data/w1'
		iters: 15
	}
	mut w2 := &CapWorkerArgs{
		reg:   reg
		root:  root
		scope: '/srv/data/w2'
		iters: 15
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn cap_concurrent_worker(w0)
	t1 := spawn cap_concurrent_worker(w1)
	t2 := spawn cap_concurrent_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
	assert reg.revoke(root)! == 1
	assert is_cap_revoked_checked(mut reg, root)
}

fn test_egress_rule_rejects_url_smuggling_host_chars() ! {
	bad_hosts := ['good.test@evil.test', 'good.test?x=1', 'good.test#frag']
	defer {
		unsafe { (&array(&bad_hosts)).free() }
	}
	for h in bad_hosts {
		r := EgressRule{
			scheme: 'https'
			host:   h
			port:   443
		}
		if _ := r.validate() {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}
}
