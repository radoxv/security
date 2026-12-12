module capabilities

import base.clock
import base.errors
import observe
import time

fn verify_tree_revocation(mut reg CapabilityRegistry, n0 CapabilityToken, n1 CapabilityToken, n2 CapabilityToken, n3 CapabilityToken, n4 CapabilityToken, n5 CapabilityToken) ! {
	rev_count := reg.revoke(n1)!
	assert rev_count == 3
	assert !reg.is_revoked(n0)!
	assert reg.is_revoked(n1)!
	assert !reg.is_revoked(n2)!
	assert reg.is_revoked(n3)!
	assert reg.is_revoked(n4)!
	assert !reg.is_revoked(n5)!
}

fn test_law_cascading_revocation_tree_oracle() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut reg := new_registry(RegistryConfig{
		max_capabilities:     32
		max_delegation_depth: 5
		clock:                clk
	})!
	defer {
		reg.destroy()
	}

	// Build a deterministic tree:
	// n0 -> n1 -> n3, n4
	//    -> n2 -> n5
	n0 := reg.issue_root(CapabilitySpec{
		scope:           '/srv'
		tenant_id:       't1'
		rights:          right_read | right_delegate
		expires_at_unix: 1700001000
	})!
	n1 := reg.delegate(n0, CapabilitySpec{
		scope:           '/srv/a'
		tenant_id:       't1'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000900
	})!
	n2 := reg.delegate(n0, CapabilitySpec{
		scope:           '/srv/b'
		tenant_id:       't1'
		rights:          right_read | right_delegate
		expires_at_unix: 1700000900
	})!
	n3 := reg.delegate(n1, CapabilitySpec{
		scope:           '/srv/a/x'
		tenant_id:       't1'
		rights:          right_read
		expires_at_unix: 1700000800
	})!
	n4 := reg.delegate(n1, CapabilitySpec{
		scope:           '/srv/a/y'
		tenant_id:       't1'
		rights:          right_read
		expires_at_unix: 1700000800
	})!
	n5 := reg.delegate(n2, CapabilitySpec{
		scope:           '/srv/b/z'
		tenant_id:       't1'
		rights:          right_read
		expires_at_unix: 1700000800
	})!

	verify_tree_revocation(mut reg, n0, n1, n2, n3, n4, n5)!
}

fn test_law_path_jail_soundness() ! {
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
	tok := reg.issue_root(CapabilitySpec{
		scope:           '/var/app'
		tenant_id:       't1'
		rights:          right_read
		expires_at_unix: 1700001000
	})!
	mut fcap := reg.open_file_read_capability(tok, '/var/app')!
	defer {
		fcap.destroy()
	}
	p := fcap.resolve_relative_path(mut reg, 'sub/data.txt')!
	defer {
		unsafe { p.free() }
	}
	assert p.starts_with('/var/app/')

	for bad in ['..', '../x', 'a/../b', '/abs', 'a\\b', 'C:\\x', 'a//b', 'a/'] {
		if _ := fcap.resolve_relative_path(mut reg, bad) {
			assert false
		} else {
			assert errors.code_of(err) == err_path_escape
			errors.destroy_error(err)
		}
	}
}
