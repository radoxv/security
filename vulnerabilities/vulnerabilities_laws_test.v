module vulnerabilities

fn oracle_split_core(s string) !(u64, u64, u64, bool) {
	mut core_end := s.len
	for i := 0; i < s.len; i++ {
		if s[i] == `+` {
			core_end = i
			break
		}
	}
	mut has_pre := false
	for i := 0; i < core_end; i++ {
		if s[i] == `-` {
			has_pre = true
			core_end = i
			break
		}
	}
	mut dots := []int{cap: 2}
	unsafe { dots.flags.set(.noslices) }
	defer {
		unsafe { dots.free() }
	}
	for i := 0; i < core_end; i++ {
		if s[i] == `.` {
			dots << i
		}
	}
	if dots.len != 2 {
		return error('bad core')
	}
	p0 := s[..dots[0]]
	p1 := s[dots[0] + 1..dots[1]]
	p2 := s[dots[1] + 1..core_end]
	defer {
		unsafe {
			p0.free()
			p1.free()
			p2.free()
		}
	}
	return p0.u64(), p1.u64(), p2.u64(), has_pre
}

fn test_law_purl_normalization_roundtrip() ! {
	purls := [
		'pkg:VLANG/RadoXV/security@0.1.0',
		'pkg:Cargo/SerDe@1.0.210',
		'pkg:NPM/MyOrg/my-pkg@2.3.4-rc.1',
		'pkg:PyPI/requests@2.32.3',
		'pkg:GoLang/github.com/org-repo@1.14.0+build.9',
	]
	defer {
		unsafe { (&array(&purls)).free() }
	}
	for raw in purls {
		mut c1 := parse_purl(raw)!
		canon := c1.canonical_purl()!
		mut c2 := parse_purl(canon)!
		assert c1.ecosystem == c2.ecosystem
		assert c1.namespace == c2.namespace
		assert c1.name == c2.name
		assert c1.version == c2.version
		c1.destroy()
		c2.destroy()
		unsafe { canon.free() }
	}
}

fn test_law_semver_oracle_and_prerelease_order() ! {
	ordered := [
		'0.0.1-alpha',
		'0.0.1-alpha.1',
		'0.0.1-alpha.beta',
		'0.0.1-beta',
		'0.0.1-beta.2',
		'0.0.1-beta.11',
		'0.0.1-rc.1',
		'0.0.1',
		'0.1.0-alpha',
		'0.1.0',
		'1.0.0-alpha.1',
		'1.0.0',
		'1.0.1',
		'1.2.0',
		'2.0.0-rc.1',
		'2.0.0',
	]
	defer {
		unsafe { (&array(&ordered)).free() }
	}
	for i := 0; i < ordered.len; i++ {
		assert compare_semver(ordered[i], ordered[i])! == 0
		m_i, n_i, p_i, pre_i := oracle_split_core(ordered[i])!
		for j := i + 1; j < ordered.len; j++ {
			assert compare_semver(ordered[i], ordered[j])! == -1
			assert compare_semver(ordered[j], ordered[i])! == 1
			m_j, n_j, p_j, pre_j := oracle_split_core(ordered[j])!
			if m_i != m_j {
				assert m_i < m_j
			} else if n_i != n_j {
				assert n_i < n_j
			} else if p_i != p_j {
				assert p_i < p_j
			} else if pre_i != pre_j {
				assert pre_i && !pre_j
			}
		}
	}
}

fn test_law_scan_monotonicity_and_unknown_soundness() ! {
	limits := ScanLimits{
		max_components: 16
		max_advisories: 16
		max_findings:   16
	}
	mut db1 := new_db(limits)!
	defer {
		db1.destroy()
	}
	mut db2 := new_db(limits)!
	defer {
		db2.destroy()
	}
	adv1 := Advisory{
		id:                     'CVE-2026-001'
		source:                 'osv'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'alpha'
		affected_min:           '0.1.0'
		affected_max_exclusive: '0.2.0'
		severity:               .high
		published_at_unix:      1_700_000_000
		summary:                'alpha bug'
	}
	adv2 := Advisory{
		id:                     'CVE-2026-002'
		source:                 'osv'
		ecosystem:              'vlang'
		namespace:              'radoxv'
		package_name:           'beta'
		affected_min:           '1.0.0'
		affected_max_exclusive: '1.5.0'
		severity:               .critical
		published_at_unix:      1_700_000_000
		summary:                'beta bug'
	}
	db1.add_advisory(adv1)!
	db2.add_advisory(adv1)!
	db2.add_advisory(adv2)!

	mut c1 := parse_purl('pkg:vlang/radoxv/alpha@0.1.5')!
	defer {
		c1.destroy()
	}
	mut c2 := parse_purl('pkg:vlang/radoxv/beta@1.2.0')!
	defer {
		c2.destroy()
	}
	mut c_bad := parse_purl('pkg:vlang/radoxv/gamma@main-snapshot')!
	defer {
		c_bad.destroy()
	}
	mut comps := []ComponentId{cap: 3}
	unsafe { comps.flags.set(.noslices) }
	defer {
		unsafe { comps.free() }
	}
	comps << c1
	comps << c2
	comps << c_bad

	mut r1 := scan_components(comps, &db1, limits)!
	defer {
		r1.destroy()
	}
	mut r2 := scan_components(comps, &db2, limits)!
	defer {
		r2.destroy()
	}
	assert r2.finding_count() >= r1.finding_count()
	assert r1.unknown_count() == 1
	assert r2.unknown_count() == 1
}
