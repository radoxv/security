module inventory

import inspect
import security.primitives

fn test_law_deterministic_scan_and_cbom() {
	src := 'module app
import crypto.sha256
import crypto.ed25519
import crypto.weird
'
	inputs := [
		inspect.SourceInput{
			path:    'main.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    '0123456789abcdef0123456789abcdef01234567'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	slimits := inspect.SourceLimits{
		max_files:      8
		max_file_bytes: 32768
		max_tokens:     2048
		max_decls:      128
		max_calls:      256
		max_imports:    64
		max_body_facts: 256
		max_findings:   64
	}
	mut proj := inspect.parse_project(pin, inputs, slimits)!
	defer {
		proj.destroy()
	}
	ilimits := InventoryLimits{
		max_assets:     16
		max_unknowns:   16
		max_json_bytes: 8192
	}
	mut inv1 := scan_project(&proj, ilimits)!
	defer {
		inv1.destroy()
	}
	mut inv2 := scan_project(&proj, ilimits)!
	defer {
		inv2.destroy()
	}
	assert inv1.asset_count() == inv2.asset_count()
	assert inv1.unknown_count() == inv2.unknown_count()
	j1 := inv1.export_cbom_json(ilimits)!
	defer {
		unsafe { j1.free() }
	}
	j2 := inv2.export_cbom_json(ilimits)!
	defer {
		unsafe { j2.free() }
	}
	assert j1 == j2
}

fn test_law_retention_horizon_monotonicity() {
	for h := 1; h <= 20; h++ {
		mut seen_true := false
		for d := 1; d <= 25; d++ {
			rp := RetentionPolicy{
				data_retention_years:       d
				harvest_risk_horizon_years: h
			}
			req := rp.requires_pqc_now()
			if seen_true {
				assert req
			}
			if req {
				seen_true = true
			}
		}
	}
}

fn oracle_asset_eq(a CryptoAsset, b CryptoAsset) bool {
	return a.path == b.path && a.line == b.line && a.symbol == b.symbol
		&& a.algorithm == b.algorithm && a.role == b.role && a.quantum_status == b.quantum_status
		&& a.source_evidence == b.source_evidence
}

fn oracle_unknown_eq(a UnknownAsset, b UnknownAsset) bool {
	return a.path == b.path && a.line == b.line && a.symbol == b.symbol && a.reason == b.reason
}

// Independent O(N^2) multiset differential oracle over full canonical keys.
fn oracle_multiset_diff_assets(before []CryptoAsset, after []CryptoAsset) ([]CryptoAsset, []CryptoAsset, int) {
	mut matched := []bool{}
	if after.len > 0 {
		matched = []bool{len: after.len, cap: after.len}
		unsafe { matched.flags.set(.noslices) }
	}
	defer {
		if matched.cap > 0 {
			unsafe { matched.free() }
		}
	}
	mut removed := []CryptoAsset{}
	if before.len > 0 {
		removed = []CryptoAsset{cap: before.len}
		unsafe { removed.flags.set(.noslices) }
	}
	mut unchanged := 0
	for x in before {
		mut found := false
		for j := 0; j < after.len; j++ {
			if !matched[j] && oracle_asset_eq(x, after[j]) {
				matched[j] = true
				unchanged++
				found = true
				break
			}
		}
		if !found {
			removed << clone_crypto_asset(x)
		}
	}
	mut added := []CryptoAsset{}
	if after.len > 0 {
		added = []CryptoAsset{cap: after.len}
		unsafe { added.flags.set(.noslices) }
	}
	for j := 0; j < after.len; j++ {
		if !matched[j] {
			added << clone_crypto_asset(after[j])
		}
	}
	return added, removed, unchanged
}

fn oracle_multiset_diff_unknowns(before []UnknownAsset, after []UnknownAsset) ([]UnknownAsset, []UnknownAsset, int) {
	mut matched := []bool{}
	if after.len > 0 {
		matched = []bool{len: after.len, cap: after.len}
		unsafe { matched.flags.set(.noslices) }
	}
	defer {
		if matched.cap > 0 {
			unsafe { matched.free() }
		}
	}
	mut removed := []UnknownAsset{}
	if before.len > 0 {
		removed = []UnknownAsset{cap: before.len}
		unsafe { removed.flags.set(.noslices) }
	}
	mut unchanged := 0
	for x in before {
		mut found := false
		for j := 0; j < after.len; j++ {
			if !matched[j] && oracle_unknown_eq(x, after[j]) {
				matched[j] = true
				unchanged++
				found = true
				break
			}
		}
		if !found {
			removed << clone_unknown_asset(x)
		}
	}
	mut added := []UnknownAsset{}
	if after.len > 0 {
		added = []UnknownAsset{cap: after.len}
		unsafe { added.flags.set(.noslices) }
	}
	for j := 0; j < after.len; j++ {
		if !matched[j] {
			added << clone_unknown_asset(after[j])
		}
	}
	return added, removed, unchanged
}

fn oracle_cmp_str(a string, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// Independent canonical-order comparator (does not call production compare_crypto_asset).
fn oracle_cmp_asset(a CryptoAsset, b CryptoAsset) int {
	mut c := oracle_cmp_str(a.path, b.path)
	if c != 0 {
		return c
	}
	if a.line != b.line {
		return if a.line < b.line { -1 } else { 1 }
	}
	c = oracle_cmp_str(a.symbol, b.symbol)
	if c != 0 {
		return c
	}
	if int(a.algorithm) != int(b.algorithm) {
		return if int(a.algorithm) < int(b.algorithm) { -1 } else { 1 }
	}
	if int(a.role) != int(b.role) {
		return if int(a.role) < int(b.role) { -1 } else { 1 }
	}
	if int(a.quantum_status) != int(b.quantum_status) {
		return if int(a.quantum_status) < int(b.quantum_status) { -1 } else { 1 }
	}
	return oracle_cmp_str(a.source_evidence, b.source_evidence)
}

// Independent canonical-order comparator (does not call production compare_unknown_asset).
fn oracle_cmp_unknown(a UnknownAsset, b UnknownAsset) int {
	mut c := oracle_cmp_str(a.path, b.path)
	if c != 0 {
		return c
	}
	if a.line != b.line {
		return if a.line < b.line { -1 } else { 1 }
	}
	c = oracle_cmp_str(a.symbol, b.symbol)
	if c != 0 {
		return c
	}
	return oracle_cmp_str(a.reason, b.reason)
}

fn assert_asset_multiset_equal(actual []CryptoAsset, expected []CryptoAsset) {
	assert actual.len == expected.len
	if actual.len == 0 {
		return
	}
	// Verify actual is in canonical sorted order using independent oracle comparator.
	for i := 1; i < actual.len; i++ {
		assert oracle_cmp_asset(actual[i - 1], actual[i]) <= 0
	}
	// Independent O(N^2) multiset equality check.
	mut used := []bool{len: expected.len, cap: expected.len}
	unsafe { used.flags.set(.noslices) }
	defer {
		unsafe { used.free() }
	}
	for a in actual {
		mut matched := false
		for j := 0; j < expected.len; j++ {
			if !used[j] && oracle_asset_eq(a, expected[j]) {
				used[j] = true
				matched = true
				break
			}
		}
		assert matched
	}
}

fn assert_unknown_multiset_equal(actual []UnknownAsset, expected []UnknownAsset) {
	assert actual.len == expected.len
	if actual.len == 0 {
		return
	}
	for i := 1; i < actual.len; i++ {
		assert oracle_cmp_unknown(actual[i - 1], actual[i]) <= 0
	}
	mut used := []bool{len: expected.len, cap: expected.len}
	unsafe { used.flags.set(.noslices) }
	defer {
		unsafe { used.free() }
	}
	for a in actual {
		mut matched := false
		for j := 0; j < expected.len; j++ {
			if !used[j] && oracle_unknown_eq(a, expected[j]) {
				used[j] = true
				matched = true
				break
			}
		}
		assert matched
	}
}

fn next_prng(state u64) u64 {
	return state * u64(6364136223846793005) + u64(1442695040888963407)
}

fn synth_asset(v u64) CryptoAsset {
	paths := ['a.v', 'b.v', 'c/d.v', 'z.v']
	syms := ['crypto.md5', 'crypto.ed25519', 'ml_kem_768', 'aes_256_gcm']
	algs := [primitives.AlgorithmId.legacy_md5, .ed25519, .ml_kem_768, .aes_256_gcm]
	roles := [CryptoRole.hash, .signature, .kem, .aead]
	qss := [QuantumStatus.legacy_broken, .quantum_vulnerable, .quantum_safe, .hybrid_transition]
	evs := ['import', 'call', 'decl']
	defer {
		unsafe {
			(&array(&paths)).free()
			(&array(&syms)).free()
			(&array(&algs)).free()
			(&array(&roles)).free()
			(&array(&qss)).free()
			(&array(&evs)).free()
		}
	}
	// Vary every canonical field independently across bit slices.
	pi := int((v >> 3) % u64(paths.len))
	si := int((v >> 6) % u64(syms.len))
	ai := int((v >> 9) % u64(algs.len))
	ri := int((v >> 12) % u64(roles.len))
	qi := int((v >> 15) % u64(qss.len))
	ei := int((v >> 18) % u64(evs.len))
	line := int((v >> 21) % 6) + 1
	return CryptoAsset{
		path:            clone_str(paths[pi])
		line:            line
		symbol:          clone_str(syms[si])
		algorithm:       algs[ai]
		role:            roles[ri]
		quantum_status:  qss[qi]
		source_evidence: clone_str(evs[ei])
	}
}

fn synth_unknown(v u64) UnknownAsset {
	paths := ['a.v', 'b.v', 'ffi.v']
	syms := ['crypto.aes', 'C.EVP_DigestInit_ex', 'C.SSL_CTX_new']
	reasons := ['unrecognized crypto import', 'external C FFI crypto declaration',
		'external C FFI crypto call']
	defer {
		unsafe {
			(&array(&paths)).free()
			(&array(&syms)).free()
			(&array(&reasons)).free()
		}
	}
	pi := int((v >> 4) % u64(paths.len))
	si := int((v >> 8) % u64(syms.len))
	ri := int((v >> 12) % u64(reasons.len))
	line := int((v >> 16) % 5) + 1
	return UnknownAsset{
		path:   clone_str(paths[pi])
		line:   line
		symbol: clone_str(syms[si])
		reason: clone_str(reasons[ri])
	}
}

fn test_law_diff_matches_o_n2_multiset_oracle_and_algebraic_laws() ! {
	// Exercise exact run boundaries (0, 1, 2, 15, 16, 17, 31, 32, 33, 64, 80) for mergesort + multiset.
	sizes := [0, 1, 2, 15, 16, 17, 31, 32, 33, 64, 80]
	defer {
		unsafe { (&array(&sizes)).free() }
	}
	dig_bytes := 'law-diff-digest'.bytes()
	dig := inspect.sha256_bytes(dig_bytes)
	unsafe { dig_bytes.free() }
	lim := InventoryLimits{
		max_assets:     256
		max_unknowns:   256
		max_json_bytes: 16384
	}
	mut rng := u64(0x9e3779b97f4a7c15)
	for si := 0; si < sizes.len; si++ {
		nb := sizes[si]
		na := sizes[(si + 3) % sizes.len]
		mut ab := []CryptoAsset{}
		if nb > 0 {
			ab = []CryptoAsset{cap: nb}
			unsafe { ab.flags.set(.noslices) }
		}
		mut aa := []CryptoAsset{}
		if na > 0 {
			aa = []CryptoAsset{cap: na}
			unsafe { aa.flags.set(.noslices) }
		}
		mut ub := []UnknownAsset{}
		if nb > 0 {
			ub = []UnknownAsset{cap: nb}
			unsafe { ub.flags.set(.noslices) }
		}
		mut ua := []UnknownAsset{}
		if na > 0 {
			ua = []UnknownAsset{cap: na}
			unsafe { ua.flags.set(.noslices) }
		}
		for _ in 0 .. nb {
			rng = next_prng(rng)
			ab << synth_asset(rng)
			rng = next_prng(rng)
			ub << synth_unknown(rng)
		}
		for _ in 0 .. na {
			rng = next_prng(rng)
			aa << synth_asset(rng)
			rng = next_prng(rng)
			ua << synth_unknown(rng)
		}

		mut inv_b := new_inventory(dig, ab, ub, lim)!
		mut inv_a := new_inventory(dig, aa, ua, lim)!

		mut d_ba := diff_inventories(&inv_b, &inv_a)!
		mut d_ab := diff_inventories(&inv_a, &inv_b)!

		// Independent O(N^2) multiset oracle verification.
		mut exp_add_a, mut exp_rem_a, exp_unch_a := oracle_multiset_diff_assets(ab, aa)
		mut exp_add_u, mut exp_rem_u, exp_unch_u := oracle_multiset_diff_unknowns(ub, ua)

		assert d_ba.unchanged_asset_count() == exp_unch_a
		assert d_ba.unchanged_unknown_count() == exp_unch_u
		assert_asset_multiset_equal(d_ba.added_assets, exp_add_a)
		assert_asset_multiset_equal(d_ba.removed_assets, exp_rem_a)
		assert_unknown_multiset_equal(d_ba.added_unknowns, exp_add_u)
		assert_unknown_multiset_equal(d_ba.removed_unknowns, exp_rem_u)

		// Conservation law: |before| == unchanged + |removed|, |after| == unchanged + |added|.
		assert inv_b.asset_count() == d_ba.unchanged_asset_count() + d_ba.removed_asset_count()
		assert inv_a.asset_count() == d_ba.unchanged_asset_count() + d_ba.added_asset_count()
		assert inv_b.unknown_count() == d_ba.unchanged_unknown_count() + d_ba.removed_unknown_count()
		assert inv_a.unknown_count() == d_ba.unchanged_unknown_count() + d_ba.added_unknown_count()

		// Anti-symmetry / duality law: diff(A, B).added == diff(B, A).removed.
		assert d_ba.unchanged_asset_count() == d_ab.unchanged_asset_count()
		assert d_ba.unchanged_unknown_count() == d_ab.unchanged_unknown_count()
		assert_asset_multiset_equal(d_ba.added_assets, d_ab.removed_assets)
		assert_asset_multiset_equal(d_ba.removed_assets, d_ab.added_assets)
		assert_unknown_multiset_equal(d_ba.added_unknowns, d_ab.removed_unknowns)
		assert_unknown_multiset_equal(d_ba.removed_unknowns, d_ab.added_unknowns)

		// Non-mutation law: original inventories retain exact input order for both assets and unknowns.
		for k := 0; k < ab.len; k++ {
			assert oracle_asset_eq(inv_b.asset_at(k)!, ab[k])
		}
		for k := 0; k < aa.len; k++ {
			assert oracle_asset_eq(inv_a.asset_at(k)!, aa[k])
		}
		for k := 0; k < ub.len; k++ {
			assert oracle_unknown_eq(inv_b.unknown_at(k)!, ub[k])
		}
		for k := 0; k < ua.len; k++ {
			assert oracle_unknown_eq(inv_a.unknown_at(k)!, ua[k])
		}

		free_crypto_assets(mut exp_add_a)
		free_crypto_assets(mut exp_rem_a)
		free_unknown_assets(mut exp_add_u)
		free_unknown_assets(mut exp_rem_u)
		d_ba.destroy()
		d_ab.destroy()
		inv_b.destroy()
		inv_a.destroy()
		free_crypto_assets(mut ab)
		free_crypto_assets(mut aa)
		free_unknown_assets(mut ub)
		free_unknown_assets(mut ua)
	}
}

fn check_single_asset_delta(dig inspect.Digest, lim InventoryLimits, base CryptoAsset, variant CryptoAsset) ! {
	b_list := [base]
	a_list := [variant]
	defer {
		unsafe {
			(&array(&b_list)).free()
			(&array(&a_list)).free()
		}
	}
	mut inv_b := new_inventory(dig, b_list, []UnknownAsset{}, lim)!
	defer {
		inv_b.destroy()
	}
	mut inv_a := new_inventory(dig, a_list, []UnknownAsset{}, lim)!
	defer {
		inv_a.destroy()
	}
	mut d := diff_inventories(&inv_b, &inv_a)!
	defer {
		d.destroy()
	}
	assert d.unchanged_asset_count() == 0
	assert d.removed_asset_count() == 1
	assert d.added_asset_count() == 1
	assert oracle_asset_eq(d.removed_asset_at(0)!, base)
	assert oracle_asset_eq(d.added_asset_at(0)!, variant)
}

fn check_single_unknown_delta(dig inspect.Digest, lim InventoryLimits, base UnknownAsset, variant UnknownAsset) ! {
	b_list := [base]
	a_list := [variant]
	defer {
		unsafe {
			(&array(&b_list)).free()
			(&array(&a_list)).free()
		}
	}
	mut inv_b := new_inventory(dig, []CryptoAsset{}, b_list, lim)!
	defer {
		inv_b.destroy()
	}
	mut inv_a := new_inventory(dig, []CryptoAsset{}, a_list, lim)!
	defer {
		inv_a.destroy()
	}
	mut d := diff_inventories(&inv_b, &inv_a)!
	defer {
		d.destroy()
	}
	assert d.unchanged_unknown_count() == 0
	assert d.removed_unknown_count() == 1
	assert d.added_unknown_count() == 1
	assert oracle_unknown_eq(d.removed_unknown_at(0)!, base)
	assert oracle_unknown_eq(d.added_unknown_at(0)!, variant)
}

fn test_law_canonical_key_sensitivity_every_field() ! {
	dig_bytes := 'single-field-delta'.bytes()
	dig := inspect.sha256_bytes(dig_bytes)
	unsafe { dig_bytes.free() }
	lim := InventoryLimits{
		max_assets:     8
		max_unknowns:   8
		max_json_bytes: 4096
	}
	base_a := CryptoAsset{
		path:            'app.v'
		line:            10
		symbol:          'crypto.ed25519'
		algorithm:       .ed25519
		role:            .signature
		quantum_status:  .quantum_vulnerable
		source_evidence: 'import'
	}
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		path: 'other.v'
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		line: 11
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		symbol: 'crypto.sha256'
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		algorithm: .ecdsa_p256
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		role: .kem
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		quantum_status: .hybrid_transition
	})!
	check_single_asset_delta(dig, lim, base_a, CryptoAsset{
		...base_a
		source_evidence: 'call'
	})!

	base_u := UnknownAsset{
		path:   'ffi.v'
		line:   5
		symbol: 'C.EVP_DigestInit_ex'
		reason: 'external C FFI crypto declaration'
	}
	check_single_unknown_delta(dig, lim, base_u, UnknownAsset{
		...base_u
		path: 'ffi2.v'
	})!
	check_single_unknown_delta(dig, lim, base_u, UnknownAsset{
		...base_u
		line: 6
	})!
	check_single_unknown_delta(dig, lim, base_u, UnknownAsset{
		...base_u
		symbol: 'C.SSL_CTX_new'
	})!
	check_single_unknown_delta(dig, lim, base_u, UnknownAsset{
		...base_u
		reason: 'external C FFI crypto call'
	})!
}
