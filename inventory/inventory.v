// Module inventory implements the V6 `crypto.inventory` surface: static crypto
// discovery over inspect.Project, retention-horizon PQC migration planning,
// explicit UnknownAsset disclosure, and codec.json-validated CBOM JSON export.
module inventory

import base.errors
import codec.json
import inspect
import security.pqc
import security.primitives

// Local stable error codes for module security.inventory (120300..120399).
pub const err_invalid_config = 120301
pub const err_uninitialized = 120302
pub const err_limit_exceeded = 120304
pub const err_out_of_bounds = 120305
pub const err_json_invalid = 120306

// CryptoRole classifies the functional role of a discovered cryptographic usage.
pub enum CryptoRole {
	unset
	hash
	mac
	kdf
	aead
	signature
	kem
	rng
	unknown
}

// QuantumStatus classifies an asset's quantum-resistance posture.
pub enum QuantumStatus {
	unset
	quantum_safe
	quantum_vulnerable
	hybrid_transition
	legacy_broken
	unknown
}

// MigrationReadiness tracks whether a vulnerable asset is ready to migrate to PQC.
pub enum MigrationReadiness {
	unset
	ready
	blocked
	in_progress
	not_needed
	unknown
}

// RetentionPolicy compares data retention duration against the harvest-now-decrypt-later horizon.
pub struct RetentionPolicy {
pub:
	data_retention_years       int
	harvest_risk_horizon_years int
}

// validate rejects non-positive retention or harvest risk years fail-closed.
pub fn (r RetentionPolicy) validate() ! {
	if r.data_retention_years <= 0 || r.harvest_risk_horizon_years <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'retention years must be positive')
	}
}

// requires_pqc_now reports whether data_retention_years >= harvest_risk_horizon_years.
pub fn (r RetentionPolicy) requires_pqc_now() bool {
	return r.data_retention_years > 0 && r.harvest_risk_horizon_years > 0
		&& r.data_retention_years >= r.harvest_risk_horizon_years
}

// InventoryLimits configures explicit positive bounds for scanning and CBOM JSON export.
pub struct InventoryLimits {
pub:
	max_assets     int
	max_unknowns   int
	max_json_bytes u64
}

// validate rejects non-positive inventory bounds fail-closed.
pub fn (l InventoryLimits) validate() ! {
	if l.max_assets <= 0 || l.max_unknowns <= 0 || l.max_json_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'inventory limits must be positive')
	}
}

// CryptoAsset records one statically identified cryptographic primitive usage.
pub struct CryptoAsset {
pub:
	path            string
	line            int
	symbol          string
	algorithm       primitives.AlgorithmId
	role            CryptoRole
	quantum_status  QuantumStatus
	source_evidence string
}

// UnknownAsset records a cryptographic reference whose exact algorithm/role could not be proven statically.
pub struct UnknownAsset {
pub:
	path   string
	line   int
	symbol string
	reason string
}

// MigrationItem describes one planned PQC migration action derived from a CryptoInventory.
pub struct MigrationItem {
pub:
	asset_symbol string
	current_alg  primitives.AlgorithmId
	target_pqc   pqc.PqcAlgorithm
	readiness    MigrationReadiness
	blocker      string
}

// MigrationPlan holds owned migration items computed from a CryptoInventory.
// Single owner; call destroy() idempotently under -gc none.
pub struct MigrationPlan {
mut:
	items       []MigrationItem
	vulnerable  int
	ready       int
	blocked     int
	initialized bool
}

// is_valid reports whether m is initialized.
pub fn (m &MigrationPlan) is_valid() bool {
	return m.initialized
}

// item_count returns the number of migration items.
pub fn (m &MigrationPlan) item_count() int {
	return if m.initialized { m.items.len } else { 0 }
}

// item_at returns a borrowed view of item idx.
pub fn (m &MigrationPlan) item_at(idx int) !MigrationItem {
	if !m.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized migration plan')
	}
	if idx < 0 || idx >= m.items.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'migration item index out of bounds')
	}
	return m.items[idx]
}

// vulnerable_count returns the count of quantum-vulnerable or legacy-broken assets.
pub fn (m &MigrationPlan) vulnerable_count() int {
	return if m.initialized { m.vulnerable } else { 0 }
}

// ready_count returns the count of migration items marked .ready.
pub fn (m &MigrationPlan) ready_count() int {
	return if m.initialized { m.ready } else { 0 }
}

// blocked_count returns the count of migration items marked .blocked.
pub fn (m &MigrationPlan) blocked_count() int {
	return if m.initialized { m.blocked } else { 0 }
}

// destroy releases owned migration items idempotently under -gc none.
pub fn (mut m MigrationPlan) destroy() {
	if !m.initialized {
		return
	}
	m.initialized = false
	for i := 0; i < m.items.len; i++ {
		if m.items[i].asset_symbol.len > 0 {
			unsafe { m.items[i].asset_symbol.free() }
		}
		if m.items[i].blocker.len > 0 {
			unsafe { m.items[i].blocker.free() }
		}
	}
	if m.items.cap > 0 {
		unsafe { m.items.free() }
	}
	m.items = []MigrationItem{}
}

// CryptoInventory holds discovered cryptographic assets and explicit unknowns from an inspect.Project.
// Single owner; call destroy() idempotently under -gc none.
pub struct CryptoInventory {
mut:
	proj_digest inspect.Digest
	assets      []CryptoAsset
	unknowns    []UnknownAsset
	initialized bool
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn classify_crypto_import(mp string) (bool, bool, primitives.AlgorithmId, CryptoRole, QuantumStatus) {
	match mp {
		'crypto.md5' {
			return true, false, .legacy_md5, .hash, .legacy_broken
		}
		'crypto.sha1' {
			return true, false, .legacy_sha1, .hash, .legacy_broken
		}
		'crypto.rc4' {
			return true, false, .legacy_rc4, .unknown, .legacy_broken
		}
		'crypto.sha256' {
			return true, false, .sha256, .hash, .quantum_safe
		}
		'crypto.sha512' {
			return true, false, .sha512, .hash, .quantum_safe
		}
		'crypto.ed25519' {
			return true, false, .ed25519, .signature, .quantum_vulnerable
		}
		else {}
	}
	// Family-only imports (e.g. crypto.aes, crypto.ecdsa, crypto.hmac, crypto.hkdf, crypto.rand)
	// cannot prove exact mode, key size, or curve statically; report as explicit UnknownAsset.
	if mp.starts_with('crypto.') {
		return false, true, .unset, .unknown, .unknown
	}
	return false, false, .unset, .unset, .unset
}

fn classify_crypto_symbol(sym string) (bool, primitives.AlgorithmId, CryptoRole, QuantumStatus) {
	if sym.contains('ml_kem_512') {
		return true, .ml_kem_512, .kem, .quantum_safe
	}
	if sym.contains('ml_kem_768') {
		return true, .ml_kem_768, .kem, .quantum_safe
	}
	if sym.contains('ml_kem_1024') {
		return true, .ml_kem_1024, .kem, .quantum_safe
	}
	if sym.contains('ml_dsa_44') {
		return true, .ml_dsa_44, .signature, .quantum_safe
	}
	if sym.contains('ml_dsa_65') {
		return true, .ml_dsa_65, .signature, .quantum_safe
	}
	if sym.contains('ml_dsa_87') {
		return true, .ml_dsa_87, .signature, .quantum_safe
	}
	if sym.contains('slh_dsa_sha2_128s') {
		return true, .slh_dsa_sha2_128s, .signature, .quantum_safe
	}
	if sym.contains('aes_256_gcm') {
		return true, .aes_256_gcm, .aead, .quantum_safe
	}
	if sym.contains('chacha20_poly1305') {
		return true, .chacha20_poly1305, .aead, .quantum_safe
	}
	return false, .unset, .unset, .unset
}

fn is_c_ffi_crypto_symbol(sym string) bool {
	return sym.starts_with('C.EVP_') || sym.starts_with('C.SSL_') || sym.starts_with('C.OQS_')
		|| sym.starts_with('EVP_') || sym.starts_with('SSL_') || sym.starts_with('OQS_')
}

fn has_unknown_at(unknowns []UnknownAsset, path string, line int, sym string) bool {
	for u in unknowns {
		if u.path == path && u.line == line && u.symbol == sym {
			return true
		}
	}
	return false
}

// scan_project scans an inspect.Project for cryptographic imports, symbols, and calls, preserving unknowns.
pub fn scan_project(proj &inspect.Project, limits InventoryLimits) !CryptoInventory {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inspect project')
	}
	limits.validate()!
	mut ok := false
	mut assets := []CryptoAsset{cap: limits.max_assets}
	unsafe { assets.flags.set(.noslices) }
	defer {
		if !ok {
			for i := 0; i < assets.len; i++ {
				if assets[i].path.len > 0 {
					unsafe { assets[i].path.free() }
				}
				if assets[i].symbol.len > 0 {
					unsafe { assets[i].symbol.free() }
				}
				if assets[i].source_evidence.len > 0 {
					unsafe { assets[i].source_evidence.free() }
				}
			}
			if assets.cap > 0 {
				unsafe { assets.free() }
			}
		}
	}
	mut unknowns := []UnknownAsset{cap: limits.max_unknowns}
	unsafe { unknowns.flags.set(.noslices) }
	defer {
		if !ok {
			for i := 0; i < unknowns.len; i++ {
				if unknowns[i].path.len > 0 {
					unsafe { unknowns[i].path.free() }
				}
				if unknowns[i].symbol.len > 0 {
					unsafe { unknowns[i].symbol.free() }
				}
				if unknowns[i].reason.len > 0 {
					unsafe { unknowns[i].reason.free() }
				}
			}
			if unknowns.cap > 0 {
				unsafe { unknowns.free() }
			}
		}
	}
	fc := proj.file_count()
	for fi := 0; fi < fc; fi++ {
		f := proj.file_at(fi)!
		for imp in f.imports {
			is_known, is_unknown, alg, role, qstatus := classify_crypto_import(imp.module_path)
			if is_known {
				if assets.len >= limits.max_assets {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'crypto asset limit exceeded')
				}
				assets << CryptoAsset{
					path:            clone_str(f.path)
					line:            imp.span.line
					symbol:          clone_str(imp.module_path)
					algorithm:       alg
					role:            role
					quantum_status:  qstatus
					source_evidence: clone_str('import')
				}
			} else if is_unknown {
				if unknowns.len >= limits.max_unknowns {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unknown crypto asset limit exceeded')
				}
				unknowns << UnknownAsset{
					path:   clone_str(f.path)
					line:   imp.span.line
					symbol: clone_str(imp.module_path)
					reason: clone_str('unrecognized crypto import')
				}
			}
		}
	}
	dc := proj.decl_count()
	for di := 0; di < dc; di++ {
		d := proj.decl_at(di)!
		if (d.is_c_extern || d.kind == .c_fn_decl) && is_c_ffi_crypto_symbol(d.name) {
			mut path := ''
			if d.file_index >= 0 && d.file_index < fc {
				f := proj.file_at(d.file_index)!
				path = f.path
			}
			if !has_unknown_at(unknowns, path, d.span.line, d.name) {
				if unknowns.len >= limits.max_unknowns {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unknown crypto asset limit exceeded')
				}
				unknowns << UnknownAsset{
					path:   clone_str(path)
					line:   d.span.line
					symbol: clone_str(d.name)
					reason: clone_str('external C FFI crypto declaration')
				}
			}
		}
	}
	cc := proj.call_edge_count()
	for ci := 0; ci < cc; ci++ {
		ce := proj.call_edge_at(ci)!
		mut path := ''
		if ce.span.file_index >= 0 && ce.span.file_index < fc {
			f := proj.file_at(ce.span.file_index)!
			path = f.path
		}
		if is_c_ffi_crypto_symbol(ce.callee_name) {
			if !has_unknown_at(unknowns, path, ce.span.line, ce.callee_name) {
				if unknowns.len >= limits.max_unknowns {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unknown crypto asset limit exceeded')
				}
				unknowns << UnknownAsset{
					path:   clone_str(path)
					line:   ce.span.line
					symbol: clone_str(ce.callee_name)
					reason: clone_str('external C FFI crypto call')
				}
			}
			continue
		}
		is_known, alg, role, qstatus := classify_crypto_symbol(ce.callee_name)
		if is_known {
			if assets.len >= limits.max_assets {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'crypto asset limit exceeded')
			}
			assets << CryptoAsset{
				path:            clone_str(path)
				line:            ce.span.line
				symbol:          clone_str(ce.callee_name)
				algorithm:       alg
				role:            role
				quantum_status:  qstatus
				source_evidence: clone_str('call')
			}
		}
	}
	ok = true
	return CryptoInventory{
		proj_digest: proj.project_digest()
		assets:      assets
		unknowns:    unknowns
		initialized: true
	}
}

// is_valid reports whether inv is initialized.
pub fn (inv &CryptoInventory) is_valid() bool {
	return inv.initialized
}

// is_exhaustive_scan always returns false; static discovery cannot guarantee exhaustive detection.
pub fn (inv &CryptoInventory) is_exhaustive_scan() bool {
	return false
}

// project_digest returns the digest of the scanned inspect.Project.
pub fn (inv &CryptoInventory) project_digest() inspect.Digest {
	return inv.proj_digest
}

// asset_count returns the number of classified cryptographic assets.
pub fn (inv &CryptoInventory) asset_count() int {
	return if inv.initialized { inv.assets.len } else { 0 }
}

// asset_at returns a borrowed view of asset idx.
pub fn (inv &CryptoInventory) asset_at(idx int) !CryptoAsset {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	if idx < 0 || idx >= inv.assets.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'asset index out of bounds')
	}
	return inv.assets[idx]
}

// unknown_count returns the number of explicit UnknownAsset entries.
pub fn (inv &CryptoInventory) unknown_count() int {
	return if inv.initialized { inv.unknowns.len } else { 0 }
}

// unknown_at returns a borrowed view of unknown asset idx.
pub fn (inv &CryptoInventory) unknown_at(idx int) !UnknownAsset {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	if idx < 0 || idx >= inv.unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unknown asset index out of bounds')
	}
	return inv.unknowns[idx]
}

fn alg_name(a primitives.AlgorithmId) string {
	return match a {
		.unset { 'unset' }
		.sha256 { 'sha256' }
		.sha384 { 'sha384' }
		.sha512 { 'sha512' }
		.hmac_sha256 { 'hmac_sha256' }
		.hkdf_sha256 { 'hkdf_sha256' }
		.aes_256_gcm { 'aes_256_gcm' }
		.chacha20_poly1305 { 'chacha20_poly1305' }
		.ed25519 { 'ed25519' }
		.ecdsa_p256 { 'ecdsa_p256' }
		.ml_kem_512 { 'ml_kem_512' }
		.ml_kem_768 { 'ml_kem_768' }
		.ml_kem_1024 { 'ml_kem_1024' }
		.ml_dsa_44 { 'ml_dsa_44' }
		.ml_dsa_65 { 'ml_dsa_65' }
		.ml_dsa_87 { 'ml_dsa_87' }
		.slh_dsa_sha2_128s { 'slh_dsa_sha2_128s' }
		.legacy_md5 { 'legacy_md5' }
		.legacy_sha1 { 'legacy_sha1' }
		.legacy_rc4 { 'legacy_rc4' }
	}
}

fn role_name(r CryptoRole) string {
	return match r {
		.unset { 'unset' }
		.hash { 'hash' }
		.mac { 'mac' }
		.kdf { 'kdf' }
		.aead { 'aead' }
		.signature { 'signature' }
		.kem { 'kem' }
		.rng { 'rng' }
		.unknown { 'unknown' }
	}
}

fn quantum_status_name(q QuantumStatus) string {
	return match q {
		.unset { 'unset' }
		.quantum_safe { 'quantum_safe' }
		.quantum_vulnerable { 'quantum_vulnerable' }
		.hybrid_transition { 'hybrid_transition' }
		.legacy_broken { 'legacy_broken' }
		.unknown { 'unknown' }
	}
}

fn recommended_pqc_target(role CryptoRole) pqc.PqcAlgorithm {
	return match role {
		.signature { .ml_dsa_65 }
		.kem { .ml_kem_768 }
		else { .unset }
	}
}

// build_migration_plan produces a retention-aware PQC MigrationPlan from inv.
pub fn (inv &CryptoInventory) build_migration_plan(retention RetentionPolicy) !MigrationPlan {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	retention.validate()!
	pqc_now := retention.requires_pqc_now()
	mut items := []MigrationItem{cap: inv.assets.len + 1}
	unsafe { items.flags.set(.noslices) }
	mut vulnerable := 0
	mut ready := 0
	mut blocked := 0
	for a in inv.assets {
		if a.quantum_status == .legacy_broken {
			vulnerable++
			target := recommended_pqc_target(a.role)
			if target != .unset {
				ready++
				items << MigrationItem{
					asset_symbol: clone_str(a.symbol)
					current_alg:  a.algorithm
					target_pqc:   target
					readiness:    .ready
					blocker:      ''
				}
			} else {
				blocked++
				items << MigrationItem{
					asset_symbol: clone_str(a.symbol)
					current_alg:  a.algorithm
					target_pqc:   .unset
					readiness:    .blocked
					blocker:      clone_str('legacy broken algorithm requires non-pqc replacement')
				}
			}
		} else if a.quantum_status == .quantum_vulnerable {
			vulnerable++
			target := recommended_pqc_target(a.role)
			if pqc_now {
				if target != .unset {
					ready++
					items << MigrationItem{
						asset_symbol: clone_str(a.symbol)
						current_alg:  a.algorithm
						target_pqc:   target
						readiness:    .ready
						blocker:      ''
					}
				} else {
					blocked++
					items << MigrationItem{
						asset_symbol: clone_str(a.symbol)
						current_alg:  a.algorithm
						target_pqc:   .unset
						readiness:    .blocked
						blocker:      clone_str('no direct pqc replacement for role')
					}
				}
			} else {
				items << MigrationItem{
					asset_symbol: clone_str(a.symbol)
					current_alg:  a.algorithm
					target_pqc:   target
					readiness:    .not_needed
					blocker:      ''
				}
			}
		}
	}
	return MigrationPlan{
		items:       items
		vulnerable:  vulnerable
		ready:       ready
		blocked:     blocked
		initialized: true
	}
}

fn map_json_error(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == json.err_limit_exceeded || code == json.err_buffer_too_small {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'cbom json exceeds limits')
	}
	return errors.new_literal(err_json_invalid, .corrupt, 'cbom json encoding failed')
}

// export_cbom_json exports a canonical codec.json-validated CBOM JSON string (caller frees under -gc none).
pub fn (inv &CryptoInventory) export_cbom_json(limits InventoryLimits) !string {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	limits.validate()!
	proj_hex := inv.proj_digest.hex()!
	defer {
		unsafe { proj_hex.free() }
	}
	total_items := inv.assets.len + inv.unknowns.len
	max_tokens := 64 + total_items * 32
	max_members := 64 + total_items * 16
	jlimits := json.JsonLimits{
		max_bytes:        limits.max_json_bytes
		max_depth:        16
		max_tokens:       max_tokens
		max_string_bytes: limits.max_json_bytes
		max_members:      max_members
	}
	cap_bytes := if limits.max_json_bytes > u64(1 << 20) {
		1 << 20
	} else {
		int(limits.max_json_bytes)
	}
	mut enc := json.new_encoder(cap_bytes, jlimits, .minimal) or { return map_json_error(err) }
	defer {
		enc.destroy()
	}
	enc.begin_object() or { return map_json_error(err) }
	enc.write_key('schema') or { return map_json_error(err) }
	enc.write_string('cbom-v1') or { return map_json_error(err) }
	enc.write_key('exhaustive') or { return map_json_error(err) }
	enc.write_bool(false) or { return map_json_error(err) }
	enc.write_key('project_digest') or { return map_json_error(err) }
	enc.write_string(proj_hex) or { return map_json_error(err) }
	enc.write_key('assets') or { return map_json_error(err) }
	enc.begin_array() or { return map_json_error(err) }
	for a in inv.assets {
		enc.begin_object() or { return map_json_error(err) }
		enc.write_key('path') or { return map_json_error(err) }
		enc.write_string(a.path) or { return map_json_error(err) }
		enc.write_key('line') or { return map_json_error(err) }
		enc.write_i64(i64(a.line)) or { return map_json_error(err) }
		enc.write_key('symbol') or { return map_json_error(err) }
		enc.write_string(a.symbol) or { return map_json_error(err) }
		enc.write_key('algorithm') or { return map_json_error(err) }
		enc.write_string(alg_name(a.algorithm)) or { return map_json_error(err) }
		enc.write_key('role') or { return map_json_error(err) }
		enc.write_string(role_name(a.role)) or { return map_json_error(err) }
		enc.write_key('quantum_status') or { return map_json_error(err) }
		enc.write_string(quantum_status_name(a.quantum_status)) or { return map_json_error(err) }
		enc.write_key('source_evidence') or { return map_json_error(err) }
		enc.write_string(a.source_evidence) or { return map_json_error(err) }
		enc.end_object() or { return map_json_error(err) }
	}
	enc.end_array() or { return map_json_error(err) }
	enc.write_key('unknown_assets') or { return map_json_error(err) }
	enc.begin_array() or { return map_json_error(err) }
	for u in inv.unknowns {
		enc.begin_object() or { return map_json_error(err) }
		enc.write_key('path') or { return map_json_error(err) }
		enc.write_string(u.path) or { return map_json_error(err) }
		enc.write_key('line') or { return map_json_error(err) }
		enc.write_i64(i64(u.line)) or { return map_json_error(err) }
		enc.write_key('symbol') or { return map_json_error(err) }
		enc.write_string(u.symbol) or { return map_json_error(err) }
		enc.write_key('reason') or { return map_json_error(err) }
		enc.write_string(u.reason) or { return map_json_error(err) }
		enc.end_object() or { return map_json_error(err) }
	}
	enc.end_array() or { return map_json_error(err) }
	enc.end_object() or { return map_json_error(err) }
	enc.finish() or { return map_json_error(err) }
	mut doc := json.parse(enc.bytes_view(), jlimits, .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_json_invalid, .corrupt, 'generated cbom failed json validation')
	}
	doc.destroy()
	return enc.bytes_view().bytestr()
}

// destroy releases all owned assets and unknown records idempotently under -gc none.
pub fn (mut inv CryptoInventory) destroy() {
	if !inv.initialized {
		return
	}
	inv.initialized = false
	for i := 0; i < inv.assets.len; i++ {
		if inv.assets[i].path.len > 0 {
			unsafe { inv.assets[i].path.free() }
		}
		if inv.assets[i].symbol.len > 0 {
			unsafe { inv.assets[i].symbol.free() }
		}
		if inv.assets[i].source_evidence.len > 0 {
			unsafe { inv.assets[i].source_evidence.free() }
		}
	}
	if inv.assets.cap > 0 {
		unsafe { inv.assets.free() }
	}
	inv.assets = []CryptoAsset{}
	for i := 0; i < inv.unknowns.len; i++ {
		if inv.unknowns[i].path.len > 0 {
			unsafe { inv.unknowns[i].path.free() }
		}
		if inv.unknowns[i].symbol.len > 0 {
			unsafe { inv.unknowns[i].symbol.free() }
		}
		if inv.unknowns[i].reason.len > 0 {
			unsafe { inv.unknowns[i].reason.free() }
		}
	}
	if inv.unknowns.cap > 0 {
		unsafe { inv.unknowns.free() }
	}
	inv.unknowns = []UnknownAsset{}
}
