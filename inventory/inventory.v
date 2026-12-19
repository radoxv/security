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
	key_agreement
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

// validate rejects empty fields, negative line numbers (0 denotes an unknown/synthetic line),
// or .unset enum values fail-closed.
pub fn (a CryptoAsset) validate() ! {
	if a.path.len == 0 || a.line < 0 || a.symbol.len == 0 || a.algorithm == .unset
		|| a.role == .unset || a.quantum_status == .unset || a.source_evidence.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid crypto asset')
	}
}

// UnknownAsset records a cryptographic reference whose exact algorithm/role could not be proven statically.
pub struct UnknownAsset {
pub:
	path   string
	line   int
	symbol string
	reason string
}

// validate rejects empty fields or negative line numbers (0 denotes an unknown/synthetic line) fail-closed.
pub fn (u UnknownAsset) validate() ! {
	if u.path.len == 0 || u.line < 0 || u.symbol.len == 0 || u.reason.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid unknown asset')
	}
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

fn classify_crypto_import(mp string) (bool, string, primitives.AlgorithmId, CryptoRole, QuantumStatus) {
	match mp {
		'crypto.md5' {
			return true, '', .legacy_md5, .hash, .legacy_broken
		}
		'crypto.sha1' {
			return true, '', .legacy_sha1, .hash, .legacy_broken
		}
		'crypto.rc4' {
			return true, '', .legacy_rc4, .unknown, .legacy_broken
		}
		'crypto.sha256' {
			return true, '', .sha256, .hash, .quantum_safe
		}
		'crypto.sha512' {
			return true, '', .sha512, .hash, .quantum_safe
		}
		'crypto.ed25519' {
			return true, '', .ed25519, .signature, .quantum_vulnerable
		}
		'x.crypto.chacha20poly1305' {
			return true, '', .chacha20_poly1305, .aead, .quantum_safe
		}
		'x.crypto.curve25519', 'crypto.x25519' {
			return true, '', .x25519, .key_agreement, .quantum_vulnerable
		}
		'x.crypto.mldsa', 'x.crypto.slhdsa' {
			return false, 'PQC signature parameter set not established by import', .unset, .unknown, .unknown
		}
		'x.crypto.hpke' {
			return false, 'HPKE suite not established by import', .unset, .unknown, .unknown
		}
		'crypto.sha3' {
			return false, 'SHA-3 or SHAKE variant not established by import', .unset, .unknown, .unknown
		}
		'crypto.aes' {
			return false, 'AES mode and key size not established by import', .unset, .unknown, .unknown
		}
		'crypto.x509' {
			return false, 'X.509 algorithms and trust chain not established by import', .unset, .unknown, .unknown
		}
		else {}
	}
	if mp == 'vpqc' || mp.starts_with('vpqc.') {
		return false, 'vpqc construction and parameters not established by import', .unset, .unknown, .unknown
	}
	if mp.starts_with('crypto.') || mp.starts_with('x.crypto.') {
		return false, 'unrecognized crypto import', .unset, .unknown, .unknown
	}
	return false, '', .unset, .unset, .unset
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
			is_known, unknown_reason, alg, role, qstatus := classify_crypto_import(imp.module_path)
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
			} else if unknown_reason != '' {
				if unknowns.len >= limits.max_unknowns {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unknown crypto asset limit exceeded')
				}
				unknowns << UnknownAsset{
					path:   clone_str(f.path)
					line:   imp.span.line
					symbol: clone_str(imp.module_path)
					reason: clone_str(unknown_reason)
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
		.slh_dsa_sha2_128f { 'slh_dsa_sha2_128f' }
		.slh_dsa_sha2_192s { 'slh_dsa_sha2_192s' }
		.slh_dsa_sha2_256s { 'slh_dsa_sha2_256s' }
		.x25519 { 'x25519' }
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
		.key_agreement { 'key_agreement' }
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
		.kem, .key_agreement { .ml_kem_768 }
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

// export_cbom_json exports internal cbom-v1 JSON, not CycloneDX (caller frees under -gc none).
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

// new_inventory constructs a validated, deep-cloned CryptoInventory from explicit records.
pub fn new_inventory(proj_digest inspect.Digest, assets []CryptoAsset, unknowns []UnknownAsset, limits InventoryLimits) !CryptoInventory {
	if !proj_digest.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid project digest')
	}
	limits.validate()!
	if assets.len > limits.max_assets {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'crypto asset limit exceeded')
	}
	if unknowns.len > limits.max_unknowns {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unknown crypto asset limit exceeded')
	}
	for a in assets {
		a.validate()!
	}
	for u in unknowns {
		u.validate()!
	}
	mut cloned_assets := []CryptoAsset{}
	if assets.len > 0 {
		cloned_assets = []CryptoAsset{cap: assets.len}
		unsafe { cloned_assets.flags.set(.noslices) }
		for a in assets {
			cloned_assets << clone_crypto_asset(a)
		}
	}
	mut cloned_unknowns := []UnknownAsset{}
	if unknowns.len > 0 {
		cloned_unknowns = []UnknownAsset{cap: unknowns.len}
		unsafe { cloned_unknowns.flags.set(.noslices) }
		for u in unknowns {
			cloned_unknowns << clone_unknown_asset(u)
		}
	}
	return CryptoInventory{
		proj_digest: proj_digest
		assets:      cloned_assets
		unknowns:    cloned_unknowns
		initialized: true
	}
}

fn clone_crypto_asset(a CryptoAsset) CryptoAsset {
	return CryptoAsset{
		path:            clone_str(a.path)
		line:            a.line
		symbol:          clone_str(a.symbol)
		algorithm:       a.algorithm
		role:            a.role
		quantum_status:  a.quantum_status
		source_evidence: clone_str(a.source_evidence)
	}
}

fn clone_unknown_asset(u UnknownAsset) UnknownAsset {
	return UnknownAsset{
		path:   clone_str(u.path)
		line:   u.line
		symbol: clone_str(u.symbol)
		reason: clone_str(u.reason)
	}
}

fn compare_str(a string, b string) int {
	min_len := if a.len < b.len { a.len } else { b.len }
	for i := 0; i < min_len; i++ {
		if a[i] != b[i] {
			return if a[i] < b[i] { -1 } else { 1 }
		}
	}
	if a.len < b.len {
		return -1
	}
	if a.len > b.len {
		return 1
	}
	return 0
}

fn compare_int(a int, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// compare_crypto_asset defines the total canonical order over all CryptoAsset fields,
// including source_evidence so records at the same site with different provenance stay distinct.
fn compare_crypto_asset(a CryptoAsset, b CryptoAsset) int {
	mut c := compare_str(a.path, b.path)
	if c != 0 {
		return c
	}
	c = compare_int(a.line, b.line)
	if c != 0 {
		return c
	}
	c = compare_str(a.symbol, b.symbol)
	if c != 0 {
		return c
	}
	c = compare_int(int(a.algorithm), int(b.algorithm))
	if c != 0 {
		return c
	}
	c = compare_int(int(a.role), int(b.role))
	if c != 0 {
		return c
	}
	c = compare_int(int(a.quantum_status), int(b.quantum_status))
	if c != 0 {
		return c
	}
	return compare_str(a.source_evidence, b.source_evidence)
}

// compare_unknown_asset defines the total canonical order over all UnknownAsset fields,
// including reason so records at the same site with different provenance stay distinct.
fn compare_unknown_asset(a UnknownAsset, b UnknownAsset) int {
	mut c := compare_str(a.path, b.path)
	if c != 0 {
		return c
	}
	c = compare_int(a.line, b.line)
	if c != 0 {
		return c
	}
	c = compare_str(a.symbol, b.symbol)
	if c != 0 {
		return c
	}
	return compare_str(a.reason, b.reason)
}

const sort_insertion_run = 16

fn merge_asset_run(items []CryptoAsset, src []int, mut dst []int, left int, mid int, right int) {
	if mid >= right || compare_crypto_asset(items[src[mid - 1]], items[src[mid]]) <= 0 {
		for k := left; k < right; k++ {
			dst[k] = src[k]
		}
		return
	}
	mut i := left
	mut j := mid
	mut k := left
	for i < mid && j < right {
		if compare_crypto_asset(items[src[i]], items[src[j]]) <= 0 {
			dst[k] = src[i]
			i++
		} else {
			dst[k] = src[j]
			j++
		}
		k++
	}
	for i < mid {
		dst[k] = src[i]
		i++
		k++
	}
	for j < right {
		dst[k] = src[j]
		j++
		k++
	}
}

fn sort_asset_indices(items []CryptoAsset, mut scratch []int) []int {
	n := items.len
	if n == 0 {
		return []int{}
	}
	mut idx := []int{len: n, cap: n}
	unsafe { idx.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		idx[i] = i
	}
	if n == 1 {
		return idx
	}
	mut start := 0
	for start < n {
		rem := n - start
		end := if sort_insertion_run < rem { start + sort_insertion_run } else { n }
		for i := start + 1; i < end; i++ {
			key := idx[i]
			mut j := i - 1
			for j >= start && compare_crypto_asset(items[idx[j]], items[key]) > 0 {
				idx[j + 1] = idx[j]
				j--
			}
			idx[j + 1] = key
		}
		start = end
	}
	mut src_is_idx := true
	mut width := sort_insertion_run
	for width < n {
		mut left := 0
		for left < n {
			rem_l := n - left
			mid := if width < rem_l { left + width } else { n }
			rem_m := n - mid
			right := if width < rem_m { mid + width } else { n }
			if src_is_idx {
				merge_asset_run(items, idx, mut scratch, left, mid, right)
			} else {
				merge_asset_run(items, scratch, mut idx, left, mid, right)
			}
			left = right
		}
		src_is_idx = !src_is_idx
		if width > (n - 1) >> 1 {
			break
		}
		width <<= 1
	}
	if !src_is_idx {
		for i := 0; i < n; i++ {
			idx[i] = scratch[i]
		}
	}
	return idx
}

fn merge_unknown_run(items []UnknownAsset, src []int, mut dst []int, left int, mid int, right int) {
	if mid >= right || compare_unknown_asset(items[src[mid - 1]], items[src[mid]]) <= 0 {
		for k := left; k < right; k++ {
			dst[k] = src[k]
		}
		return
	}
	mut i := left
	mut j := mid
	mut k := left
	for i < mid && j < right {
		if compare_unknown_asset(items[src[i]], items[src[j]]) <= 0 {
			dst[k] = src[i]
			i++
		} else {
			dst[k] = src[j]
			j++
		}
		k++
	}
	for i < mid {
		dst[k] = src[i]
		i++
		k++
	}
	for j < right {
		dst[k] = src[j]
		j++
		k++
	}
}

fn sort_unknown_indices(items []UnknownAsset, mut scratch []int) []int {
	n := items.len
	if n == 0 {
		return []int{}
	}
	mut idx := []int{len: n, cap: n}
	unsafe { idx.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		idx[i] = i
	}
	if n == 1 {
		return idx
	}
	mut start := 0
	for start < n {
		rem := n - start
		end := if sort_insertion_run < rem { start + sort_insertion_run } else { n }
		for i := start + 1; i < end; i++ {
			key := idx[i]
			mut j := i - 1
			for j >= start && compare_unknown_asset(items[idx[j]], items[key]) > 0 {
				idx[j + 1] = idx[j]
				j--
			}
			idx[j + 1] = key
		}
		start = end
	}
	mut src_is_idx := true
	mut width := sort_insertion_run
	for width < n {
		mut left := 0
		for left < n {
			rem_l := n - left
			mid := if width < rem_l { left + width } else { n }
			rem_m := n - mid
			right := if width < rem_m { mid + width } else { n }
			if src_is_idx {
				merge_unknown_run(items, idx, mut scratch, left, mid, right)
			} else {
				merge_unknown_run(items, scratch, mut idx, left, mid, right)
			}
			left = right
		}
		src_is_idx = !src_is_idx
		if width > (n - 1) >> 1 {
			break
		}
		width <<= 1
	}
	if !src_is_idx {
		for i := 0; i < n; i++ {
			idx[i] = scratch[i]
		}
	}
	return idx
}

fn diff_asset_slices(before []CryptoAsset, after []CryptoAsset) ([]CryptoAsset, []CryptoAsset, int) {
	max_n := if before.len > after.len { before.len } else { after.len }
	mut scratch := []int{}
	if max_n > 1 {
		scratch = []int{len: max_n, cap: max_n}
		unsafe { scratch.flags.set(.noslices) }
	}
	defer {
		if scratch.cap > 0 {
			unsafe { scratch.free() }
		}
	}
	idx_b := sort_asset_indices(before, mut scratch)
	defer {
		if idx_b.cap > 0 {
			unsafe { idx_b.free() }
		}
	}
	idx_a := sort_asset_indices(after, mut scratch)
	defer {
		if idx_a.cap > 0 {
			unsafe { idx_a.free() }
		}
	}

	// Pass 1: count exact multiset additions, removals, and unchanged records with 0 output allocs.
	mut add_n := 0
	mut rem_n := 0
	mut unch_n := 0
	mut i := 0
	mut j := 0
	for i < idx_b.len && j < idx_a.len {
		c := compare_crypto_asset(before[idx_b[i]], after[idx_a[j]])
		if c == 0 {
			unch_n++
			i++
			j++
		} else if c < 0 {
			rem_n++
			i++
		} else {
			add_n++
			j++
		}
	}
	rem_n += idx_b.len - i
	add_n += idx_a.len - j

	if add_n == 0 && rem_n == 0 {
		return []CryptoAsset{}, []CryptoAsset{}, unch_n
	}

	// Pass 2: allocate exact capacities and deep-clone emitted records in canonical order.
	mut added := []CryptoAsset{}
	if add_n > 0 {
		added = []CryptoAsset{cap: add_n}
		unsafe { added.flags.set(.noslices) }
	}
	mut removed := []CryptoAsset{}
	if rem_n > 0 {
		removed = []CryptoAsset{cap: rem_n}
		unsafe { removed.flags.set(.noslices) }
	}
	i = 0
	j = 0
	for i < idx_b.len && j < idx_a.len {
		c := compare_crypto_asset(before[idx_b[i]], after[idx_a[j]])
		if c == 0 {
			i++
			j++
		} else if c < 0 {
			removed << clone_crypto_asset(before[idx_b[i]])
			i++
		} else {
			added << clone_crypto_asset(after[idx_a[j]])
			j++
		}
	}
	for i < idx_b.len {
		removed << clone_crypto_asset(before[idx_b[i]])
		i++
	}
	for j < idx_a.len {
		added << clone_crypto_asset(after[idx_a[j]])
		j++
	}
	return added, removed, unch_n
}

fn diff_unknown_slices(before []UnknownAsset, after []UnknownAsset) ([]UnknownAsset, []UnknownAsset, int) {
	max_n := if before.len > after.len { before.len } else { after.len }
	mut scratch := []int{}
	if max_n > 1 {
		scratch = []int{len: max_n, cap: max_n}
		unsafe { scratch.flags.set(.noslices) }
	}
	defer {
		if scratch.cap > 0 {
			unsafe { scratch.free() }
		}
	}
	idx_b := sort_unknown_indices(before, mut scratch)
	defer {
		if idx_b.cap > 0 {
			unsafe { idx_b.free() }
		}
	}
	idx_a := sort_unknown_indices(after, mut scratch)
	defer {
		if idx_a.cap > 0 {
			unsafe { idx_a.free() }
		}
	}

	// Pass 1: count exact multiset additions, removals, and unchanged records with 0 output allocs.
	mut add_n := 0
	mut rem_n := 0
	mut unch_n := 0
	mut i := 0
	mut j := 0
	for i < idx_b.len && j < idx_a.len {
		c := compare_unknown_asset(before[idx_b[i]], after[idx_a[j]])
		if c == 0 {
			unch_n++
			i++
			j++
		} else if c < 0 {
			rem_n++
			i++
		} else {
			add_n++
			j++
		}
	}
	rem_n += idx_b.len - i
	add_n += idx_a.len - j

	if add_n == 0 && rem_n == 0 {
		return []UnknownAsset{}, []UnknownAsset{}, unch_n
	}

	// Pass 2: allocate exact capacities and deep-clone emitted records in canonical order.
	mut added := []UnknownAsset{}
	if add_n > 0 {
		added = []UnknownAsset{cap: add_n}
		unsafe { added.flags.set(.noslices) }
	}
	mut removed := []UnknownAsset{}
	if rem_n > 0 {
		removed = []UnknownAsset{cap: rem_n}
		unsafe { removed.flags.set(.noslices) }
	}
	i = 0
	j = 0
	for i < idx_b.len && j < idx_a.len {
		c := compare_unknown_asset(before[idx_b[i]], after[idx_a[j]])
		if c == 0 {
			i++
			j++
		} else if c < 0 {
			removed << clone_unknown_asset(before[idx_b[i]])
			i++
		} else {
			added << clone_unknown_asset(after[idx_a[j]])
			j++
		}
	}
	for i < idx_b.len {
		removed << clone_unknown_asset(before[idx_b[i]])
		i++
	}
	for j < idx_a.len {
		added << clone_unknown_asset(after[idx_a[j]])
		j++
	}
	return added, removed, unch_n
}

// InventoryDiff holds the deterministic multiset difference between two CryptoInventory snapshots.
// Path/line moves and symbol renames are represented explicitly as canonical (removed, added)
// pairs under the full canonical key; static diffing never heuristically infers rename identity.
// Emitted records are sorted in canonical key order with exact duplicate multiplicity.
// Single owner; call destroy() idempotently under -gc none.
pub struct InventoryDiff {
mut:
	before_dig         inspect.Digest
	after_dig          inspect.Digest
	added_assets       []CryptoAsset
	removed_assets     []CryptoAsset
	unchanged_assets   int
	added_unknowns     []UnknownAsset
	removed_unknowns   []UnknownAsset
	unchanged_unknowns int
	initialized        bool
}

// diff_inventories computes the deterministic O(N log N) multiset difference between two
// initialized CryptoInventory snapshots without mutating either input.
// Canonical keys include source_evidence for CryptoAsset and reason for UnknownAsset;
// moves and renames are emitted explicitly as (removed, added) pairs.
pub fn diff_inventories(before &CryptoInventory, after &CryptoInventory) !InventoryDiff {
	if !before.is_valid() || !after.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	added_assets, removed_assets, unchanged_assets := diff_asset_slices(before.assets, after.assets)
	added_unknowns, removed_unknowns, unchanged_unknowns := diff_unknown_slices(before.unknowns,
		after.unknowns)
	return InventoryDiff{
		before_dig:         before.proj_digest
		after_dig:          after.proj_digest
		added_assets:       added_assets
		removed_assets:     removed_assets
		unchanged_assets:   unchanged_assets
		added_unknowns:     added_unknowns
		removed_unknowns:   removed_unknowns
		unchanged_unknowns: unchanged_unknowns
		initialized:        true
	}
}

// is_valid reports whether d is initialized.
pub fn (d &InventoryDiff) is_valid() bool {
	return d.initialized
}

// is_empty reports whether d is initialized and contains zero added or removed assets and unknowns.
// Returns false (fail closed) on uninitialized diffs.
pub fn (d &InventoryDiff) is_empty() bool {
	return d.initialized && d.added_assets.len == 0 && d.removed_assets.len == 0
		&& d.added_unknowns.len == 0 && d.removed_unknowns.len == 0
}

// infers_rename_identity always returns false; path/line moves and symbol renames are represented
// explicitly as canonical (removed, added) pairs under the full key.
pub fn (d &InventoryDiff) infers_rename_identity() bool {
	return false
}

// before_digest returns the project digest of the before snapshot.
pub fn (d &InventoryDiff) before_digest() inspect.Digest {
	return d.before_dig
}

// after_digest returns the project digest of the after snapshot.
pub fn (d &InventoryDiff) after_digest() inspect.Digest {
	return d.after_dig
}

// added_asset_count returns the number of added CryptoAsset records (with multiplicity).
pub fn (d &InventoryDiff) added_asset_count() int {
	return if d.initialized { d.added_assets.len } else { 0 }
}

// added_asset_at returns a borrowed view of added CryptoAsset idx in canonical order.
pub fn (d &InventoryDiff) added_asset_at(idx int) !CryptoAsset {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inventory diff')
	}
	if idx < 0 || idx >= d.added_assets.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'added asset index out of bounds')
	}
	return d.added_assets[idx]
}

// removed_asset_count returns the number of removed CryptoAsset records (with multiplicity).
pub fn (d &InventoryDiff) removed_asset_count() int {
	return if d.initialized { d.removed_assets.len } else { 0 }
}

// removed_asset_at returns a borrowed view of removed CryptoAsset idx in canonical order.
pub fn (d &InventoryDiff) removed_asset_at(idx int) !CryptoAsset {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inventory diff')
	}
	if idx < 0 || idx >= d.removed_assets.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'removed asset index out of bounds')
	}
	return d.removed_assets[idx]
}

// unchanged_asset_count returns the number of matched CryptoAsset records (with multiplicity).
pub fn (d &InventoryDiff) unchanged_asset_count() int {
	return if d.initialized { d.unchanged_assets } else { 0 }
}

// added_unknown_count returns the number of added UnknownAsset records (with multiplicity).
pub fn (d &InventoryDiff) added_unknown_count() int {
	return if d.initialized { d.added_unknowns.len } else { 0 }
}

// added_unknown_at returns a borrowed view of added UnknownAsset idx in canonical order.
pub fn (d &InventoryDiff) added_unknown_at(idx int) !UnknownAsset {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inventory diff')
	}
	if idx < 0 || idx >= d.added_unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'added unknown index out of bounds')
	}
	return d.added_unknowns[idx]
}

// removed_unknown_count returns the number of removed UnknownAsset records (with multiplicity).
pub fn (d &InventoryDiff) removed_unknown_count() int {
	return if d.initialized { d.removed_unknowns.len } else { 0 }
}

// removed_unknown_at returns a borrowed view of removed UnknownAsset idx in canonical order.
pub fn (d &InventoryDiff) removed_unknown_at(idx int) !UnknownAsset {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inventory diff')
	}
	if idx < 0 || idx >= d.removed_unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'removed unknown index out of bounds')
	}
	return d.removed_unknowns[idx]
}

// unchanged_unknown_count returns the number of matched UnknownAsset records (with multiplicity).
pub fn (d &InventoryDiff) unchanged_unknown_count() int {
	return if d.initialized { d.unchanged_unknowns } else { 0 }
}

fn free_crypto_assets(mut xs []CryptoAsset) {
	for i := 0; i < xs.len; i++ {
		if xs[i].path.len > 0 {
			unsafe { xs[i].path.free() }
		}
		if xs[i].symbol.len > 0 {
			unsafe { xs[i].symbol.free() }
		}
		if xs[i].source_evidence.len > 0 {
			unsafe { xs[i].source_evidence.free() }
		}
	}
	if xs.cap > 0 {
		unsafe { xs.free() }
	}
	xs = []CryptoAsset{}
}

fn free_unknown_assets(mut xs []UnknownAsset) {
	for i := 0; i < xs.len; i++ {
		if xs[i].path.len > 0 {
			unsafe { xs[i].path.free() }
		}
		if xs[i].symbol.len > 0 {
			unsafe { xs[i].symbol.free() }
		}
		if xs[i].reason.len > 0 {
			unsafe { xs[i].reason.free() }
		}
	}
	if xs.cap > 0 {
		unsafe { xs.free() }
	}
	xs = []UnknownAsset{}
}

// destroy releases all owned diff records idempotently under -gc none.
pub fn (mut d InventoryDiff) destroy() {
	if !d.initialized {
		return
	}
	d.initialized = false
	free_crypto_assets(mut d.added_assets)
	free_crypto_assets(mut d.removed_assets)
	free_unknown_assets(mut d.added_unknowns)
	free_unknown_assets(mut d.removed_unknowns)
	d.unchanged_assets = 0
	d.unchanged_unknowns = 0
	d.before_dig = inspect.Digest{}
	d.after_dig = inspect.Digest{}
}
