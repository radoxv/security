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

// scan_project scans an inspect.Project for cryptographic imports, symbols, and calls, preserving unknowns.
pub fn scan_project(proj &inspect.Project, limits InventoryLimits) !CryptoInventory {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized inspect project')
	}
	limits.validate()!
	_ = json.max_supported_depth
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// build_migration_plan produces a retention-aware PQC MigrationPlan from inv.
pub fn (inv &CryptoInventory) build_migration_plan(retention RetentionPolicy) !MigrationPlan {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	retention.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// export_cbom_json exports a canonical codec.json-validated CBOM JSON string (caller frees under -gc none).
pub fn (inv &CryptoInventory) export_cbom_json(limits InventoryLimits) !string {
	if !inv.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized crypto inventory')
	}
	limits.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
