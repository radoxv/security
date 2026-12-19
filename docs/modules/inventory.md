# Module `security.inventory`

- **V6 Surface:** `crypto.inventory` (P1)
- **Import:** `import security.inventory`
- **Layer:** 3
- **Allowed runtime imports:** `security.primitives`, `security.pqc`, `base.errors`, `codec.json`, `inspect`
- **Error code range:** `120300..120399`

## Responsibility

Discovers cryptographic primitive usage across `inspect.Project` artifacts,
classifies quantum-safety and legacy risk, evaluates PQC migration readiness
against explicit data-retention / harvest-now-decrypt-later horizons, and
exports internal `cbom-v1` JSON documents (not CycloneDX) with explicit
`UnknownAsset` disclosure.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120301` | `invalid_input` | Non-positive retention or `InventoryLimits`, invalid digest, or invalid `CryptoAsset`/`UnknownAsset` |
| `err_uninitialized` | `120302` | `invalid_input` | Uninitialized `inspect.Project`, `CryptoInventory`, `InventoryDiff`, or `MigrationPlan` |
| `err_limit_exceeded` | `120304` | `limit_exceeded` | Asset, unknown, or JSON byte ceiling exceeded |
| `err_out_of_bounds` | `120305` | `invalid_input` | Accessor index out of range |
| `err_json_invalid` | `120306` | `corrupt` | Emitted CBOM JSON failed strict `codec.json.parse` self-validation |

## Public Types & Functions

- Enums: `CryptoRole`, `QuantumStatus`, `MigrationReadiness`.
- `RetentionPolicy { data_retention_years, harvest_risk_horizon_years }` (`validate() !`, `requires_pqc_now() bool`).
- `InventoryLimits { max_assets, max_unknowns, max_json_bytes }` (`validate() !`).
- `CryptoAsset` (`validate() !`), `UnknownAsset` (`validate() !`), `MigrationItem`.
- `CryptoInventory`: `scan_project(proj &inspect.Project, limits InventoryLimits) !CryptoInventory`, `new_inventory(proj_digest, assets, unknowns, limits) !CryptoInventory`, `asset_count()`, `asset_at(idx) !`, `unknown_count()`, `unknown_at(idx) !`, `is_exhaustive_scan() bool` (`false`), `build_migration_plan(retention) !MigrationPlan`, `export_cbom_json(limits) !string`, `destroy()`.
- `InventoryDiff`: `diff_inventories(before &CryptoInventory, after &CryptoInventory) !InventoryDiff`, `is_valid()`, `is_empty()` (`false` when uninitialized), `infers_rename_identity() bool` (`false`), `before_digest()`, `after_digest()`, `added_asset_count()`, `added_asset_at(idx) !`, `removed_asset_count()`, `removed_asset_at(idx) !`, `unchanged_asset_count()`, `added_unknown_count()`, `added_unknown_at(idx) !`, `removed_unknown_count()`, `removed_unknown_at(idx) !`, `unchanged_unknown_count()`, `destroy()`.
- `MigrationPlan`: `item_count()`, `item_at(idx) !`, `vulnerable_count()`, `ready_count()`, `blocked_count()`, `destroy()`.

## Invariants & Boundaries

- Static discovery over `inspect.Project` never claims exhaustive detection (`is_exhaustive_scan() == false`); dynamic FFI loads and unrecognized `crypto.*` references are emitted as explicit `UnknownAsset` records and serialized in the CBOM JSON.
- Imports of `x.crypto.chacha20poly1305`, `x.crypto.curve25519`, and `crypto.x25519`
  identify concrete AEAD or key-agreement primitives, not calls proven to execute.
  `x.crypto.mldsa`, `x.crypto.slhdsa`, `x.crypto.hpke`, `crypto.sha3`, `vpqc.*`,
  `crypto.aes`, and `crypto.x509` produce `UnknownAsset` records with reasons:
  an import alone does not establish a variant, suite, mode, or certificate chain.
- `cbom-v1` fixes the JSON structure, not the set of classification values or
  unknown reason strings. Comparing a stored scan with a new scan can show
  additions or remove/add pairs despite unchanged source. The migration plan
  suggests ML-KEM-768 as a candidate for X25519; it does not imply a drop-in
  protocol replacement or endorse a hybrid construction.
- Every CBOM JSON document is validated with `codec.json.parse(..., .reject)` before returning.
- `diff_inventories` performs a deterministic `O(N log N)` sort-merge over local sorted `[]int` index arrays without mutating either input `CryptoInventory`. Canonical keys include all fields — specifically `source_evidence` for `CryptoAsset` and `reason` for `UnknownAsset` — so records at the same path/line with different provenance remain distinct. Duplicate records follow exact multiset multiplicity, and path/line moves or symbol renames are represented explicitly as canonical `(removed, added)` pairs (`infers_rename_identity() == false`) rather than speculative rename heuristics.
