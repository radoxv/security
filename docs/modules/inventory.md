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
exports strict `codec.json`-validated CBOM JSON documents with explicit
`UnknownAsset` disclosure.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120301` | `invalid_input` | Non-positive retention or `InventoryLimits` |
| `err_uninitialized` | `120302` | `invalid_input` | Uninitialized `inspect.Project`, `CryptoInventory`, or `MigrationPlan` |
| `err_limit_exceeded` | `120304` | `limit_exceeded` | Asset, unknown, or JSON byte ceiling exceeded |
| `err_out_of_bounds` | `120305` | `invalid_input` | Accessor index out of range |
| `err_json_invalid` | `120306` | `corrupt` | Emitted CBOM JSON failed strict `codec.json.parse` self-validation |

## Public Types & Functions

- Enums: `CryptoRole`, `QuantumStatus`, `MigrationReadiness`.
- `RetentionPolicy { data_retention_years, harvest_risk_horizon_years }` (`validate() !`, `requires_pqc_now() bool`).
- `InventoryLimits { max_assets, max_unknowns, max_json_bytes }` (`validate() !`).
- `CryptoAsset`, `UnknownAsset`, `MigrationItem`.
- `CryptoInventory`: `scan_project(proj &inspect.Project, limits InventoryLimits) !CryptoInventory`, `asset_count()`, `asset_at(idx) !`, `unknown_count()`, `unknown_at(idx) !`, `is_exhaustive_scan() bool` (`false`), `build_migration_plan(retention) !MigrationPlan`, `export_cbom_json(limits) !string`, `destroy()`.
- `MigrationPlan`: `item_count()`, `item_at(idx) !`, `vulnerable_count()`, `ready_count()`, `blocked_count()`, `destroy()`.

## Invariants & Boundaries

- Static discovery over `inspect.Project` never claims exhaustive detection (`is_exhaustive_scan() == false`); dynamic FFI loads and unrecognized `crypto.*` references are emitted as explicit `UnknownAsset` records and serialized in the CBOM JSON.
- Every CBOM JSON document is validated with `codec.json.parse(..., .reject)` before returning.
