# Module `security.vulnerabilities`

- **V6 Surface:** `security.vulnerabilities` (P2)
- **Import:** `import security.vulnerabilities`
- **Layer:** 2
- **Allowed runtime imports:** `base.clock`, `base.errors`, `inspect.builds`, `observe`
- **Error code range:** `121200..121299`

## Responsibility

Normalizes Package URLs (`pkg:<ecosystem>/[<namespace>/]<name>@<version>`),
matches exact namespace, ecosystem, and SemVer 2.0.0 version ranges (including
prerelease ordering) against a bounded `VulnerabilityDb`, integrates directly
with `inspect.builds.BuildPlan`, applies structured `VexStatement` triage,
reports unmapped components explicitly as `UnknownComponent`, and maintains
access-gated redacted `IncidentRecord` timelines.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `121201` | `invalid_input` | Invalid `ScanLimits` or `IncidentConfig` |
| `err_uninitialized` | `121202` | `invalid_input` | Uninitialized `VulnerabilityDb`, `ScanReport`, `IncidentRecord`, or `Manifest` |
| `err_invalid_input` | `121203` | `invalid_input` | Invalid `Advisory`, `VexStatement`, or incident event |
| `err_invalid_purl` | `121204` | `invalid_input` | Malformed Package URL |
| `err_limit_exceeded` | `121205` | `limit_exceeded` | Component, advisory, finding, or incident event limit exceeded |
| `err_access_denied` | `121206` | `conflict` | Caller `IncidentAccessLevel` below `min_access` |
| `err_out_of_bounds` | `121207` | `invalid_input` | Accessor index out of range |

## Public Types & Functions

- Enums: `Severity`, `VexStatus`, `IncidentAccessLevel`.
- `ComponentId` (`parse_purl`, `canonical_purl`, `validate`, `destroy`), `Advisory` (namespace-aware, SemVer 2.0.0 validated `affected_min < affected_max_exclusive`), `compare_semver`, structured unsigned `VexStatement` (with mandatory `author` and `justification`), `Finding`, `UnknownComponent`, `ScanLimits`.
- `VulnerabilityDb`: `new_db`, `add_advisory`, `add_vex`, `advisory_count`, `destroy`.
- `ScanReport`: `scan_components`, `scan_build_plan(plan &builds.BuildPlan, ecosystem, db, limits)`, `finding_count`, `finding_at`, `unknown_count`, `unknown_at`, `guarantees_zero_false_negatives() bool` (`false`), `destroy`.
- `IncidentConfig`, `IncidentEvent`, `IncidentRecord` (`new_incident`, `append_event`, `event_count`, `event_at`, `destroy`; caller supplies policy-evaluated `IncidentAccessLevel`).

## Invariants & Boundaries

- Exact ecosystem + package name + `[affected_min, affected_max_exclusive)` semver range matching; unparseable versions emit `UnknownComponent` entries instead of silent passes.
- `IncidentRecord` enforces `IncidentAccessLevel` gating on reads and writes and scrubs every note through `observe.RedactorRef`.
