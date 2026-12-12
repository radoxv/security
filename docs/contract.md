# Behavioural Contract & Assurance — `radoxv/security`

[DRIFT](https://github.com/rad-ox/drift) schema 0.3 contracts under
`.drift/contracts/security-*.toml` are the sole authoritative behavioural
contracts for `radoxv/security`. README and module specs explain, never
override, approved contracts.

## Contract Coverage (15 Contracts)

Each of the 15 modules has a dedicated contract bound via `bind.code`, with
`scope.indirect = "none"` and at most 12 high-signal positive, negative,
boundary, and error-atomicity cases per contract:

- `security-core.toml` (`security.v`)
- `security-primitives.toml` (`primitives/*.v`)
- `security-pqc.toml` (`pqc/*.v`)
- `security-inventory.toml` (`inventory/*.v`)
- `security-secrets.toml` (`secrets/*.v`)
- `security-identity.toml` (`identity/*.v`)
- `security-capabilities.toml` (`capabilities/*.v`)
- `security-policy.toml` (`policy/*.v`)
- `security-sandbox.toml` (`sandbox/*.v`)
- `security-provenance.toml` (`provenance/*.v`)
- `security-attestation.toml` (`attestation/*.v`)
- `security-updates.toml` (`updates/*.v`)
- `security-vulnerabilities.toml` (`vulnerabilities/*.v`)
- `security-privacy.toml` (`privacy/*.v`)
- `security-privacy-compute.toml` (`privacy_compute/*.v`)

## Assurance Semantics

- `error_code` observations record decimal numeric codes from the repository's
  disjoint range `120000..124999` (empty string on success), never fragile
  diagnostic text.
- Owner review and explicit `drift approve` are mandatory before release;
  agents never self-approve contracts.
- `verified` establishes scoped contract conformance; `killed` measures
  sensitivity to contract mutants, not implementation mutation coverage.
- `security.provenance` and `security.attestation` never substitute for DRIFT
  release governance.
