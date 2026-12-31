# security

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/security/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/security/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Security primitives and policy adapters for V: hash-chained audit logs,
standard hashes/HMAC/HKDF, provider boundaries for AEAD/PQC/attestation/sandboxes,
secret vaults, JWT/OIDC verification, attenuated capabilities, ABAC/RBAC policy,
signed A/B updates, vulnerability triage, and privacy controls.

- **Audited provider boundaries:** core hashes/HMAC/HKDF and CSPRNG live in `security.primitives` (named to avoid shadowing `vlib/crypto`); AEAD, asymmetric signatures, PQC, sandboxes, and FHE/MPC cross explicit `*ProviderRef` adapters with mandatory KAT self-tests.
- **Default-deny policies:** `.unset` discriminants, missing trust roots, expired tokens, and uncapable sandbox providers fail closed without mutating state.
- **GC and `-gc none`:** owning types clean up via idempotent `destroy()`; Linux CI checks 0 leaks under ASan/LSan/UBSan.

## Installation

Add `security` and its direct dependencies to your `v.mod` (exact tested refs including transitive deps live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```v
Module {
	name: 'my_app'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/security',
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/kernels',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/storage',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/observe',
	]
}
```

For verified multi-module installation from pinned release tarballs, see the
[organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/main/ecosystem/versions.json)
and [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/main/tools/bootstrap_vmodules.py)).

## Quick Start

Run built-in FIPS/RFC known-answer tests, issue a root capability, delegate a
narrowed child token, and check access against a path:

```v
module main

import base.clock
import base.errors
import observe
import security.capabilities
import security.primitives

fn run() ! {
	primitives.run_builtin_kat()!

	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}

	mut reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                observe.manual_clock_ref(mc)!
	})!
	defer {
		reg.destroy()
	}

	root_tok := reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/data'
		tenant_id:       'acme'
		rights:          capabilities.right_read | capabilities.right_delegate
		expires_at_unix: 1_700_003_600
	})!
	child_tok := reg.delegate(root_tok, capabilities.CapabilitySpec{
		scope:           '/data/reports'
		tenant_id:       'acme'
		rights:          capabilities.right_read
		expires_at_unix: 1_700_001_800
	})!
	reg.check(child_tok, capabilities.right_read, '/data/reports/q1.csv')!
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('security quick start failed')
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for ABAC/RBAC policy
evaluation and redacted hash-chained audit logs (verified leak-free under
`-gc none` with `make lsan`).

## Modules

<details open>
<summary><strong>Core, Crypto, Secrets, Identity &amp; Access</strong> (8 modules)</summary>

| Module | Import | Summary |
| :--- | :--- | :--- |
| [Security](docs/modules/security.md) | `import security` | Shared principals/actions/resources and hash-chained `AuditLog` |
| [Primitives](docs/modules/primitives.md) | `import security.primitives` | SHA-256/384/512, HMAC-SHA-256, HKDF-SHA-256, constant-time compare, OS CSPRNG, AEAD/sig provider refs |
| [PQC](docs/modules/pqc.md) | `import security.pqc` | NIST FIPS 203/204/205 parameter checks and hybrid anti-downgrade negotiation over external providers |
| [Inventory](docs/modules/inventory.md) | `import security.inventory` | Cryptographic bill of materials (CBOM) with explicit `UnknownAsset` findings |
| [Secrets](docs/modules/secrets.md) | `import security.secrets` | Scoped secret store with best-effort `memory.zeroize_bytes` cleanup |
| [Identity](docs/modules/identity.md) | `import security.identity` | OIDC/JWT verification, claim validation, and session revocation |
| [Capabilities](docs/modules/capabilities.md) | `import security.capabilities` | In-process object capabilities with scoped attenuation and cascading revocation |
| [Policy](docs/modules/policy.md) | `import security.policy` | Default-deny ABAC/RBAC rule sets with versioned, adaptively bitmap-indexed policy evaluation |

</details>

<details>
<summary><strong>Isolation, Supply Chain &amp; Privacy</strong> (7 modules)</summary>

| Module | Import | Summary |
| :--- | :--- | :--- |
| [Sandbox](docs/modules/sandbox.md) | `import security.sandbox` | Fail-closed OS/WASI isolation adapters with TCB-tagged `ExitReport` |
| [Provenance](docs/modules/provenance.md) | `import security.provenance` | Signed artifact provenance verification (digest match alone never grants trust) |
| [Attestation](docs/modules/attestation.md) | `import security.attestation` | RATS remote attestation appraisal keeping `.unknown` distinct from `.trusted` |
| [Updates](docs/modules/updates.md) | `import security.updates` | `storage.journal`-backed anti-rollback signed update state machine |
| [Vulnerabilities](docs/modules/vulnerabilities.md) | `import security.vulnerabilities` | PURL/VEX triage preserving unmapped entries as `UnknownComponent` |
| [Privacy](docs/modules/privacy.md) | `import security.privacy` | Consent/export gates distinguishing pseudonymization from anonymization |
| [Privacy Compute](docs/modules/privacy_compute.md) | `import security.privacy_compute` | Budgeted FHE, MPC, and differential-privacy provider adapters |

</details>

## Scope & Limits

- **Not a FIPS-validated crypto module:** `security.primitives` ships standard hashes, HMAC, HKDF, and CSPRNG, not built-in production AEAD or PQC implementations; connect an audited external provider.
- **Best-effort memory zeroization:** `security.secrets` wipes buffers via `memory.zeroize_bytes`, which cannot guarantee hardware-level erasure across CPU caches or swap.
- **Process vs OS isolation:** `security.capabilities` enforces in-process access control; OS/VM isolation requires a real provider behind `security.sandbox` (never silently falling back to native execution).
- **Non-exhaustive scanning:** `inventory` and `vulnerabilities` surface unknowns explicitly and never claim zero false negatives.

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md) · [Ownership & Lifetime (`-gc none`)](docs/ownership-lifetime.md)
- [Mathematical Laws](docs/laws.md) · [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md)
- [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md) · [Changelog](CHANGELOG.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (16 contracts / 165
cases, owner-governed via DRIFT).

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check     # local verification gate (excludes TSan)
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci  # Linux checks, including TSan and -prod wipe probes
make package                                   # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

`make check-imports`, `make check-docs`, `make ext-probe`, `make fmt`, `make vet`, `make test`, `make coverage`, `make lsan`, `make tsan`, `make check-ci`, `make lint`, `make bridge-provenance`, `make drift-check`, and `make drift-gate`.

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan and TSan checks,
`vlint`, and DRIFT schema validation. The mutation-backed DRIFT gate runs
locally and on protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
