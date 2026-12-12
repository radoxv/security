# security

[![CI](https://github.com/radoxv/security/actions/workflows/ci.yml/badge.svg)](https://github.com/radoxv/security/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![15 modules](https://img.shields.io/badge/modules-15-2ea44f.svg)](#modules)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-policy security library for **V**: tamper-evident hash-chained audit
logging, cryptographic primitives and audited provider boundaries (AEAD,
signatures, NIST FIPS 203/204/205 PQC, CBOM inventory), scoped secret vaulting,
OIDC/JWT token verification and session revocation, attenuated object
capabilities, default-deny ABAC/RBAC authorization policy, fail-closed OS/WASI
sandbox isolation adapters, artifact provenance, RATS remote attestation,
journaled anti-rollback signed updates, PURL/VEX vulnerability triage, privacy
governance, and privacy-preserving compute adapters.

- **Mechanism strictly separated from policy:** zero values and `.unset` enum
  discriminants fail closed across every configuration, limit, allowlist, key,
  nonce policy, capability, authorization rule, trust root, and privacy budget.
  Rejected calls never partially mutate state.
- **No home-made production ciphers & no `vlib/crypto` shadowing:** classical
  AEAD, asymmetric signatures, PQC KEM/signatures, remote attestation, and
  FHE/MPC/DP evaluation cross explicit `*ProviderRef` boundaries with mandatory
  known-answer self-tests (`self_test()`). The cryptographic core lives in
  `security.primitives` (never a top-level `crypto/` directory) so standard
  `vlib/crypto` imports (`crypto.rand`, `crypto.subtle`) are never shadowed.
- **Honest security boundaries:**
  - `security.primitives` provides zero-leak FIPS 180-4 SHA-256/384/512,
    RFC 4231 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, constant-time comparison, and
    OS CSPRNG entropy; `is_fips_validated_module() == false` and
    `has_builtin_production_aead() == false`.
  - `security.pqc` enforces exact NIST FIPS 203/204/205 parameter sizes,
    algorithm allowlists, and anti-downgrade hybrid negotiation over audited
    external providers (`is_certified_by_library() == false`).
  - `security.inventory` preserves explicit `UnknownAsset` findings
    (`is_exhaustive_scan() == false`).
  - `security.secrets` uses best-effort `memory.zeroize_bytes` and never
    claims hardware-level zeroization or universal redaction.
  - `security.capabilities` enforces in-process object-capability attenuation
    and cascading revocation (`enforces_os_isolation() == false`); OS/VM
    isolation lives exclusively in `security.sandbox`.
  - `security.sandbox` fails closed when an isolation provider is missing or
    incapable—never falling back to in-process native execution—and declares
    its TCB boundary in every `ExitReport`.
  - `security.provenance` enforces that digest match alone is never trust
    authority and never acts as a parallel release gate to
    [DRIFT](https://github.com/rad-ox/drift).
  - `security.attestation` keeps `.unknown` strictly distinct from `.trusted`
    and sets `protects_all_side_channels == false`.
  - `security.updates` backs crash-consistent state transitions with
    `storage.journal.Journal` and explicitly discloses external secure-boot
    anchors (`owns_secure_boot_anchor() == false`).
  - `security.vulnerabilities` records unmapped/unparseable components as
    explicit `UnknownComponent` entries
    (`guarantees_zero_false_negatives() == false`).
  - `security.privacy` enforces that pseudonymization is never anonymization
    (`pseudonymization_is_anonymization() == false`) and fails closed on
    unauthorized exports.
- **Dual memory mode (GC default & `-gc none`):** designed and gated for **0
  leaks** under Linux GCC ASan/LSan/UBSan (`make lsan` and `make ext-probe`)
  and **0 diagnostics** under `vlint` (`make lint`).
- **Strictly acyclic Phase-05 DAG:** runtime dependencies are limited
  exclusively to [`radoxv/base`](https://github.com/radoxv/base),
  [`radoxv/memory`](https://github.com/radoxv/memory),
  [`radoxv/kernels`](https://github.com/radoxv/kernels),
  [`radoxv/codec`](https://github.com/radoxv/codec),
  [`radoxv/storage`](https://github.com/radoxv/storage),
  [`radoxv/inspect`](https://github.com/radoxv/inspect), and
  [`radoxv/observe`](https://github.com/radoxv/observe) (plus permitted
  transitive lower layers pinned in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml) `v_deps`), audited by
  `python3 tools/check_imports.py`.

## Installation

Toolchain baselines are pinned in [`.v-version`](.v-version),
[`tools/v-commit`](tools/v-commit), [`vlint.toml`](vlint.toml), and
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Add `radoxv/security`
and its dependencies to your `v.mod`:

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

## Quick Start

Verify built-in FIPS/RFC known-answer tests, attenuate and check an object
capability, evaluate a default-deny authorization policy, and append a redacted
hash-chained audit event under `-gc none`.

```v
module main

import base.clock
import base.errors
import observe
import security
import security.capabilities
import security.policy
import security.primitives

fn run() ! {
	primitives.run_builtin_kat()!

	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	keys := ['token', 'secret']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                clk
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

	rules := [
		policy.PolicyRule{
			id:              'allow-reader'
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .exact_subject
			subject:         'alice'
			role_match:      .exact_role
			required_role:   'reader'
			action_verb:     'read'
			resource_kind:   'report'
			resource_prefix: '/data/reports'
			not_after_unix:  1_700_003_600
		},
	]
	defer {
		unsafe { rules.free() }
	}
	mut ps := policy.new_policy_set(policy.PolicyVersion{
		id:       'v1'
		revision: 1
	}, rules, policy.PolicyLimits{
		max_rules:               16
		max_roles_per_principal: 8
	})!
	defer {
		ps.destroy()
	}

	roles := ['reader']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	req := policy.PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
			roles:     roles
		}
		action:    security.Action{
			verb: 'read'
		}
		resource:  security.ResourceRef{
			kind:      'report'
			tenant_id: 'acme'
			path:      '/data/reports/q1.csv'
		}
	}
	mut dec := policy.authorize(&ps, &req, clk)!
	defer {
		dec.destroy()
	}
	assert dec.is_allowed()

	mut audit := security.new_audit_log(security.AuditConfig{
		max_entries:          32
		max_identifier_bytes: 128
		max_detail_bytes:     256
		redactor:             red_ref
		clock:                clk
	})!
	defer {
		audit.destroy()
	}
	audit.append(security.AuditEventInput{
		severity:      .info
		category:      'authz'
		actor_subject: 'alice'
		tenant_id:     'acme'
		action:        'read'
		resource:      '/data/reports/q1.csv'
		outcome:       dec.effect
		detail:        'token=raw-secret-value'
	})!
	audit.verify_chain()!
}

fn main() {
	run() or {
		errors.destroy_error(err)
		exit(1)
	}
}
```

## Modules

| Module | V6 Surface(s) | Error Range | Specification |
| --- | --- | --- | --- |
| `security` | `security` | `120000..120099` | [`docs/modules/security.md`](docs/modules/security.md) |
| `security.primitives` | `crypto` | `120100..120199` | [`docs/modules/primitives.md`](docs/modules/primitives.md) |
| `security.pqc` | `crypto.pqc` | `120200..120299` | [`docs/modules/pqc.md`](docs/modules/pqc.md) |
| `security.inventory` | `crypto.inventory` | `120300..120399` | [`docs/modules/inventory.md`](docs/modules/inventory.md) |
| `security.secrets` | `secrets` | `120400..120499` | [`docs/modules/secrets.md`](docs/modules/secrets.md) |
| `security.identity` | `identity` | `120500..120599` | [`docs/modules/identity.md`](docs/modules/identity.md) |
| `security.capabilities` | `security.capabilities` | `120600..120699` | [`docs/modules/capabilities.md`](docs/modules/capabilities.md) |
| `security.policy` | `security.policy` | `120700..120799` | [`docs/modules/policy.md`](docs/modules/policy.md) |
| `security.sandbox` | `sandbox`, `security.isolation` | `120800..120899` | [`docs/modules/sandbox.md`](docs/modules/sandbox.md) |
| `security.provenance` | `security.provenance` | `120900..120999` | [`docs/modules/provenance.md`](docs/modules/provenance.md) |
| `security.attestation` | `security.attestation` | `121000..121099` | [`docs/modules/attestation.md`](docs/modules/attestation.md) |
| `security.updates` | `security.updates` | `121100..121199` | [`docs/modules/updates.md`](docs/modules/updates.md) |
| `security.vulnerabilities` | `security.vulnerabilities` | `121200..121299` | [`docs/modules/vulnerabilities.md`](docs/modules/vulnerabilities.md) |
| `security.privacy` | `security.privacy` | `121300..121399` | [`docs/modules/privacy.md`](docs/modules/privacy.md) |
| `security.privacy_compute` | `privacy.compute` | `121400..121499` | [`docs/modules/privacy_compute.md`](docs/modules/privacy_compute.md) |

## Documentation

- [Architecture & DAG](docs/architecture.md) · [API Design Standard](docs/api-design.md) · [Ownership & `-gc none` Lifetime](docs/ownership-lifetime.md)
- [Mathematical Laws & Oracles](docs/laws.md) · [Behavioural Contract](docs/contract.md) · [Testing Strategy](docs/testing.md)
- [Governance](docs/governance.md) · [Evidence & DRIFT](docs/evidence.md) · [Release Checklist](docs/release.md) · [Changelog](CHANGELOG.md)

## Verification & Development

Native CI calls the shared `radoxv/.github` workflow pinned in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Run the full local
verification suite with:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check
```

Individual targets: `make check-imports`, `make check-docs`, `make ext-probe`,
`make fmt`, `make vet`, `make test`, `make lsan`, `make lint`,
`make bridge-provenance`, `make drift-check`, `make drift-gate`, and
`make package`. DRIFT contract pins live in [`tools/drift/cli-version`](tools/drift/cli-version)
and [`tools/drift/revision`](tools/drift/revision).

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT License ([`LICENSE`](LICENSE)).
