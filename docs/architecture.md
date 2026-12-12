# Architecture & Import DAG — `radoxv/security`

`radoxv/security` is a Phase-05 specialist repository in the V6 ecosystem covering
all 16 assigned security and cryptography surfaces through **15 one-level V
modules** (root `security` + 14 submodules) with zero `vlib` name collisions and
a strictly acyclic dependency graph.

## 1. Surface-to-Module Mapping

| Layer | Module | V6 Surface(s) | Error Range | Rationale |
| --- | --- | --- | --- | --- |
| 0 | `security` | `security` | `120000..120099` | Shared principal/resource/action/decision types and hash-chained redacted `AuditLog` |
| 1 | `security.primitives` | `crypto` | `120100..120199` | Named `primitives` (not `crypto`) to prevent shadowing `vlib/crypto` (`build-submodule-vlib-conflict`) |
| 1 | `security.secrets` | `secrets` | `120400..120499` | Scoped secret exposure, zeroized storage, versioned rotation/rollback, redaction facade |
| 1 | `security.capabilities` | `security.capabilities` | `120600..120699` | In-process attenuated object capabilities and cascading revocation |
| 2 | `security.pqc` | `crypto.pqc` | `120200..120299` | NIST FIPS 203/204/205 parameter enforcement, key containers, anti-downgrade hybrid policy, provider adapters |
| 2 | `security.identity` | `identity` | `120500..120599` | Issuer-namespaced identity, strict JWT/OIDC verification, revocable sessions |
| 2 | `security.sandbox` | `sandbox`, `security.isolation` | `120800..120899` | Single unified isolation boundary per V6 registry; fail-closed OS/WASI/VM provider adapter |
| 2 | `security.provenance` | `security.provenance` | `120900..120999` | Signed artifact/model/dataset provenance verification (digest != authority; SBOM != provenance) |
| 2 | `security.attestation` | `security.attestation` | `121000..121099` | RFC 9334 RATS remote attestation appraisal (`unknown` != `trusted`) |
| 2 | `security.updates` | `security.updates` | `121100..121199` | Signed anti-rollback updates and crash-safe `storage.journal` recovery |
| 2 | `security.vulnerabilities` | `security.vulnerabilities` | `121200..121299` | PURL component matching, advisory triage, VEX justification, restricted incident timeline |
| 2 | `security.privacy` | `security.privacy` | `121300..121399` | Data classification, minimization, redaction (`pseudonymization != anonymization`), consent, retention |
| 2 | `security.privacy_compute` | `privacy.compute` | `121400..121499` | FHE/MPC/DP provider boundary, exact epsilon/delta budget composition, utility accuracy reports |
| 3 | `security.inventory` | `crypto.inventory` | `120300..120399` | Static crypto discovery over `inspect.Project`, migration readiness, CBOM JSON export |
| 3 | `security.policy` | `security.policy` | `120700..120799` | Immutable versioned default-deny ABAC/RBAC evaluator separated from isolation mechanisms |

## 2. Allowed External Runtime Dependencies (Phase-05 DAG)

Direct runtime imports are restricted exclusively to the lower-layer V6
repositories declared in `v.mod` and verified by `tools/check_imports.py`:

- `radoxv/base`: `base.errors`, `base.clock`, `base.context` (aliased `as bctx`), `base.resources`
- `radoxv/memory`: `memory` (`zeroize_bytes`, checked arithmetic)
- `radoxv/kernels`: `kernels`, `kernels.stats` (`Moments` for DP accuracy reports)
- `radoxv/codec`: `codec` (`ChecksumPolicy`), `codec.json` (strict JWT/CBOM JSON), `codec.schema` (schema field classification)
- `radoxv/storage`: `storage.journal`, `storage.pages` (crash-consistent update journal)
- `radoxv/inspect`: `inspect` (`Digest`, `sha256_bytes`, `Project`), `inspect.artifacts` (`Manifest`)
- `radoxv/observe`: `observe` (`ClockRef`, `Redactor`, `RedactorRef`)
- Audited `vlib` only: `crypto.rand`, `crypto.subtle`, `math`, `sync`

Forbidden in production: `drift_v`, `log` (`vlib/log`), and all lateral or
higher-layer repositories (`flow`, `wire`, `iot`, `ai`, `app`, `tensor`,
`compute`, `query`, `embedded`, `search`, `energy`, `geometry`, `linalg`,
`observations`, `quantum`, `robotics`, `science`, `simulation`, `syncdata`).

## 3. Security Architecture Principles

1. **No home-made production ciphers:** AEAD, asymmetric signatures, PQC
   algorithms, remote attestation crypto, and FHE/MPC/DP engines are consumed
   through explicit `*ProviderRef` vtables that enforce key state, usage,
   sizes, and mandatory KAT `self_test()`.
2. **One isolation boundary:** `security.capabilities` manages in-process
   object-capability delegation and revocation; `security.sandbox` owns the
   untrusted-code boundary and refuses to fall back to in-process native
   execution when an OS/WASI/VM provider is absent or incapable.
3. **Strict mechanism vs policy separation:** every threshold, allowlist,
   clock, redactor, trust root, retention horizon, and privacy budget is
   explicitly passed by the caller and validated fail-closed.
4. **Honest epistemic disclosure:** non-exhaustive static scans, best-effort
   memory zeroization, external secure-boot anchors, side-channel exclusions,
   and DRIFT release-gate boundaries are exposed both in documentation and as
   typed query predicates.
