# Module `security.sandbox`

- **V6 Surfaces:** `sandbox` (P1) and `security.isolation` (P1) — single unified isolation boundary per V6 registry
- **Import:** `import security.sandbox`
- **Layer:** 2
- **Allowed runtime imports:** `security`, `security.capabilities`, `base.context`, `base.errors`, `base.resources`, `inspect`, `observe`, `sync`
- **Error code range:** `120800..120899`

## Responsibility

Owns the single isolation boundary for executing untrusted plugins or external
workloads: explicit finite `SandboxLimits` (`base.resources.Limit`), least-privilege
`MountRule`s, default-deny `EgressPolicy`, allowlisted `HostCallPolicy`,
validated `PluginManifest`, fail-closed `IsolationProviderRef` (OS process
cgroups / Windows Job Objects / WASI / microVM), and honest `ExitReport`
distinguishing normal exit, failure, timeout, OOM, fuel exhaustion,
cancellation, and provider fault.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120801` | `invalid_input` | Invalid `SandboxLimits`, `MountRule`, `EgressPolicy`, `HostCallPolicy`, or `SandboxConfig` |
| `err_uninitialized` | `120802` | `invalid_input` | Uninitialized `Sandbox` or `bctx.Context` |
| `err_invalid_manifest` | `120803` | `invalid_input` | Invalid `PluginManifest` (empty name, ABI 0, invalid digest, invalid mount) |
| `err_provider_unavailable` | `120804` | `unavailable` | Nil or uninitialized `IsolationProviderRef` (never falls back to native) |
| `err_provider_incapable` | `120805` | `unsupported` | Provider backend mismatch, unsupported limits, or lacks required OS isolation |
| `err_limit_exceeded` | `120806` | `limit_exceeded` | Input or provider output exceeds `max_output_bytes` ceiling |
| `err_hostcall_denied` | `120807` | `conflict` | Manifest requests hostcall not in `HostCallPolicy` allowlist |
| `err_mount_denied` | `120808` | `conflict` | Manifest requests unpermitted mount or escalates `.read_only` to `.read_write` |
| `err_egress_denied` | `120809` | `conflict` | Manifest requests network under `EgressMode.deny_all` |
| `err_canceled` | `120810` | `canceled` | `bctx.Context` canceled before or during execution |
| `err_timeout` | `120811` | `timeout` | `bctx.Context` deadline exceeded |

## Public Types & Functions

- Enums (`.unset` first): `IsolationBackendKind`, `MountMode`, `EgressMode`, `EnforcementMode { unset, os_enforced_required, test_mock_only }`, `ExitOutcome`.
- `SandboxLimits`, `MountRule`, `EgressPolicy`, `HostCallPolicy`, `PluginManifest`, `SandboxConfig`, `EffectiveSandboxPolicy` (hands effective limits, mounts, full egress allowlist, hostcalls, artifact digest, and deadline directly to the provider).
- `IsolationProviderRef` (`supports_policy_fn`, `run_fn` receiving `mut ctx bctx.Context` and `EffectiveSandboxPolicy`), `ExitReport` (`destroy()`).
- `Sandbox`: `new_sandbox(cfg, provider) !Sandbox`, `run(mut ctx bctx.Context, manifest, artifact_bytes, input) !ExitReport`, `run_reported(mut ctx bctx.Context, manifest, artifact_bytes, input) !ExitReport`, `destroy()`. Both run methods verify the artifact digest before invoking the provider.

## Invariants & Boundaries

- **Fail closed, zero native fallback:** missing or incapable providers always return `err_provider_unavailable` or `err_provider_incapable`.
- If the provider returns successfully with valid output bounds and the context
  is then canceled or expired, `run_reported` returns `.canceled` or
  `.killed_timeout` with the provider's exit code, output, and resource usage.
  `run` still returns `err_canceled` or `err_timeout`. An already-done context
  or a provider error still yields an error from either method. Destroy any
  successful report under `-gc none`, including interrupted reports.
- `ExitReport` explicitly records `enforced_by_os` and `tcb_boundary` so callers never mistake a test/mock provider for kernel-enforced isolation.
