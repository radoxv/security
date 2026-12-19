# Module `security.identity`

- **V6 Surface:** `identity` (P1)
- **Import:** `import security.identity`
- **Layer:** 2
- **Allowed runtime imports:** `security`, `security.primitives`, `base.errors`, `codec.json`, `observe`, `sync`
- **Error code range:** `120500..120599`

## Responsibility

Provides issuer-namespaced `Identity` mapping, typed OIDC/JWT `Claims`,
fail-closed `TokenVerifier` (RFC 7515/7519 HS256 and audited external
`SignatureProviderRef`, strictly rejecting `alg=none`, algorithm confusion,
invalid base64url, expired/not-yet-valid tokens, and nonce mismatches), and a
bounded revocable `SessionStore`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120501` | `invalid_input` | Empty allowlists, skew `< 0` or `> 300s`, invalid limits/clock |
| `err_uninitialized` | `120502` | `invalid_input` | Uninitialized `TokenVerifier`, `SessionStore`, `Claims`, or `Identity` |
| `err_invalid_token` | `120503` | `invalid_input` | Malformed JWT segments, base64url, JSON, or missing required claims |
| `err_alg_rejected` | `120504` | `invalid_input` | `alg=none` or algorithm not present in `VerifierConfig.allowed_algs` |
| `err_signature_invalid` | `120505` | `corrupt` | Cryptographic signature mismatch |
| `err_issuer_mismatch` | `120506` | `invalid_input` | `iss` not in `allowed_issuers` |
| `err_audience_mismatch` | `120507` | `invalid_input` | `aud` does not equal `expected_audience` |
| `err_token_expired` | `120508` | `timeout` | Exclusive expiry violated (`now >= exp + max_clock_skew_sec`, overflow-checked) |
| `err_token_not_yet_valid` | `120509` | `invalid_input` | Inclusive not-before violated (`now + max_clock_skew_sec < nbf`, overflow-checked) |
| `err_nonce_mismatch` | `120510` | `conflict` | Missing or mismatched `nonce` |
| `err_session_revoked` | `120511` | `closed` | Session explicitly revoked |
| `err_session_not_found` | `120512` | `not_found` | Unknown session ID |
| `err_limit_exceeded` | `120513` | `limit_exceeded` | Token byte bound or session/revocation ceiling exceeded |

## Public Types & Functions

- Enums: `TokenAlg { unset, hs256, external_ed25519, external_es256, external_ml_dsa_65 }`, `SessionStatus { unset, active, expired, revoked }`.
- `TokenHeader` (`peek_header`, `destroy`), `TrustedIssuerKey` (binds `(issuer, key_id, alg)`), `ClaimsInput`, `Claims`, `Identity` (`to_principal() !security.Principal`, `destroy()`).
- `VerifierConfig`, `TokenVerifier`: `new_token_verifier`, `sign_hs256_token`, `verify_hs256` (issuer-bound), `verify_with_provider` (self-tested `primitives.SignatureProvider`), `destroy`.
- `SessionStoreConfig` (requires `primitives.EntropySource` for 128-bit CSPRNG IDs), `SessionStore`: `new_session_store`, `create`, `status`, `require_active() !Identity` (fail-closed), `revoke`, `destroy`.

## Invariants & Boundaries

- Header parsing rejects duplicate JSON keys (`codec.json.DuplicateKeyPolicy.reject`) and rejects `alg=none` or unexpected algorithms before inspecting keys or claims.
- MAC and session-entropy scratch buffers use `primitives.zeroize_bytes` before
  release; the wipe never exceeds the supplied slice length.
- Network OIDC discovery/JWKS fetching is out of scope of Layer-2 `security.identity`; callers supply verified keys or audited `SignatureProviderRef` instances.
