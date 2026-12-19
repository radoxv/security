# Module `security.primitives`

- **V6 Surface:** `crypto` (P1)
- **Import:** `import security.primitives`
- **Layer:** 1
- **Allowed runtime imports:** `base.errors`, `crypto.rand`, `crypto.subtle`, `inspect`, `memory`, `sync`
- **Error code range:** `120100..120199`

## Responsibility

Provides high-level cryptographic primitive boundaries, explicit algorithm
allowlists, zero-leak FIPS 180-4 SHA-256/384/512, RFC 4231 HMAC-SHA-256,
RFC 5869 HKDF-SHA-256, constant-time byte comparison (`crypto.subtle`),
fail-closed OS CSPRNG entropy (`crypto.rand`), bounded per-key `NonceGuard`,
zeroized `Key` lifecycle, and audited external `AeadProviderRef` /
`SignatureProviderRef` vtable adapters with mandatory KAT `self_test()`.
Named `primitives` (never `crypto/`) to avoid shadowing `vlib/crypto`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120101` | `invalid_input` | Invalid `NoncePolicy`, `KeyConfig`, or provider config |
| `err_uninitialized` | `120102` | `invalid_input` | Uninitialized `Key`, `NonceGuard`, `EntropySource`, or provider |
| `err_invalid_input` | `120103` | `invalid_input` | Invalid key length, nonce length, empty input, or invalid HKDF output len |
| `err_unsupported_algorithm` | `120104` | `unsupported` | Algorithm not supported for requested operation |
| `err_algorithm_forbidden` | `120105` | `invalid_input` | Broken/legacy algorithm rejected by `AlgorithmPolicyMode` |
| `err_buffer_too_small` | `120106` | `invalid_input` | Caller `dst` too small (left untouched) |
| `err_entropy_unavailable` | `120107` | `unavailable` | OS CSPRNG or entropy callback failed |
| `err_nonce_exhausted` | `120108` | `limit_exceeded` | `NonceGuard` reached `max_messages` ceiling |
| `err_key_state` | `120109` | `conflict` | Key state forbids operation (e.g. sealing with retired/destroyed key) |
| `err_key_usage_mismatch` | `120110` | `invalid_input` | Key usage does not match operation |
| `err_provider_unavailable` | `120111` | `unavailable` | Provider vtable nil or missing required callback |
| `err_auth_failed` | `120112` | `corrupt` | AEAD tag or signature verification failed |
| `err_kat_failed` | `120113` | `corrupt` | Known-answer self-test failed |
| `err_limit_exceeded` | `120114` | `limit_exceeded` | Payload or output exceeds explicit ceiling |

## Public Types & Functions

- Enums: `AlgorithmId`, `AlgorithmPolicyMode`, `KeyUsage`, `KeyState`, `NonceMode`.
- Digests/MAC/KDF: `sha256`, `sha384_into`, `sha512_into`, `hmac_sha256_into`, `hkdf_sha256_extract_into`, `hkdf_sha256_expand_into`, `hkdf_sha256_into`, `constant_time_equal`, `run_builtin_kat`.
- Entropy: `EntropySource`, `system_entropy()`, `custom_entropy(fill_fn, user_data) !`, `fill_into(mut dst []u8) !`.
- Nonce lifecycle: `NoncePolicy`, `NonceGuardConfig` (key-bound, optional `PersistCounterFn`, u64 non-wraparound check), `NonceGuard` (`new_nonce_guard`, `key_id`, `next_nonce_into`, `needs_rekey`, `issued_count`, `destroy`).
- Key lifecycle: `KeyConfig` (strict algorithm-to-usage binding), `Key` (`new_key`, `key_id`, `algorithm`, `usage`, `state`, `material_len`, `with_key_for_usage`, `mark_rotate_pending`, `retire`, `destroy`). Raw key bytes are never exposed publicly.
- Audited provider boundaries (mandatory KAT self-test gate): `open_aead_provider(AeadProviderRef) !AeadProvider` (`seal_into`, `seal_with_guard_into`, `open_into`), `open_signature_provider(SignatureProviderRef) !SignatureProvider` (`sign_into`, `verify() !`). All provider outputs are staged privately and zeroized on failure so `dst` is never partially written.
- Epistemic predicates: `is_fips_validated_module() bool` (`false`), `has_builtin_production_aead() bool` (`false`).

## Invariants & Boundaries

- **No home-made production AEAD or public-key ciphers:** `AeadProviderRef` and `SignatureProviderRef` delegate to audited external providers while enforcing key state, usage, algorithm matching, nonce length, authenticate-before-plaintext, and KAT `self_test()`.
- The generic signature provider enforces exact SLH-DSA sizes for the four
  declared SHA2 parameter sets, using the same table as `security.pqc`.
- `zeroize_bytes(mut dst)` wipes exactly `dst.len` bytes, including for borrowed
  slices. `Key.destroy()` wipes the full capacity of its exclusively owned key
  allocation on a best-effort basis before freeing.
