# Module `security.pqc`

- **V6 Surface:** `crypto.pqc` (P1)
- **Import:** `import security.pqc`
- **Layer:** 2
- **Allowed runtime imports:** `security.primitives`, `base.errors`, `inspect`, `memory`
- **Error code range:** `120200..120299`

## Responsibility

Enforces exact NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and FIPS 205
(`SLH-DSA`) parameter sizes, bounded internal public-key container encoding/parsing
with algorithm allowlists, anti-downgrade standardized hybrid suite negotiation,
provider capability discovery, and audited external `KemProviderRef` /
`PqcSignatureProviderRef` adapters with KAT self-test hooks.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `120201` | `invalid_input` | Invalid `HybridPolicy`, provider config, or empty allowlist |
| `err_uninitialized` | `120202` | `invalid_input` | Uninitialized provider or `ParsedKeyContainer` |
| `err_invalid_input` | `120203` | `invalid_input` | Invalid input arguments or empty key bytes |
| `err_unsupported_algorithm` | `120204` | `unsupported` | Algorithm `.unset` or excluded from allowlist |
| `err_size_mismatch` | `120205` | `invalid_input` | Public key, ciphertext, shared secret, or signature does not match exact FIPS byte length |
| `err_downgrade_rejected` | `120206` | `conflict` | Peer offered classical-only or below `min_nist_level` under `.forbid_classical_fallback` |
| `err_provider_unavailable` | `120207` | `unavailable` | External PQC provider nil or lacks callback |
| `err_verify_failed` | `120208` | `corrupt` | PQC signature verification returned false or error |
| `err_kat_failed` | `120209` | `corrupt` | Provider KAT self-test failed |
| `err_buffer_too_small` | `120210` | `invalid_input` | Caller `dst` buffer too small (left untouched) |
| `err_container_corrupt` | `120211` | `corrupt` | Malformed key container magic, version, or length |

## Public Types & Functions

- Enums: `PqcAlgorithm`, `HybridPurpose`, `HybridSuite`, `DowngradePolicy`.
- `PqcParams`, `params_for(alg) !PqcParams`, `pqc_to_algorithm_id(alg)`, `suite_purpose(s)`, `suite_nist_level(s)`.
- `ParsedKeyContainer`, `encode_key_container_into(alg, key_bytes, mut dst) !int`, `parse_key_container(data, allowed, max_bytes) !ParsedKeyContainer`.
- `ProviderCapabilities` (`supports(alg)`, `is_certified_by_library() bool` == `false`).
- `KemEncapOutput`, `open_kem_provider(KemProviderRef) !KemProvider` (`encapsulate`, `decapsulate_into` taking `&primitives.Key`).
- `open_pqc_signature_provider(PqcSignatureProviderRef) !PqcSignatureProvider` (`sign_into` taking `&primitives.Key`, `verify() !`).
- `HybridPolicy`, `NegotiatedSuite` (`validate() !`, `select_suite(peer_suites, peer_offers_classical_only) !NegotiatedSuite`).

## Invariants & Boundaries

- Zero custom lattice or hash-based PQC implementations in this repository; actual cryptographic math comes from audited providers (e.g. liboqs/OpenSSL 3.5+ via adapter).
- `ProviderCapabilities.is_certified_by_library()` always returns `false`; external FIPS validation must be verified independently.
- `sign_into` and `verify` require the same exact FIPS signature length. A
  signing callback that reports any other length returns `120205` and leaves
  the entire caller buffer unchanged. A callback error is mapped to `120207`.

## Internal public-key storage: PQCK v1

The frozen `PQCK` v1 container stores public keys at rest inside the library's
consumers. It is not a wire protocol, an authenticated container, a private-key
format, or an ASN.1/DER codec (including SPKI).

| Byte offset | Field |
| --- | --- |
| 0–3 | ASCII `PQCK` |
| 4–5 | Version `1` (`u16`, big-endian) |
| 6–7 | Stable algorithm code (`u16`, big-endian) |
| 8–11 | Public-key byte length (`u32`, big-endian) |
| 12 onward | Raw public-key bytes; exactly the declared FIPS size, with no trailing bytes |

Codes `1–3` are ML-KEM-512/768/1024; `4–6` are ML-DSA-44/65/87; `7–10` are
SLH-DSA-SHA2-128s/128f/192s/256s, in that order. The parser rejects unknown
versions or codes, requires an explicit algorithm allowlist and byte budget,
and does not establish the authenticity of the key.
