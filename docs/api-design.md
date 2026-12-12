# API Design Standard — `radoxv/security`

`radoxv/security` adheres strictly to **V6 Design Standard 0.2**:

## 1. Core Conventions

- **Native first:** uses V `[]T`, `string`, `?T`, `!T`, `IError`, and lower-layer
  V6 types (`base.errors`, `base.clock`, `base.context as bctx`,
  `base.resources`, `memory`, `kernels.stats`, `codec`, `storage.journal`,
  `inspect`, `observe`) without introducing wrapper frameworks.
- **Canonical naming:** English `snake_case` functions/fields, `PascalCase`
  types, `new_<type>` / `open_<kind>` constructors, `destroy()` for idempotent
  `-gc none` teardown, `validate() !` on every `*Config`, `*Limits`, `*Policy`,
  `*Spec`, and `*Options` struct, `is_valid() bool` for diagnostic-free checks.
- **No `pub: valid` / `pub: initialized` input fields:** validity is always
  verified through `validate() !` or `is_valid() bool`, never trusted from a
  caller-set boolean field.
- **Fail-closed enums:** every policy, mode, kind, verdict, and status enum
  places `.unset` first (`0`) so zero-initialized structs fail closed. Only
  explicit bitmasks (`capabilities.right_*`) omit `.unset` and reject `0`.
- **`*_into` convention:** caller-supplied output buffers use canonical parameter
  name `mut dst []u8` in `(inputs..., mut dst, policy/limits...)` order and
  verify `dst.len` before writing a single byte (error atomicity).
- **Context alias:** `import base.context as bctx`; blocking or cancellable
  operations take `mut ctx bctx.Context` as the first parameter after receiver.
  Pure cryptographic/policy functions do not take a context.
- **Callback vtables (`*Ref`):** provider vtables place `self voidptr` first;
  user-supplied callbacks (such as `SecretBytes.expose`) place `user_data voidptr`
  last.
- **Disjoint error code block (`120000..124999`):** every module owns an
  exclusive 100-code sub-block (`120000..121499` allocated for `0.1.0`),
  constructed via `base.errors.new_literal(code, category, '...')`. Control flow
  inspects numeric codes or `base.errors.category_of(err)`, never message text.

## 2. Public API Review Checklist

- [ ] Every `pub struct`, `pub enum`, `pub type`, and `pub fn` has a concise docstring.
- [ ] Every `*Config`, `*Limits`, `*Policy`, and `*Spec` exposes `validate() !` and rejects zero values / `.unset`.
- [ ] No input struct exposes `pub: valid` or `pub: initialized` bool fields.
- [ ] All `*_into` APIs use `mut dst []u8` and preserve `dst` untouched on error.
- [ ] Ownership, borrowing, invalidation, zeroization scope, and concurrency are documented.
- [ ] No top-level submodule shadows `vlib` (`crypto`, `log`, `io`, etc.).
- [ ] No home-made production AEAD/asymmetric/PQC/FHE cipher; audited `*ProviderRef` boundaries require KAT `self_test()`.
- [ ] Non-universal guarantees expose honest epistemic predicates and explicit `Unknown*` records.
- [ ] Behavioural changes are captured in `.drift/contracts/security-*.toml` and approved by the owner.
