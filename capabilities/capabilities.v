// Module capabilities implements the V6 `security.capabilities` surface:
// store-bound opaque CapabilityToken handles, strictly attenuating delegation
// forbidding authority amplification, cascading tree revocation, path-jailed
// FileReadCapability, and default-deny NetworkEgressCapability.
module capabilities

import base.errors
import observe
import security
import sync

// Local stable error codes for module security.capabilities (120600..120699).
pub const err_invalid_config = 120601
pub const err_uninitialized = 120602
pub const err_invalid_input = 120603
pub const err_not_found = 120604
pub const err_revoked = 120605
pub const err_expired = 120606
pub const err_amplification_denied = 120607
pub const err_scope_denied = 120608
pub const err_limit_exceeded = 120609
pub const err_path_escape = 120610
pub const err_egress_denied = 120611
pub const err_store_mismatch = 120612

// Explicit capability rights bitmask constants (0 is rejected fail-closed).
pub const right_read = u32(1) << 0
pub const right_write = u32(1) << 1
pub const right_exec = u32(1) << 2
pub const right_network_egress = u32(1) << 3
pub const right_delegate = u32(1) << 4
pub const right_all_valid = right_read | right_write | right_exec | right_network_egress | right_delegate

// RegistryConfig configures bounded capacity, delegation depth, and clock for CapabilityRegistry.
pub struct RegistryConfig {
pub:
	max_capabilities     int
	max_delegation_depth int
	clock                observe.ClockRef
}

// validate rejects non-positive limits or uninitialized clock fail-closed.
pub fn (c RegistryConfig) validate() ! {
	if c.max_capabilities <= 0 || c.max_delegation_depth <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid capability registry config')
	}
}

// CapabilitySpec declares the scope, tenant, rights bitmask, and expiry of a capability.
pub struct CapabilitySpec {
pub:
	scope           string
	tenant_id       string
	rights          u32
	expires_at_unix i64
}

// validate rejects non-canonical scope, empty tenant, zero/unknown rights bits, or non-positive expiry.
pub fn (s CapabilitySpec) validate() ! {
	if !security.is_canonical_path(s.scope) || s.tenant_id.len == 0 || s.expires_at_unix <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid capability scope, tenant, or expiry')
	}
	if s.rights == 0 || (s.rights & ~right_all_valid) != 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid capability rights bitmask')
	}
}

// CapabilityToken is a 0-heap opaque handle bound to a specific CapabilityRegistry and generation.
pub struct CapabilityToken {
	id         security.CapabilityId
	store_id   u64
	generation u64
}

// is_valid reports whether tok carries non-zero identity, store_id, and generation.
pub fn (tok CapabilityToken) is_valid() bool {
	return tok.id.is_valid() && tok.store_id != 0 && tok.generation != 0
}

// capability_id returns the token's CapabilityId.
pub fn (tok CapabilityToken) capability_id() security.CapabilityId {
	return tok.id
}

struct CapNode {
mut:
	id              security.CapabilityId
	generation      u64
	parent_idx      int
	depth           int
	scope           string
	tenant_id       string
	rights          u32
	expires_at_unix i64
	revoked         bool
}

// CapabilityRegistry owns capability issuance, strictly attenuating delegation, and cascading revocation.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct CapabilityRegistry {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	store_id    u64
	cfg         RegistryConfig
	nodes       []CapNode
	next_seq    u64
	initialized bool
}

// new_registry constructs an empty validated CapabilityRegistry.
pub fn new_registry(cfg RegistryConfig) !CapabilityRegistry {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether r is initialized.
pub fn (r &CapabilityRegistry) is_valid() bool {
	return r.initialized && r.mtx != unsafe { nil }
}

// enforces_os_isolation always returns false; OS/VM isolation lives in security.sandbox.
pub fn (r &CapabilityRegistry) enforces_os_isolation() bool {
	return false
}

// issue_root creates a depth-0 root CapabilityToken for spec.
pub fn (mut r CapabilityRegistry) issue_root(spec CapabilitySpec) !CapabilityToken {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	spec.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// delegate creates an attenuated child CapabilityToken; any authority amplification fails atomically.
pub fn (mut r CapabilityRegistry) delegate(parent CapabilityToken, child_spec CapabilitySpec) !CapabilityToken {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	child_spec.validate()!
	_ = parent
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// revoke marks tok and all transitive descendants revoked, returning the count newly revoked.
pub fn (mut r CapabilityRegistry) revoke(tok CapabilityToken) !int {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	_ = tok
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// check verifies store identity, generation, revocation, expiry, required_right, and target_scope containment.
pub fn (mut r CapabilityRegistry) check(tok CapabilityToken, required_right u32, target_scope string) ! {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	_ = tok
	_ = required_right
	_ = target_scope
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_revoked reports whether tok is revoked in r.
pub fn (mut r CapabilityRegistry) is_revoked(tok CapabilityToken) !bool {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	_ = tok
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all capability nodes and the mutex idempotently under -gc none.
pub fn (mut r CapabilityRegistry) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for i := 0; i < r.nodes.len; i++ {
		if r.nodes[i].scope.len > 0 {
			unsafe { r.nodes[i].scope.free() }
		}
		if r.nodes[i].tenant_id.len > 0 {
			unsafe { r.nodes[i].tenant_id.free() }
		}
	}
	if r.nodes.cap > 0 {
		unsafe { r.nodes.free() }
	}
	r.nodes = []CapNode{}
	if r.mtx != unsafe { nil } {
		r.mtx.destroy()
		unsafe { free(r.mtx) }
		r.mtx = unsafe { nil }
	}
}

// FileReadCapability lexically confines read-only relative paths under a canonical root_prefix
// and re-checks live authority (right_read, scope, expiry, revocation) against its CapabilityRegistry on every use.
// Note: lexical confinement only; kernel openat/symlink confinement belongs in security.sandbox.
// Single owner; call destroy() idempotently under -gc none.
pub struct FileReadCapability {
mut:
	root_prefix string
	tok         CapabilityToken
	initialized bool
}

// open_file_read_capability issues a FileReadCapability only after verifying tok holds right_read on root_prefix in r.
pub fn (mut r CapabilityRegistry) open_file_read_capability(tok CapabilityToken, root_prefix string) !FileReadCapability {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	if !security.is_canonical_path(root_prefix) || !tok.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid file read capability root or token')
	}
	r.check(tok, right_read, root_prefix)!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// token returns the underlying CapabilityToken.
pub fn (c &FileReadCapability) token() CapabilityToken {
	return c.tok
}

// resolve_relative_path validates rel_path lexically against escape AND re-checks live authority in r (revocation/expiry/scope).
pub fn (c &FileReadCapability) resolve_relative_path(mut r CapabilityRegistry, rel_path string) !string {
	if !c.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized file read capability')
	}
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	_ = rel_path
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases root_prefix idempotently under -gc none.
pub fn (mut c FileReadCapability) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	if c.root_prefix.len > 0 {
		unsafe { c.root_prefix.free() }
	}
	c.root_prefix = ''
	c.tok = CapabilityToken{}
}

// EgressRule specifies one explicitly permitted network destination (exact scheme, host, port).
pub struct EgressRule {
pub:
	scheme string
	host   string
	port   u16
}

// validate rejects empty/unsafe scheme or host or port == 0 fail-closed.
pub fn (r EgressRule) validate() ! {
	if r.scheme == '' || r.host == '' || r.port == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid egress rule')
	}
	for i := 0; i < r.scheme.len; i++ {
		b := r.scheme[i]
		if !((b >= `a` && b <= `z`) || (b >= `0` && b <= `9`) || b == `+` || b == `-` || b == `.`) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid egress scheme')
		}
	}
	for i := 0; i < r.host.len; i++ {
		b := r.host[i]
		if b <= 0x20 || b >= 0x7f || b == `/` || b == `\\` || b == `*` {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid egress host')
		}
	}
}

// NetworkEgressCapability restricts outbound destinations to an explicit default-deny allowlist
// and re-checks live authority (right_network_egress, scope, expiry, revocation) against CapabilityRegistry on every use.
// Single owner; call destroy() idempotently under -gc none.
pub struct NetworkEgressCapability {
mut:
	scope       string
	rules       []EgressRule
	tok         CapabilityToken
	initialized bool
}

// open_network_egress_capability issues a NetworkEgressCapability only after verifying tok holds right_network_egress on scope in r.
pub fn (mut r CapabilityRegistry) open_network_egress_capability(tok CapabilityToken, scope string, rules []EgressRule) !NetworkEgressCapability {
	if !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized capability registry')
	}
	if !security.is_canonical_path(scope) || !tok.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid network egress scope or token')
	}
	for rule in rules {
		rule.validate()!
	}
	r.check(tok, right_network_egress, scope)!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// token returns the underlying CapabilityToken.
pub fn (c &NetworkEgressCapability) token() CapabilityToken {
	return c.tok
}

// authorize_destination re-checks live authority in r and matches (scheme, host, port) against the allowlist.
pub fn (c &NetworkEgressCapability) authorize_destination(mut r CapabilityRegistry, scheme string, host string, port u16) ! {
	if !c.initialized || !r.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized network egress capability or registry')
	}
	_ = scheme
	_ = host
	_ = port
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned scope and rules idempotently under -gc none.
pub fn (mut c NetworkEgressCapability) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	if c.scope.len > 0 {
		unsafe { c.scope.free() }
	}
	c.scope = ''
	for i := 0; i < c.rules.len; i++ {
		if c.rules[i].scheme.len > 0 {
			unsafe { c.rules[i].scheme.free() }
		}
		if c.rules[i].host.len > 0 {
			unsafe { c.rules[i].host.free() }
		}
	}
	if c.rules.cap > 0 {
		unsafe { c.rules.free() }
	}
	c.rules = []EgressRule{}
	c.tok = CapabilityToken{}
}
