// Module secrets implements the V6 `secrets` surface: non-logging SecretBytes
// with scoped expose() and best-effort memory.zeroize_bytes, tenant-scoped
// versioned SecretStore with rotation/rollback and VaultProviderRef, and
// SecretRedactor wrapping observe.Redactor.
module secrets

import base.clock
import base.errors
import memory
import observe
import security
import sync

// Local stable error codes for module security.secrets (120400..120499).
pub const err_invalid_config = 120401
pub const err_uninitialized = 120402
pub const err_invalid_input = 120403
pub const err_not_found = 120404
pub const err_access_denied = 120405
pub const err_limit_exceeded = 120406
pub const err_conflict = 120407
pub const err_version_not_found = 120408
pub const err_rollback_forbidden = 120409
pub const err_closed = 120410
pub const err_provider_failed = 120411

// RollbackPolicy controls whether SecretStore permits rolling back to a previous version.
pub enum RollbackPolicy {
	unset
	allow_previous_version
	forbid_rollback
}

// SecretExposeFn receives a non-owning borrowed slice of secret bytes during SecretBytes.expose().
pub type SecretExposeFn = fn (raw []u8, user_data voidptr) !

// SecretBytes wraps sensitive bytes privately; str() always returns '[SECRET REDACTED]'.
// Single owner; call destroy() under -gc none to zeroize best-effort and free.
pub struct SecretBytes {
mut:
	data        []u8
	initialized bool
}

fn clone_bytes_noslices(src []u8) []u8 {
	mut out := []u8{len: src.len, cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn is_safe_secret_name(name string) bool {
	if name == '' || name.len > 256 {
		return false
	}
	for i := 0; i < name.len; i++ {
		if name[i] < 0x20 {
			return false
		}
	}
	return true
}

// new_secret_bytes constructs a SecretBytes by cloning raw after enforcing 0 < raw.len <= max_bytes.
pub fn new_secret_bytes(raw []u8, max_bytes int) !SecretBytes {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be positive')
	}
	if raw.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'secret cannot be empty')
	}
	if raw.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'secret exceeds max_bytes')
	}
	return SecretBytes{
		data:        clone_bytes_noslices(raw)
		initialized: true
	}
}

// is_valid reports whether s holds initialized secret bytes.
pub fn (s &SecretBytes) is_valid() bool {
	return s.initialized
}

// len returns the secret byte length (0 if uninitialized/destroyed).
pub fn (s &SecretBytes) len() int {
	return if s.initialized { s.data.len } else { 0 }
}

// str always returns a constant redaction placeholder so secrets are never logged accidentally.
pub fn (s SecretBytes) str() string {
	return '[SECRET REDACTED]'
}

// expose grants scoped read-only access to the secret bytes via cb(raw, user_data).
pub fn (s &SecretBytes) expose(cb SecretExposeFn, user_data voidptr) ! {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret')
	}
	if cb == unsafe { nil } {
		return errors.new_literal(err_invalid_input, .invalid_input, 'nil expose callback')
	}
	cb(s.data, user_data)!
}

// destroy overwrites secret bytes with memory.zeroize_bytes (best-effort) and frees storage idempotently.
pub fn (mut s SecretBytes) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	if s.data.len > 0 {
		memory.zeroize_bytes(mut s.data)
	}
	if s.data.cap > 0 {
		unsafe { s.data.free() }
	}
	s.data = []u8{}
}

// VaultFetchFn retrieves a tenant-scoped secret version (0 = active) into dst, returning (version, written_len).
pub type VaultFetchFn = fn (self voidptr, tenant_id string, name string, version u64, mut dst []u8) !(u64, int)

// VaultStoreFn atomically stores a new version for (tenant_id, name), verifying expected_active_version (0 for create).
pub type VaultStoreFn = fn (self voidptr, tenant_id string, name string, expected_active_version u64, new_version u64, value []u8) !

// VaultActivateFn switches the active version of (tenant_id, name) to target_version atomically.
pub type VaultActivateFn = fn (self voidptr, tenant_id string, name string, target_version u64) !

// VaultDeleteFn permanently deletes and revokes all versions of (tenant_id, name).
pub type VaultDeleteFn = fn (self voidptr, tenant_id string, name string) !

// VaultProviderRef is a borrowed vtable handle to a tenant-bound external OS keyring or KMS adapter.
pub struct VaultProviderRef {
pub:
	self        voidptr
	name        string
	fetch_fn    VaultFetchFn    = unsafe { nil }
	store_fn    VaultStoreFn    = unsafe { nil }
	activate_fn VaultActivateFn = unsafe { nil }
	delete_fn   VaultDeleteFn   = unsafe { nil }
}

// validate verifies non-empty provider name and all four non-nil callbacks.
pub fn (p VaultProviderRef) validate() ! {
	if p.name == '' || p.fetch_fn == unsafe { nil } || p.store_fn == unsafe { nil }
		|| p.activate_fn == unsafe { nil } || p.delete_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete vault provider')
	}
}

// SecretStoreConfig configures bounds, rollback policy, tenant ACL, clock, and redactor.
pub struct SecretStoreConfig {
pub:
	max_secrets             int
	max_versions_per_secret int
	max_secret_bytes        int
	rollback_policy         RollbackPolicy
	allowed_tenant          string
	clock                   observe.ClockRef
	redactor                observe.RedactorRef
}

// validate rejects .unset policies, non-positive bounds, empty allowed_tenant, or invalid refs.
pub fn (c SecretStoreConfig) validate() ! {
	if c.rollback_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'rollback_policy must not be unset')
	}
	if c.max_secrets <= 0 || c.max_versions_per_secret <= 0 || c.max_secret_bytes <= 0
		|| c.allowed_tenant == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid secret store bounds or tenant')
	}
	if !c.clock.is_valid() || !c.redactor.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid secret store clock or redactor')
	}
}

// SecretMeta is an owned non-sensitive metadata snapshot cloned under the store lock.
// Single owner; call destroy() idempotently under -gc none.
pub struct SecretMeta {
pub:
	name           string
	active_version u64
	version_count  int
	updated_at     clock.Timestamp
mut:
	owned bool
}

// destroy releases the owned name string idempotently under -gc none.
pub fn (mut m SecretMeta) destroy() {
	if !m.owned {
		return
	}
	m.owned = false
	if m.name.len > 0 {
		unsafe { m.name.free() }
	}
	m = SecretMeta{}
}

struct SecretVersion {
mut:
	version u64
	bytes   []u8
}

struct SecretEntry {
mut:
	name           string
	active_version u64
	next_version   u64
	updated_at     clock.Timestamp
	versions       []SecretVersion
}

// SecretStore is a bounded, tenant-scoped, versioned secret store with rotation and rollback.
// External-provider stores never serve stale cached bytes when provider calls fail.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct SecretStore {
mut:
	mtx                     &sync.Mutex = unsafe { nil }
	max_secrets             int
	max_versions_per_secret int
	max_secret_bytes        int
	rollback_policy         RollbackPolicy
	allowed_tenant          string
	clk                     observe.ClockRef
	redactor                observe.RedactorRef
	provider                VaultProviderRef
	has_prov                bool
	entries                 []SecretEntry
	initialized             bool
	closed                  bool
}

// new_secret_store constructs an in-memory SecretStore.
pub fn new_secret_store(cfg SecretStoreConfig) !SecretStore {
	cfg.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	mut entries := []SecretEntry{cap: cfg.max_secrets}
	unsafe { entries.flags.set(.noslices) }
	return SecretStore{
		mtx:                     mtx
		max_secrets:             cfg.max_secrets
		max_versions_per_secret: cfg.max_versions_per_secret
		max_secret_bytes:        cfg.max_secret_bytes
		rollback_policy:         cfg.rollback_policy
		allowed_tenant:          clone_str(cfg.allowed_tenant)
		clk:                     cfg.clock
		redactor:                cfg.redactor
		has_prov:                false
		entries:                 entries
		initialized:             true
		closed:                  false
	}
}

// new_secret_store_with_provider constructs a SecretStore delegating authoritative reads/writes to provider.
pub fn new_secret_store_with_provider(cfg SecretStoreConfig, provider VaultProviderRef) !SecretStore {
	cfg.validate()!
	provider.validate()!
	mut mtx := &sync.Mutex{}
	mtx.init()
	mut entries := []SecretEntry{cap: cfg.max_secrets}
	unsafe { entries.flags.set(.noslices) }
	return SecretStore{
		mtx:                     mtx
		max_secrets:             cfg.max_secrets
		max_versions_per_secret: cfg.max_versions_per_secret
		max_secret_bytes:        cfg.max_secret_bytes
		rollback_policy:         cfg.rollback_policy
		allowed_tenant:          clone_str(cfg.allowed_tenant)
		clk:                     cfg.clock
		redactor:                cfg.redactor
		provider:                provider
		has_prov:                true
		entries:                 entries
		initialized:             true
		closed:                  false
	}
}

// is_valid reports whether s is initialized and not closed.
pub fn (s &SecretStore) is_valid() bool {
	return s.initialized && !s.closed && s.mtx != unsafe { nil }
}

fn (s &SecretStore) check_actor_and_name(actor security.Principal, name string) ! {
	actor.validate()!
	if actor.tenant_id != s.allowed_tenant {
		return errors.new_literal(err_access_denied, .conflict, 'principal tenant does not match allowed_tenant')
	}
	if !is_safe_secret_name(name) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid secret name')
	}
}

fn (s &SecretStore) find_entry_index(name string) int {
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].name == name {
			return i
		}
	}
	return -1
}

fn (s &SecretStore) now_ts() clock.Timestamp {
	ts := s.clk.now_wall() or {
		errors.destroy_error(err)
		return clock.Timestamp{}
	}
	return ts
}

// put inserts a new named secret (version 1); fails with err_conflict if name already exists.
pub fn (mut s SecretStore) put(actor security.Principal, name string, value []u8) !u64 {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	if value.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'secret value cannot be empty')
	}
	if value.len > s.max_secret_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'secret value exceeds max_secret_bytes')
	}
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	if s.find_entry_index(name) >= 0 {
		return errors.new_literal(err_conflict, .conflict, 'secret already exists')
	}
	if s.entries.len >= s.max_secrets {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_secrets exceeded')
	}
	if s.has_prov {
		s.provider.store_fn(s.provider.self, s.allowed_tenant, name, 0, 1, value) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider store failed')
		}
	}
	mut versions := []SecretVersion{cap: s.max_versions_per_secret}
	unsafe { versions.flags.set(.noslices) }
	versions << SecretVersion{
		version: u64(1)
		bytes:   clone_bytes_noslices(value)
	}
	s.entries << SecretEntry{
		name:           clone_str(name)
		active_version: u64(1)
		next_version:   u64(1)
		updated_at:     s.now_ts()
		versions:       versions
	}
	return u64(1)
}

// get returns a single-owner SecretBytes copy of the active version for authorized actor.
pub fn (mut s SecretStore) get(actor security.Principal, name string) !SecretBytes {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	if s.has_prov {
		mut buf := []u8{len: s.max_secret_bytes, cap: s.max_secret_bytes}
		unsafe { buf.flags.set(.noslices) }
		defer {
			if buf.len > 0 {
				memory.zeroize_bytes(mut buf)
			}
			if buf.cap > 0 {
				unsafe { buf.free() }
			}
		}
		_, written := s.provider.fetch_fn(s.provider.self, s.allowed_tenant, name, 0, mut
			buf) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider fetch failed')
		}
		if written <= 0 || written > s.max_secret_bytes {
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider returned invalid length')
		}
		return new_secret_bytes(buf[..written], s.max_secret_bytes)
	}
	idx := s.find_entry_index(name)
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'secret not found')
	}
	active_ver := s.entries[idx].active_version
	for j := 0; j < s.entries[idx].versions.len; j++ {
		if s.entries[idx].versions[j].version == active_ver {
			return new_secret_bytes(s.entries[idx].versions[j].bytes, s.max_secret_bytes)
		}
	}
	return errors.new_literal(err_version_not_found, .not_found, 'active secret version not found')
}

// rotate stores a new version for an existing secret and updates active_version.
pub fn (mut s SecretStore) rotate(actor security.Principal, name string, new_value []u8) !u64 {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	if new_value.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'secret value cannot be empty')
	}
	if new_value.len > s.max_secret_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'secret value exceeds max_secret_bytes')
	}
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_entry_index(name)
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'secret not found')
	}
	new_ver := s.entries[idx].next_version + 1
	if s.has_prov {
		s.provider.store_fn(s.provider.self, s.allowed_tenant, name, s.entries[idx].active_version,
			new_ver, new_value) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider rotate failed')
		}
	}
	if s.entries[idx].versions.len >= s.max_versions_per_secret {
		if s.entries[idx].versions[0].bytes.len > 0 {
			memory.zeroize_bytes(mut s.entries[idx].versions[0].bytes)
		}
		if s.entries[idx].versions[0].bytes.cap > 0 {
			unsafe { s.entries[idx].versions[0].bytes.free() }
		}
		for j := 1; j < s.entries[idx].versions.len; j++ {
			s.entries[idx].versions[j - 1] = s.entries[idx].versions[j]
		}
		s.entries[idx].versions.trim(s.entries[idx].versions.len - 1)
	}
	s.entries[idx].versions << SecretVersion{
		version: new_ver
		bytes:   clone_bytes_noslices(new_value)
	}
	s.entries[idx].next_version = new_ver
	s.entries[idx].active_version = new_ver
	s.entries[idx].updated_at = s.now_ts()
	return new_ver
}

// rollback restores active_version to a retained target_version if RollbackPolicy permits.
pub fn (mut s SecretStore) rollback(actor security.Principal, name string, target_version u64) !u64 {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	if target_version == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'target_version must be positive')
	}
	if s.rollback_policy == .forbid_rollback {
		return errors.new_literal(err_rollback_forbidden, .conflict, 'rollback forbidden by policy')
	}
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_entry_index(name)
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'secret not found')
	}
	mut found := false
	for j := 0; j < s.entries[idx].versions.len; j++ {
		if s.entries[idx].versions[j].version == target_version {
			found = true
			break
		}
	}
	if !found {
		return errors.new_literal(err_version_not_found, .not_found, 'target version not found')
	}
	if s.has_prov {
		s.provider.activate_fn(s.provider.self, s.allowed_tenant, name, target_version) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider activate failed')
		}
	}
	s.entries[idx].active_version = target_version
	s.entries[idx].updated_at = s.now_ts()
	return target_version
}

// revoke_all_versions zeroizes and removes every version of name from the store.
pub fn (mut s SecretStore) revoke_all_versions(actor security.Principal, name string) ! {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_entry_index(name)
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'secret not found')
	}
	if s.has_prov {
		s.provider.delete_fn(s.provider.self, s.allowed_tenant, name) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'vault provider delete failed')
		}
	}
	if s.entries[idx].name.len > 0 {
		unsafe { s.entries[idx].name.free() }
	}
	for j := 0; j < s.entries[idx].versions.len; j++ {
		if s.entries[idx].versions[j].bytes.len > 0 {
			memory.zeroize_bytes(mut s.entries[idx].versions[j].bytes)
		}
		if s.entries[idx].versions[j].bytes.cap > 0 {
			unsafe { s.entries[idx].versions[j].bytes.free() }
		}
	}
	if s.entries[idx].versions.cap > 0 {
		unsafe { s.entries[idx].versions.free() }
	}
	for i := idx + 1; i < s.entries.len; i++ {
		s.entries[i - 1] = s.entries[i]
	}
	s.entries.trim(s.entries.len - 1)
}

// meta returns an owned SecretMeta snapshot cloned under lock (caller calls destroy()).
pub fn (mut s SecretStore) meta(actor security.Principal, name string) !SecretMeta {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'secret store is closed')
	}
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret store')
	}
	s.check_actor_and_name(actor, name)!
	s.mtx.@lock()
	defer {
		s.mtx.unlock()
	}
	idx := s.find_entry_index(name)
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'secret not found')
	}
	return SecretMeta{
		name:           clone_str(s.entries[idx].name)
		active_version: s.entries[idx].active_version
		version_count:  s.entries[idx].versions.len
		updated_at:     s.entries[idx].updated_at
		owned:          true
	}
}

// destroy zeroizes every stored version best-effort and releases all resources idempotently.
pub fn (mut s SecretStore) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	s.closed = true
	for i := 0; i < s.entries.len; i++ {
		if s.entries[i].name.len > 0 {
			unsafe { s.entries[i].name.free() }
		}
		for j := 0; j < s.entries[i].versions.len; j++ {
			if s.entries[i].versions[j].bytes.len > 0 {
				memory.zeroize_bytes(mut s.entries[i].versions[j].bytes)
			}
			if s.entries[i].versions[j].bytes.cap > 0 {
				unsafe { s.entries[i].versions[j].bytes.free() }
			}
		}
		if s.entries[i].versions.cap > 0 {
			unsafe { s.entries[i].versions.free() }
		}
	}
	if s.entries.cap > 0 {
		unsafe { s.entries.free() }
	}
	s.entries = []SecretEntry{}
	if s.allowed_tenant.len > 0 {
		unsafe { s.allowed_tenant.free() }
	}
	s.allowed_tenant = ''
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
}

// SecretRedactor wraps observe.Redactor with explicit non-universal disclosure.
// Single owner; call destroy() idempotently under -gc none.
pub struct SecretRedactor {
mut:
	inner       observe.Redactor
	initialized bool
}

// new_secret_redactor constructs a validated SecretRedactor backed by observe.Redactor.
pub fn new_secret_redactor(cfg observe.RedactionConfig) !SecretRedactor {
	inner := observe.new_redactor(cfg) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid redaction config')
	}
	return SecretRedactor{
		inner:       inner
		initialized: true
	}
}

// clean_text sanitizes text according to the redaction policy and bounds, returning (output, was_redacted).
pub fn (r &SecretRedactor) clean_text(text string, max_bytes int, overflow observe.OverflowAction) !(string, bool) {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret redactor')
	}
	ref := r.inner.ref() or {
		errors.destroy_error(err)
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized secret redactor')
	}
	return ref.sanitize_text(text, max_bytes, overflow)
}

// is_universal_redaction always returns false; pattern redaction cannot prove absence of arbitrary encodings.
pub fn (r &SecretRedactor) is_universal_redaction() bool {
	return false
}

// guarantees_hardware_zeroization always returns false; zeroization is best-effort in software.
pub fn guarantees_hardware_zeroization() bool {
	return false
}

// destroy releases the underlying observe.Redactor idempotently under -gc none.
pub fn (mut r SecretRedactor) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	r.inner.destroy()
}
