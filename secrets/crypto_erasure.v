module secrets

import base.errors
import sync

#flag -I @VMODROOT/secrets
#flag windows -lbcrypt
#include "crypto_erasure_file.h"

fn C.security_write_sealed_file(&u8, uint, &u8, uint) i32

pub const err_key_erased = 120412
pub const err_sealed_file = 120413
pub const err_sealed_file_durability = 120414
// err_erasure_auth_failed matches the primitives AEAD authentication error.
pub const err_erasure_auth_failed = 120112

const erasure_key_bytes = 32
const erasure_tag_bytes = 16
const erasure_nonce_bytes = 12
const erasure_header_bytes = 29
const erasure_max_messages = u64(1) << 32

// CryptoErasureAlgorithm is the explicitly selected envelope AEAD.
pub enum CryptoErasureAlgorithm {
	unset
	aes_256_gcm
}

// CryptoErasureConfig bounds tenant namespaces, live epochs, and record size.
pub struct CryptoErasureConfig {
pub:
	max_tenants           int
	max_epochs_per_tenant int
	max_plaintext_bytes   int
	algorithm             CryptoErasureAlgorithm
}

// validate rejects missing limits and unsupported algorithms.
pub fn (c CryptoErasureConfig) validate() ! {
	if c.max_tenants <= 0 || c.max_epochs_per_tenant <= 0
		|| !valid_erasure_record_limit(c.max_plaintext_bytes) || c.algorithm != .aes_256_gcm {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid cryptographic erasure configuration')
	}
}

fn valid_erasure_record_limit(limit int) bool {
	return limit > 0 && limit <= 0x7fff_ffff - erasure_header_bytes - 512 - erasure_tag_bytes
}

// ErasureEntropyFn fills dst with fresh CSPRNG bytes without retaining or resizing it.
pub type ErasureEntropyFn = fn (self voidptr, mut dst []u8) !

// ErasureAeadFn writes the result into dst and returns the exact byte count.
// Seal appends a 16-byte tag; open must verify it and all AAD before succeeding.
pub type ErasureAeadFn = fn (self voidptr, key []u8, nonce []u8, input []u8, aad []u8, mut dst []u8) !int

// ErasureSelfTestFn runs the provider's AEAD known-answer self-test.
pub type ErasureSelfTestFn = fn (self voidptr) !

// ErasureProviderRef borrows an audited AEAD and CSPRNG. Callbacks run under
// the store mutex and must not re-enter it or retain any buffers or key copies.
pub struct ErasureProviderRef {
pub:
	self         voidptr
	algorithm    CryptoErasureAlgorithm
	entropy_fn   ErasureEntropyFn  = unsafe { nil }
	seal_fn      ErasureAeadFn     = unsafe { nil }
	open_fn      ErasureAeadFn     = unsafe { nil }
	self_test_fn ErasureSelfTestFn = unsafe { nil }
}

struct ErasureEpoch {
mut:
	key  []u8
	next u64
}

struct ErasureTenant {
mut:
	epochs map[u64]ErasureEpoch
	latest u64
	erased bool
}

struct ErasureStoreState {
mut:
	mtx     sync.Mutex
	tenants map[string]&ErasureTenant
}

// CryptoErasureStore owns volatile epoch DEKs. It is thread-safe while alive;
// destroy must be called by the sole owner after all users have stopped.
// Never reuse a live store across fork() or seal under an epoch restored
// from a VM snapshot. Use a fresh store and epoch in the child, or a fresh
// epoch with fresh entropy after restore, before sealing more records.
pub struct CryptoErasureStore {
mut:
	state    &ErasureStoreState = unsafe { nil }
	config   CryptoErasureConfig
	provider ErasureProviderRef
	closed   bool
}

// new_crypto_erasure_store validates limits and runs the provider's mandatory KAT.
pub fn new_crypto_erasure_store(cfg CryptoErasureConfig, provider ErasureProviderRef) !CryptoErasureStore {
	cfg.validate()!
	if provider.algorithm != cfg.algorithm || provider.entropy_fn == unsafe { nil }
		|| provider.seal_fn == unsafe { nil } || provider.open_fn == unsafe { nil }
		|| provider.self_test_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'missing or incompatible erasure provider')
	}
	provider.self_test_fn(provider.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'erasure provider self-test failed')
	}
	mut state := &ErasureStoreState{}
	state.mtx.init()
	return CryptoErasureStore{
		state:    state
		config:   cfg
		provider: provider
	}
}

fn (s &CryptoErasureStore) check_live() ! {
	if s.closed {
		return errors.new_literal(err_closed, .closed, 'erasure store closed')
	}
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized erasure store')
	}
}

fn erased_epoch_error() IError {
	return errors.new_literal(err_key_erased, .not_found, 'epoch key unavailable or erased')
}

// create_epoch adds a fresh DEK. Epoch IDs are positive and strictly increasing
// per tenant; erased epoch IDs and erased tenant namespaces are never reused.
pub fn (mut s CryptoErasureStore) create_epoch(tenant string, epoch_id u64) ! {
	s.add_epoch(tenant, epoch_id, false)!
}

// rotate_epoch adds a higher epoch for an existing tenant, retaining old keys
// until explicitly erased. Callers must select the new epoch for new records.
pub fn (mut s CryptoErasureStore) rotate_epoch(tenant string, new_epoch_id u64) ! {
	s.add_epoch(tenant, new_epoch_id, true)!
}

fn (mut s CryptoErasureStore) add_epoch(tenant string, epoch_id u64, rotating bool) ! {
	s.check_live()!
	if !is_safe_secret_name(tenant) || epoch_id == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant or epoch')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	mut existing := s.state.tenants[tenant] or { unsafe { nil } }
	if existing == unsafe { nil } {
		if rotating {
			return erased_epoch_error()
		}
		if s.state.tenants.len >= s.config.max_tenants {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'erasure tenant limit reached')
		}
	} else {
		if existing.erased {
			return erased_epoch_error()
		}
		if epoch_id <= existing.latest {
			return errors.new_literal(err_conflict, .conflict, 'epoch ID is not strictly increasing')
		}
		if existing.epochs.len >= s.config.max_epochs_per_tenant {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'erasure epoch limit reached')
		}
	}
	mut key := []u8{len: erasure_key_bytes}
	mut committed := false
	defer {
		if !committed {
			wipe_and_free_secret_buffer(mut key)
		}
	}
	s.provider.entropy_fn(s.provider.self, mut key) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'erasure entropy source failed')
	}
	if key.len != erasure_key_bytes {
		return errors.new_literal(err_provider_failed, .unavailable, 'invalid erasure entropy length')
	}
	mut any_byte := u8(0)
	for b in key {
		any_byte |= b
	}
	if any_byte == 0 {
		return errors.new_literal(err_provider_failed, .unavailable, 'erasure entropy returned a zero key')
	}
	if existing == unsafe { nil } {
		existing = &ErasureTenant{
			epochs: map[u64]ErasureEpoch{}
		}
		s.state.tenants[tenant] = existing
	}
	existing.epochs[epoch_id] = ErasureEpoch{ key: key }
	existing.latest = epoch_id
	committed = true
}

// SealedEnvelope owns the canonical wire bytes: public authenticated metadata,
// a nonce, and ciphertext with its tag. The zero value cannot be opened or written.
pub struct SealedEnvelope {
mut:
	wire              []u8
	sealed_in_process bool
}

// encode returns an owned wire copy, which the caller must free under -gc none.
pub fn (e &SealedEnvelope) encode() []u8 {
	return clone_bytes_noslices(e.wire)
}

// destroy releases the envelope bytes and is safe to repeat.
pub fn (mut e SealedEnvelope) destroy() {
	if e.wire.len > 0 {
		unsafe { e.wire.free() }
		e.wire = []u8{}
	}
	e.sealed_in_process = false
}

struct ErasureLayout {
	tenant_end int
	aad_end    int
	epoch      u64
}

fn envelope_layout(wire []u8, limit int) !ErasureLayout {
	if wire.len < erasure_header_bytes + 2 + erasure_tag_bytes + 1
		|| wire[0] != `S` || wire[1] != `E` || wire[2] != `R` || wire[3] != 1
		|| wire[4] != u8(CryptoErasureAlgorithm.aes_256_gcm) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sealed envelope header')
	}
	tenant_len := (int(wire[5]) << 8) | int(wire[6])
	record_len := (int(wire[7]) << 8) | int(wire[8])
	tenant_end := erasure_header_bytes + tenant_len
	aad_end := tenant_end + record_len
	if tenant_len < 1 || tenant_len > 256 || record_len < 1 || record_len > 256
		|| wire.len <= aad_end + erasure_tag_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sealed envelope lengths')
	}
	if wire.len - aad_end - erasure_tag_bytes > limit {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'sealed record exceeds byte limit')
	}
	mut epoch := u64(0)
	for i in 9 .. 17 {
		epoch = (epoch << 8) | u64(wire[i])
	}
	if epoch == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sealed epoch')
	}
	for i in erasure_header_bytes .. aad_end {
		if wire[i] < 0x20 {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sealed record metadata')
		}
	}
	return ErasureLayout{
		tenant_end: tenant_end
		aad_end:    aad_end
		epoch:      epoch
	}
}

// parse_sealed_envelope validates framing and bounds before cloning untrusted
// bytes. Authentication is performed only by open_at_rest.
pub fn parse_sealed_envelope(wire []u8, max_plaintext_bytes int) !SealedEnvelope {
	if !valid_erasure_record_limit(max_plaintext_bytes) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sealed record byte limit')
	}
	envelope_layout(wire, max_plaintext_bytes)!
	return SealedEnvelope{ wire: clone_bytes_noslices(wire) }
}

// seal_at_rest encrypts in memory; tenant and record_id must be public metadata.
pub fn (mut s CryptoErasureStore) seal_at_rest(tenant string, epoch_id u64, record_id string, plaintext []u8) !SealedEnvelope {
	s.check_live()!
	if !is_safe_secret_name(tenant) || !is_safe_secret_name(record_id) || epoch_id == 0
		|| plaintext.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid record metadata or empty plaintext')
	}
	if plaintext.len > s.config.max_plaintext_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'plaintext exceeds configured byte limit')
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	mut t := s.state.tenants[tenant] or { return erased_epoch_error() }
	mut epoch := t.epochs[epoch_id] or { return erased_epoch_error() }
	if epoch.next >= erasure_max_messages {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'epoch nonce budget exhausted')
	}
	aad_end := erasure_header_bytes + tenant.len + record_id.len
	mut wire := []u8{len: aad_end + plaintext.len + erasure_tag_bytes}
	mut committed := false
	defer {
		if !committed {
			wipe_and_free_secret_buffer(mut wire)
		}
	}
	wire[0] = `S`
	wire[1] = `E`
	wire[2] = `R`
	wire[3] = 1
	wire[4] = u8(s.config.algorithm)
	wire[5] = u8(tenant.len >> 8)
	wire[6] = u8(tenant.len)
	wire[7] = u8(record_id.len >> 8)
	wire[8] = u8(record_id.len)
	for i in 0 .. 8 {
		wire[9 + i] = u8(epoch_id >> (56 - 8 * i))
		wire[21 + i] = u8(epoch.next >> (56 - 8 * i))
	}
	for i in 0 .. tenant.len {
		wire[erasure_header_bytes + i] = tenant[i]
	}
	for i in 0 .. record_id.len {
		wire[erasure_header_bytes + tenant.len + i] = record_id[i]
	}
	mut ciphertext := []u8{len: plaintext.len + erasure_tag_bytes}
	defer {
		wipe_and_free_secret_buffer(mut ciphertext)
	}
	// Reserve the nonce before handing it to the provider, even if sealing fails.
	epoch.next++
	t.epochs[epoch_id] = epoch
	n := s.provider.seal_fn(s.provider.self, epoch.key, wire[17..29], plaintext, wire[..aad_end], mut ciphertext) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'erasure provider seal failed')
	}
	if n != plaintext.len + erasure_tag_bytes || ciphertext.len != n {
		return errors.new_literal(err_provider_failed, .unavailable, 'invalid erasure provider seal length')
	}
	for i in 0 .. n {
		wire[aad_end + i] = ciphertext[i]
	}
	committed = true
	return SealedEnvelope{
		wire:              wire
		sealed_in_process: true
	}
}

// open_at_rest authenticates metadata and tag before returning an owned SecretBytes.
pub fn (mut s CryptoErasureStore) open_at_rest(env &SealedEnvelope) !SecretBytes {
	s.check_live()!
	layout := envelope_layout(env.wire, s.config.max_plaintext_bytes)!
	tenant := env.wire[erasure_header_bytes..layout.tenant_end].bytestr()
	defer {
		unsafe { tenant.free() }
	}
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	t := s.state.tenants[tenant] or { return erased_epoch_error() }
	epoch := t.epochs[layout.epoch] or { return erased_epoch_error() }
	plain_len := env.wire.len - layout.aad_end - erasure_tag_bytes
	mut plain := []u8{len: plain_len}
	mut committed := false
	defer {
		if !committed {
			wipe_and_free_secret_buffer(mut plain)
		}
	}
	n := s.provider.open_fn(s.provider.self, epoch.key, env.wire[17..29], env.wire[layout.aad_end..], env.wire[..layout.aad_end], mut plain) or {
		errors.destroy_error(err)
		return errors.new_literal(err_erasure_auth_failed, .corrupt, 'sealed envelope authentication failed')
	}
	if n != plain_len || plain.len != n {
		return errors.new_literal(err_erasure_auth_failed, .corrupt, 'sealed envelope authentication failed')
	}
	committed = true
	return SecretBytes{
		data:        plain
		initialized: true
	}
}

// ErasureMode identifies the mechanism used to erase a record key.
pub enum ErasureMode {
	unset
	cryptographic_key_destruction
}

// ErasureReceipt reports the number of volatile DEKs wiped by a completed erasure.
pub struct ErasureReceipt {
pub:
	mode           ErasureMode
	keys_destroyed int
}

// relies_on_filesystem_discard is false: erasure never discards storage blocks.
pub fn (r ErasureReceipt) relies_on_filesystem_discard() bool {
	return false
}

// relies_on_overwrite_before_unlink is false: erasure never rewrites record files.
pub fn (r ErasureReceipt) relies_on_overwrite_before_unlink() bool {
	return false
}

// crypto_erase_epoch wipes one epoch DEK. Its ID stays retired in this store.
pub fn (mut s CryptoErasureStore) crypto_erase_epoch(tenant string, epoch_id u64) !ErasureReceipt {
	s.check_live()!
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	mut t := s.state.tenants[tenant] or { return erased_epoch_error() }
	mut epoch := t.epochs[epoch_id] or { return erased_epoch_error() }
	wipe_and_free_secret_buffer(mut epoch.key)
	t.epochs.delete(epoch_id)
	return ErasureReceipt{
		mode:           .cryptographic_key_destruction
		keys_destroyed: 1
	}
}

fn (mut t ErasureTenant) erase_keys() int {
	count := t.epochs.len
	for _, mut epoch in t.epochs {
		wipe_and_free_secret_buffer(mut epoch.key)
		epoch.key = []u8{}
	}
	t.epochs.clear()
	return count
}

// crypto_erase_tenant wipes all live DEKs and permanently retires the tenant in this store.
pub fn (mut s CryptoErasureStore) crypto_erase_tenant(tenant string) !ErasureReceipt {
	s.check_live()!
	s.state.mtx.lock()
	defer {
		s.state.mtx.unlock()
	}
	mut t := s.state.tenants[tenant] or { return erased_epoch_error() }
	if t.erased {
		return erased_epoch_error()
	}
	count := t.erase_keys()
	t.erased = true
	return ErasureReceipt{
		mode:           .cryptographic_key_destruction
		keys_destroyed: count
	}
}

// destroy wipes all remaining DEKs and releases the store. Call when quiescent.
pub fn (mut s CryptoErasureStore) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	for _, mut t in s.state.tenants {
		t.erase_keys()
		unsafe {
			t.epochs.free()
			free(t)
		}
	}
	s.state.mtx.destroy()
	unsafe {
		s.state.tenants.free()
		free(s.state)
	}
	s = CryptoErasureStore{ closed: true }
}

// atomic_write_sealed_file publishes an envelope returned by seal_at_rest,
// never parsed untrusted bytes. A durability error can occur after publication.
pub fn atomic_write_sealed_file(path string, env &SealedEnvelope) ! {
	if !env.sealed_in_process || path == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid file path or unsealed input')
	}
	result := C.security_write_sealed_file(path.str, uint(path.len), env.wire.data,
		uint(env.wire.len))
	if result == 2 {
		return errors.new_literal(err_sealed_file_durability, .unavailable, 'sealed file published but directory sync failed')
	}
	if result != 0 {
		return errors.new_literal(err_sealed_file, .unavailable, 'could not publish sealed file')
	}
}
