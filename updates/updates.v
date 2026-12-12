// Module updates implements the V6 `security.updates` surface: signed release
// verification, monotonic security_epoch anti-rollback, authorized rollback
// tickets, and crash-consistent state recovery backed by storage.journal.Journal.
module updates

import base.context as bctx
import base.errors
import codec
import inspect
import observe
import security.primitives
import storage.journal
import storage.pages
import sync

// Local stable error codes for module security.updates (121100..121199).
pub const err_invalid_config = 121101
pub const err_uninitialized = 121102
pub const err_invalid_input = 121103
pub const err_rollback_rejected = 121104
pub const err_signature_invalid = 121105
pub const err_release_expired = 121106
pub const err_incompatible_version = 121107
pub const err_digest_mismatch = 121108
pub const err_journal_failed = 121109
pub const err_rollback_unauthorized = 121110
pub const err_canceled = 121111
pub const err_closed = 121112
pub const err_provider_unavailable = 121113

// UpdateState tracks persistent crash-recoverable update lifecycle states.
pub enum UpdateState {
	unset
	idle
	staged
	verified
	activating
	committed
	rolled_back
	recovery_required
}

// RollbackAuthMode selects whether rollbacks are forbidden or require a signed RollbackTicket.
pub enum RollbackAuthMode {
	unset
	forbid_rollback
	signed_rollback_ticket
}

// SemVer is a 0-heap semantic version triplet; zero value 0.0.0 fails validate().
pub struct SemVer {
pub:
	major u32
	minor u32
	patch u32
}

// validate rejects zero version 0.0.0 fail-closed.
pub fn (v SemVer) validate() ! {
	if v.major == 0 && v.minor == 0 && v.patch == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'version cannot be 0.0.0')
	}
}

// compare returns -1 if v < other, 0 if equal, +1 if v > other.
pub fn (v SemVer) compare(other SemVer) int {
	if v.major != other.major {
		return if v.major < other.major { -1 } else { 1 }
	}
	if v.minor != other.minor {
		return if v.minor < other.minor { -1 } else { 1 }
	}
	if v.patch != other.patch {
		return if v.patch < other.patch { -1 } else { 1 }
	}
	return 0
}

// VersionPolicy defines anti-rollback security_epoch floor, min compatible version, and rollback authorization.
pub struct VersionPolicy {
pub:
	min_security_epoch u64
	min_compatible     SemVer
	rollback_mode      RollbackAuthMode
}

// validate enforces non-zero epoch floor, valid min_compatible, and non-unset rollback_mode.
pub fn (p VersionPolicy) validate() ! {
	if p.min_security_epoch == 0 || p.rollback_mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid version policy')
	}
	p.min_compatible.validate()!
}

// ReleasePackage represents a signed software update bound to version, security_epoch, digest, and expiry.
pub struct ReleasePackage {
pub:
	version         SemVer
	security_epoch  u64
	artifact_digest inspect.Digest
	expires_at_unix i64
	key_id          string
	signature       []u8
}

// validate verifies version, epoch, digest, expiry, key_id, and non-empty signature.
pub fn (r ReleasePackage) validate() ! {
	r.version.validate()!
	if r.security_epoch == 0 || !r.artifact_digest.is_valid() || r.expires_at_unix <= 0
		|| r.key_id.len == 0 || r.signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid release package')
	}
}

// canonical_payload returns deterministic caller-owned bytes covered by r.signature.
pub fn (r ReleasePackage) canonical_payload() ![]u8 {
	r.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// RollbackTicket authorizes exactly one rollback transition bound to updater_id, ticket_id, source/target slots, and target_digest.
// Consumed ticket_ids are persisted in the journal so replay fails closed even after reopen.
pub struct RollbackTicket {
pub:
	updater_id      string
	ticket_id       string
	from_version    SemVer
	from_epoch      u64
	target_version  SemVer
	target_epoch    u64
	target_digest   inspect.Digest
	reason          string
	expires_at_unix i64
	key_id          string
	signature       []u8
}

// validate verifies updater_id, ticket_id, source/target slots, target_digest, reason, expiry, key_id, and signature.
pub fn (t RollbackTicket) validate() ! {
	t.from_version.validate()!
	t.target_version.validate()!
	if t.updater_id == '' || t.ticket_id == '' || t.from_epoch == 0 || t.target_epoch == 0
		|| !t.target_digest.is_valid() || t.reason == '' || t.expires_at_unix <= 0
		|| t.key_id == '' || t.signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid rollback ticket')
	}
}

// canonical_payload returns deterministic caller-owned bytes covered by t.signature.
pub fn (t RollbackTicket) canonical_payload() ![]u8 {
	t.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// UpdaterConfig configures updater identity, initial slot, anti-rollback policy, bound trust key+algorithm+provider, journal policy, and clock.
pub struct UpdaterConfig {
pub:
	updater_id         string
	initial_version    SemVer
	initial_epoch      u64
	initial_digest     inspect.Digest
	version_policy     VersionPolicy
	trusted_algorithm  primitives.AlgorithmId
	trusted_public_key []u8
	trusted_key_id     string
	sig_provider       primitives.SignatureProvider
	durability         pages.DurabilityMode
	checksum           codec.ChecksumPolicy
	recovery           journal.RecoveryMode
	max_journal_bytes  u64
	clock              observe.ClockRef
}

// validate enforces updater_id, policy, bound signature algorithm/provider parity, CRC32C/strict recovery, and clock.
pub fn (c UpdaterConfig) validate() ! {
	c.initial_version.validate()!
	c.version_policy.validate()!
	if c.updater_id == '' || !c.initial_digest.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'updater_id and initial_digest are required')
	}
	if c.initial_epoch < c.version_policy.min_security_epoch
		|| c.initial_version.compare(c.version_policy.min_compatible) < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'initial slot violates version policy')
	}
	if !primitives.is_signature_algorithm(c.trusted_algorithm) || c.trusted_public_key.len == 0
		|| c.trusted_key_id == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid updater trusted key or signature algorithm')
	}
	if !c.sig_provider.is_valid() {
		return errors.new_literal(err_provider_unavailable, .unavailable, 'uninitialized signature provider')
	}
	if c.sig_provider.algorithm() != c.trusted_algorithm {
		return errors.new_literal(err_invalid_config, .invalid_input, 'signature provider algorithm does not match trusted_algorithm')
	}
	if c.durability == .unset || c.checksum == .unset || c.recovery == .unset
		|| c.max_journal_bytes < 4096 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid updater journal policy or clock')
	}
	if c.checksum != .crc32c {
		return errors.new_literal(err_invalid_config, .invalid_input, 'updater journal requires .crc32c checksum')
	}
}

// RecoveryReport summarizes the deterministic outcome of replaying Updater's storage.journal.Journal.
pub struct RecoveryReport {
pub:
	recovered_state         UpdateState
	active_version          SemVer
	active_epoch            u64
	highest_seen_epoch      u64
	journal_records         u64
	fallback_triggered      bool
	owns_secure_boot_anchor bool
}

// Updater coordinates signed updates, anti-rollback, single-use rollback tickets, and journaled recovery.
// Thread-safe while alive; single owner calls destroy() under -gc none.
pub struct Updater {
mut:
	mtx                &sync.Mutex = unsafe { nil }
	updater_id_str     string
	version_policy     VersionPolicy
	sig_provider       primitives.SignatureProvider
	clk                observe.ClockRef
	jrn                journal.Journal
	cur_version        SemVer
	cur_epoch          u64
	cur_digest         inspect.Digest
	highest_seen_epoch u64
	prev_version       SemVer
	prev_epoch         u64
	prev_digest        inspect.Digest
	has_prev           bool
	cur_state          UpdateState
	trusted_pub_key    []u8
	trusted_kid        string
	consumed_tickets   []string
	initialized        bool
	closed             bool
}

// open_memory opens an in-memory journal-backed Updater (requires durability == .memory_only).
pub fn open_memory(cfg UpdaterConfig) !Updater {
	cfg.validate()!
	if cfg.durability != .memory_only {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_memory requires .memory_only durability')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_file opens or recovers a file-backed crash-consistent Updater at path.
// Enforces durable commit barriers (.fsync_data or .fsync_full) and .strict_fail recovery.
pub fn open_file(path string, cfg UpdaterConfig) !Updater {
	cfg.validate()!
	if path == '' || (cfg.durability != .fsync_data && cfg.durability != .fsync_full)
		|| cfg.recovery != .strict_fail {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_file requires non-empty path, fsync durability, and strict_fail recovery')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether u is initialized and not closed.
pub fn (u &Updater) is_valid() bool {
	return u.initialized && !u.closed && u.mtx != unsafe { nil }
}

// owns_secure_boot_anchor always returns false; OS/bootloader root of trust is external.
pub fn (u &Updater) owns_secure_boot_anchor() bool {
	return false
}

// current_version returns the active committed SemVer under lock.
pub fn (mut u Updater) current_version() SemVer {
	if !u.is_valid() {
		return SemVer{}
	}
	u.mtx.lock()
	v := u.cur_version
	u.mtx.unlock()
	return v
}

// current_epoch returns the active committed security_epoch under lock.
pub fn (mut u Updater) current_epoch() u64 {
	if !u.is_valid() {
		return 0
	}
	u.mtx.lock()
	e := u.cur_epoch
	u.mtx.unlock()
	return e
}

// highest_epoch returns the highest committed security_epoch ever accepted by u under lock.
pub fn (mut u Updater) highest_epoch() u64 {
	if !u.is_valid() {
		return 0
	}
	u.mtx.lock()
	e := u.highest_seen_epoch
	u.mtx.unlock()
	return e
}

// state returns the current UpdateState under lock.
pub fn (mut u Updater) state() UpdateState {
	if !u.is_valid() {
		return .unset
	}
	u.mtx.lock()
	st := u.cur_state
	u.mtx.unlock()
	return st
}

// install verifies context, expiry, anti-rollback (epoch >= highest_seen_epoch and strict SemVer increase at equal epoch),
// digest, and bound signature before journaling staged -> verified -> activating -> committed.
pub fn (mut u Updater) install(mut ctx bctx.Context, pkg ReleasePackage, artifact_bytes []u8) ! {
	if u.closed {
		return errors.new_literal(err_closed, .closed, 'updater is closed')
	}
	if !u.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized updater')
	}
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	pkg.validate()!
	_ = artifact_bytes
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// rollback transitions back to the prior committed slot when authorized by a single-use signed RollbackTicket.
pub fn (mut u Updater) rollback(mut ctx bctx.Context, ticket RollbackTicket) ! {
	if u.closed {
		return errors.new_literal(err_closed, .closed, 'updater is closed')
	}
	if !u.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized updater')
	}
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	ticket.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// stage_only appends a verified staged record without commit for deterministic crash-recovery testing.
pub fn (mut u Updater) stage_only(mut ctx bctx.Context, pkg ReleasePackage, artifact_bytes []u8) ! {
	if u.closed {
		return errors.new_literal(err_closed, .closed, 'updater is closed')
	}
	if !u.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized updater')
	}
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	pkg.validate()!
	_ = artifact_bytes
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// recover replays the persistent journal and deterministically restores the last committed slot and consumed tickets.
pub fn (mut u Updater) recover() !RecoveryReport {
	if u.closed {
		return errors.new_literal(err_closed, .closed, 'updater is closed')
	}
	if !u.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized updater')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy closes the underlying storage.journal.Journal and frees owned resources idempotently.
pub fn (mut u Updater) destroy() {
	if !u.initialized {
		return
	}
	u.initialized = false
	u.closed = true
	u.jrn.destroy()
	if u.updater_id_str.len > 0 {
		unsafe { u.updater_id_str.free() }
	}
	u.updater_id_str = ''
	if u.trusted_pub_key.cap > 0 {
		unsafe { u.trusted_pub_key.free() }
	}
	u.trusted_pub_key = []u8{}
	if u.trusted_kid.len > 0 {
		unsafe { u.trusted_kid.free() }
	}
	u.trusted_kid = ''
	if u.consumed_tickets.cap > 0 {
		unsafe { u.consumed_tickets.free() }
	}
	u.consumed_tickets = []string{}
	if u.mtx != unsafe { nil } {
		u.mtx.destroy()
		unsafe { free(u.mtx) }
		u.mtx = unsafe { nil }
	}
}
