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

fn append_u32_be(mut dst []u8, v u32) {
	dst << u8((v >> 24) & u32(0xff))
	dst << u8((v >> 16) & u32(0xff))
	dst << u8((v >> 8) & u32(0xff))
	dst << u8(v & u32(0xff))
}

fn append_u64_be(mut dst []u8, v u64) {
	dst << u8((v >> 56) & u64(0xff))
	dst << u8((v >> 48) & u64(0xff))
	dst << u8((v >> 40) & u64(0xff))
	dst << u8((v >> 32) & u64(0xff))
	dst << u8((v >> 24) & u64(0xff))
	dst << u8((v >> 16) & u64(0xff))
	dst << u8((v >> 8) & u64(0xff))
	dst << u8(v & u64(0xff))
}

fn append_i64_be(mut dst []u8, v i64) {
	append_u64_be(mut dst, u64(v))
}

fn append_len_str(mut dst []u8, s string) {
	append_u32_be(mut dst, u32(s.len))
	for i := 0; i < s.len; i++ {
		dst << s[i]
	}
}

fn append_semver_be(mut dst []u8, v SemVer) {
	append_u32_be(mut dst, v.major)
	append_u32_be(mut dst, v.minor)
	append_u32_be(mut dst, v.patch)
}

fn append_digest(mut dst []u8, d inspect.Digest) {
	b := d.bytes()
	for i := 0; i < 32; i++ {
		dst << b[i]
	}
}

fn read_u32_be(raw []u8, off int) u32 {
	return (u32(raw[off]) << 24) | (u32(raw[off + 1]) << 16) | (u32(raw[off + 2]) << 8) | u32(raw[off + 3])
}

fn read_u64_be(raw []u8, off int) u64 {
	return (u64(raw[off]) << 56) | (u64(raw[off + 1]) << 48) | (u64(raw[off + 2]) << 40) | (u64(raw[off + 3]) << 32) | (u64(raw[off + 4]) << 24) | (u64(raw[off + 5]) << 16) | (u64(raw[off + 6]) << 8) | u64(raw[off + 7])
}

fn digest_from_slice(raw []u8) !inspect.Digest {
	if raw.len != 32 {
		return errors.new_literal(err_journal_failed, .corrupt, 'invalid digest length in journal')
	}
	hex_chars := '0123456789abcdef'
	mut buf := []u8{len: 64, cap: 64}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < 32; i++ {
		b := raw[i]
		buf[i * 2] = hex_chars[b >> 4]
		buf[i * 2 + 1] = hex_chars[b & u8(0x0f)]
	}
	mut s := buf.bytestr()
	defer {
		unsafe { s.free() }
	}
	return inspect.digest_from_hex(s)
}

// canonical_payload returns deterministic caller-owned bytes covered by r.signature.
pub fn (r ReleasePackage) canonical_payload() ![]u8 {
	r.validate()!
	tag := 'security.updates.release.v1'
	total := tag.len + 12 + 8 + 32 + 8 + 4 + r.key_id.len
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < tag.len; i++ {
		out << tag[i]
	}
	append_semver_be(mut out, r.version)
	append_u64_be(mut out, r.security_epoch)
	append_digest(mut out, r.artifact_digest)
	append_i64_be(mut out, r.expires_at_unix)
	append_len_str(mut out, r.key_id)
	return out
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

// validate verifies updater_id, ticket_id (<=256B), source/target slots, target_digest, reason, expiry, key_id, and signature.
pub fn (t RollbackTicket) validate() ! {
	t.from_version.validate()!
	t.target_version.validate()!
	if t.updater_id == '' || t.ticket_id == '' || t.ticket_id.len > 256 || t.from_epoch == 0
		|| t.target_epoch == 0 || !t.target_digest.is_valid() || t.reason == ''
		|| t.expires_at_unix <= 0 || t.key_id == '' || t.signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid rollback ticket')
	}
}

// canonical_payload returns deterministic caller-owned bytes covered by t.signature.
pub fn (t RollbackTicket) canonical_payload() ![]u8 {
	t.validate()!
	tag := 'security.updates.rollback.v1'
	total := tag.len + 4 + t.updater_id.len + 4 + t.ticket_id.len + 12 + 8 + 12 + 8 + 32 + 4 +
		t.reason.len + 8 + 4 + t.key_id.len
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < tag.len; i++ {
		out << tag[i]
	}
	append_len_str(mut out, t.updater_id)
	append_len_str(mut out, t.ticket_id)
	append_semver_be(mut out, t.from_version)
	append_u64_be(mut out, t.from_epoch)
	append_semver_be(mut out, t.target_version)
	append_u64_be(mut out, t.target_epoch)
	append_digest(mut out, t.target_digest)
	append_len_str(mut out, t.reason)
	append_i64_be(mut out, t.expires_at_unix)
	append_len_str(mut out, t.key_id)
	return out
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
	bg_ctx             bctx.Context = bctx.background()
	init_version       SemVer
	init_epoch         u64
	init_digest        inspect.Digest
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

struct JournalSlotRecord {
	tag                u8
	version            SemVer
	epoch              u64
	highest_seen_epoch u64
	prev_version       SemVer
	prev_epoch         u64
	has_prev           bool
	digest             inspect.Digest
	prev_digest        inspect.Digest
	ticket_id          string
}

fn encode_journal_record(rec JournalSlotRecord) []u8 {
	total := 118 + rec.ticket_id.len
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	out << rec.tag
	append_semver_be(mut out, rec.version)
	append_u64_be(mut out, rec.epoch)
	append_u64_be(mut out, rec.highest_seen_epoch)
	append_semver_be(mut out, rec.prev_version)
	append_u64_be(mut out, rec.prev_epoch)
	out << if rec.has_prev { u8(1) } else { u8(0) }
	append_digest(mut out, rec.digest)
	if rec.prev_digest.is_valid() {
		append_digest(mut out, rec.prev_digest)
	} else {
		for _ in 0 .. 32 {
			out << u8(0)
		}
	}
	append_len_str(mut out, rec.ticket_id)
	return out
}

fn decode_journal_record(raw []u8) !JournalSlotRecord {
	if raw.len < 118 {
		return errors.new_literal(err_journal_failed, .corrupt, 'truncated updater journal record')
	}
	tag := raw[0]
	if tag < u8(1) || tag > u8(5) {
		return errors.new_literal(err_journal_failed, .corrupt, 'unknown updater journal record tag')
	}
	ver := SemVer{
		major: read_u32_be(raw, 1)
		minor: read_u32_be(raw, 5)
		patch: read_u32_be(raw, 9)
	}
	if ver.major == 0 && ver.minor == 0 && ver.patch == 0 {
		return errors.new_literal(err_journal_failed, .corrupt, 'invalid zero version in journal record')
	}
	epoch := read_u64_be(raw, 13)
	highest := read_u64_be(raw, 21)
	if epoch == 0 || highest < epoch {
		return errors.new_literal(err_journal_failed, .corrupt, 'invalid epoch or highest_seen_epoch in journal record')
	}
	pver := SemVer{
		major: read_u32_be(raw, 29)
		minor: read_u32_be(raw, 33)
		patch: read_u32_be(raw, 37)
	}
	pepoch := read_u64_be(raw, 41)
	has_prev := raw[49] != 0
	if has_prev && ((pver.major == 0 && pver.minor == 0 && pver.patch == 0) || pepoch == 0) {
		return errors.new_literal(err_journal_failed, .corrupt, 'invalid previous slot in journal record')
	}
	dig := digest_from_slice(raw[50..82])!
	mut pdig := inspect.Digest{}
	if has_prev {
		pdig = digest_from_slice(raw[82..114])!
	}
	tlen_u32 := read_u32_be(raw, 114)
	if u64(tlen_u32) != u64(raw.len - 118) {
		return errors.new_literal(err_journal_failed, .corrupt, 'invalid ticket length in journal record')
	}
	tlen := int(tlen_u32)
	if tag == u8(5) && (tlen == 0 || tlen > 256) {
		return errors.new_literal(err_journal_failed, .corrupt, 'rollback journal record requires valid ticket_id')
	}
	mut tid := ''
	if tlen > 0 {
		mut tbuf := []u8{len: tlen, cap: tlen}
		unsafe { tbuf.flags.set(.noslices) }
		for i := 0; i < tlen; i++ {
			tbuf[i] = raw[118 + i]
		}
		tid = tbuf.bytestr()
		unsafe { tbuf.free() }
	}
	return JournalSlotRecord{
		tag:                tag
		version:            ver
		epoch:              epoch
		highest_seen_epoch: highest
		prev_version:       pver
		prev_epoch:         pepoch
		has_prev:           has_prev
		digest:             dig
		prev_digest:        pdig
		ticket_id:          tid
	}
}

fn clone_bytes(src []u8) []u8 {
	mut out := []u8{len: src.len, cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn new_updater_struct(cfg UpdaterConfig, jrn journal.Journal) Updater {
	mut tickets := []string{cap: 16}
	unsafe { tickets.flags.set(.noslices) }
	return Updater{
		mtx:                sync.new_mutex()
		updater_id_str:     cfg.updater_id.clone()
		version_policy:     cfg.version_policy
		sig_provider:       cfg.sig_provider
		clk:                cfg.clock
		jrn:                jrn
		init_version:       cfg.initial_version
		init_epoch:         cfg.initial_epoch
		init_digest:        cfg.initial_digest
		cur_version:        cfg.initial_version
		cur_epoch:          cfg.initial_epoch
		cur_digest:         cfg.initial_digest
		highest_seen_epoch: cfg.initial_epoch
		cur_state:          .idle
		trusted_pub_key:    clone_bytes(cfg.trusted_public_key)
		trusted_kid:        cfg.trusted_key_id.clone()
		consumed_tickets:   tickets
		initialized:        true
	}
}

// open_memory opens an in-memory journal-backed Updater (requires durability == .memory_only).
pub fn open_memory(cfg UpdaterConfig) !Updater {
	cfg.validate()!
	if cfg.durability != .memory_only {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_memory requires .memory_only durability')
	}
	jcfg := journal.JournalConfig{
		durability:       cfg.durability
		checksum:         cfg.checksum
		recovery:         cfg.recovery
		max_record_bytes: 1024
		max_total_bytes:  cfg.max_journal_bytes
	}
	jrn := journal.open_memory(jcfg) or {
		errors.destroy_error(err)
		return errors.new_literal(err_journal_failed, .unavailable, 'failed to open memory updater journal')
	}
	return new_updater_struct(cfg, jrn)
}

// open_file opens or recovers a file-backed crash-consistent Updater at path.
// Enforces durable commit barriers (.fsync_data or .fsync_full) and .strict_fail recovery.
pub fn open_file(path string, cfg UpdaterConfig) !Updater {
	cfg.validate()!
	if path == '' || (cfg.durability != .fsync_data && cfg.durability != .fsync_full)
		|| cfg.recovery != .strict_fail {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_file requires non-empty path, fsync durability, and strict_fail recovery')
	}
	jcfg := journal.JournalConfig{
		durability:       cfg.durability
		checksum:         cfg.checksum
		recovery:         cfg.recovery
		max_record_bytes: 1024
		max_total_bytes:  cfg.max_journal_bytes
	}
	jrn := journal.open_file(path, jcfg) or {
		errors.destroy_error(err)
		return errors.new_literal(err_journal_failed, .unavailable, 'failed to open file updater journal')
	}
	mut u := new_updater_struct(cfg, jrn)
	mut ok := false
	defer {
		if !ok {
			u.destroy()
		}
	}
	_ = u.recover()!
	ok = true
	return u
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

fn (mut u Updater) verify_release_locked(pkg ReleasePackage, artifact_bytes []u8) ! {
	now_ts := u.clk.now_wall()!
	now := now_ts.unix_seconds()
	if now >= pkg.expires_at_unix {
		return errors.new_literal(err_release_expired, .timeout, 'release package expired')
	}
	if pkg.security_epoch < u.version_policy.min_security_epoch
		|| pkg.security_epoch < u.highest_seen_epoch {
		return errors.new_literal(err_rollback_rejected, .conflict, 'release security_epoch violates anti-rollback policy')
	}
	if pkg.security_epoch == u.cur_epoch && pkg.version.compare(u.cur_version) <= 0 {
		return errors.new_literal(err_rollback_rejected, .conflict, 'release version must strictly increase at same security_epoch')
	}
	if pkg.version.compare(u.version_policy.min_compatible) < 0 {
		return errors.new_literal(err_incompatible_version, .conflict, 'release version below min_compatible')
	}
	if artifact_bytes.len == 0 || !inspect.sha256_bytes(artifact_bytes).equal(pkg.artifact_digest) {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'release artifact digest mismatch')
	}
	if pkg.key_id != u.trusted_kid {
		return errors.new_literal(err_signature_invalid, .corrupt, 'release package key_id mismatch')
	}
	mut payload := pkg.canonical_payload()!
	defer {
		unsafe { payload.free() }
	}
	u.sig_provider.verify(u.trusted_pub_key, payload, pkg.signature) or {
		errors.destroy_error(err)
		return errors.new_literal(err_signature_invalid, .corrupt, 'release package signature invalid')
	}
}

fn (mut u Updater) append_record_locked(rec JournalSlotRecord) ! {
	mut raw := encode_journal_record(rec)
	defer {
		unsafe { raw.free() }
	}
	_ = u.jrn.append(raw) or {
		errors.destroy_error(err)
		return errors.new_literal(err_journal_failed, .unavailable, 'failed to append updater journal record')
	}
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
	ctx.check() or {
		errors.destroy_error(err)
		return errors.new_literal(err_canceled, .canceled, 'update install canceled')
	}
	pkg.validate()!
	u.mtx.lock()
	defer {
		u.mtx.unlock()
	}
	u.verify_release_locked(pkg, artifact_bytes)!
	new_highest := if pkg.security_epoch > u.highest_seen_epoch {
		pkg.security_epoch
	} else {
		u.highest_seen_epoch
	}
	base_rec := JournalSlotRecord{
		tag:                u8(1)
		version:            pkg.version
		epoch:              pkg.security_epoch
		highest_seen_epoch: new_highest
		prev_version:       u.cur_version
		prev_epoch:         u.cur_epoch
		has_prev:           true
		digest:             pkg.artifact_digest
		prev_digest:        u.cur_digest
	}
	u.append_record_locked(base_rec)!
	u.append_record_locked(JournalSlotRecord{
		...base_rec
		tag: u8(2)
	})!
	u.append_record_locked(JournalSlotRecord{
		...base_rec
		tag: u8(3)
	})!
	u.append_record_locked(JournalSlotRecord{
		...base_rec
		tag: u8(4)
	})!
	u.prev_version = u.cur_version
	u.prev_epoch = u.cur_epoch
	u.prev_digest = u.cur_digest
	u.has_prev = true
	u.cur_version = pkg.version
	u.cur_epoch = pkg.security_epoch
	u.cur_digest = pkg.artifact_digest
	u.highest_seen_epoch = new_highest
	u.cur_state = .committed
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
	ctx.check() or {
		errors.destroy_error(err)
		return errors.new_literal(err_canceled, .canceled, 'update rollback canceled')
	}
	ticket.validate()!
	u.mtx.lock()
	defer {
		u.mtx.unlock()
	}
	if u.version_policy.rollback_mode != .signed_rollback_ticket {
		return errors.new_literal(err_rollback_unauthorized, .conflict, 'rollback is forbidden by policy')
	}
	if !u.has_prev {
		return errors.new_literal(err_rollback_unauthorized, .conflict, 'no previous slot available for rollback')
	}
	if ticket.updater_id != u.updater_id_str || ticket.from_version != u.cur_version
		|| ticket.from_epoch != u.cur_epoch || ticket.target_version != u.prev_version
		|| ticket.target_epoch != u.prev_epoch || !ticket.target_digest.equal(u.prev_digest)
		|| ticket.target_epoch < u.version_policy.min_security_epoch {
		return errors.new_literal(err_rollback_unauthorized, .conflict, 'rollback ticket does not match active/previous slot')
	}
	for tid in u.consumed_tickets {
		if tid == ticket.ticket_id {
			return errors.new_literal(err_rollback_unauthorized, .conflict, 'rollback ticket already consumed')
		}
	}
	now_ts := u.clk.now_wall()!
	now := now_ts.unix_seconds()
	if now >= ticket.expires_at_unix {
		return errors.new_literal(err_release_expired, .timeout, 'rollback ticket expired')
	}
	if ticket.key_id != u.trusted_kid {
		return errors.new_literal(err_signature_invalid, .corrupt, 'rollback ticket key_id mismatch')
	}
	mut payload := ticket.canonical_payload()!
	defer {
		unsafe { payload.free() }
	}
	u.sig_provider.verify(u.trusted_pub_key, payload, ticket.signature) or {
		errors.destroy_error(err)
		return errors.new_literal(err_signature_invalid, .corrupt, 'rollback ticket signature invalid')
	}
	u.append_record_locked(JournalSlotRecord{
		tag:                u8(5)
		version:            u.prev_version
		epoch:              u.prev_epoch
		highest_seen_epoch: u.highest_seen_epoch
		prev_version:       SemVer{}
		prev_epoch:         0
		has_prev:           false
		digest:             u.prev_digest
		prev_digest:        inspect.Digest{}
		ticket_id:          ticket.ticket_id
	})!
	u.consumed_tickets << ticket.ticket_id.clone()
	u.cur_version = u.prev_version
	u.cur_epoch = u.prev_epoch
	u.cur_digest = u.prev_digest
	u.prev_version = SemVer{}
	u.prev_epoch = 0
	u.prev_digest = inspect.Digest{}
	u.has_prev = false
	u.cur_state = .rolled_back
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
	ctx.check() or {
		errors.destroy_error(err)
		return errors.new_literal(err_canceled, .canceled, 'update stage_only canceled')
	}
	pkg.validate()!
	u.mtx.lock()
	defer {
		u.mtx.unlock()
	}
	u.verify_release_locked(pkg, artifact_bytes)!
	new_highest := if pkg.security_epoch > u.highest_seen_epoch {
		pkg.security_epoch
	} else {
		u.highest_seen_epoch
	}
	u.append_record_locked(JournalSlotRecord{
		tag:                u8(1)
		version:            pkg.version
		epoch:              pkg.security_epoch
		highest_seen_epoch: new_highest
		prev_version:       u.cur_version
		prev_epoch:         u.cur_epoch
		has_prev:           true
		digest:             pkg.artifact_digest
		prev_digest:        u.cur_digest
	})!
}

// recover replays the persistent journal and deterministically restores the last committed slot and consumed tickets.
// Error-atomic: any replay or decode error leaves live updater state and consumed_tickets untouched.
pub fn (mut u Updater) recover() !RecoveryReport {
	if u.closed {
		return errors.new_literal(err_closed, .closed, 'updater is closed')
	}
	if !u.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized updater')
	}
	u.mtx.lock()
	defer {
		u.mtx.unlock()
	}
	mut new_tickets := []string{cap: 16}
	unsafe { new_tickets.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok && new_tickets.cap > 0 {
			unsafe { new_tickets.free() }
		}
	}

	mut cur_v := u.init_version
	mut cur_e := u.init_epoch
	mut cur_d := u.init_digest
	mut highest := u.init_epoch
	mut journal_highest := u64(0)
	mut prev_v := SemVer{}
	mut prev_e := u64(0)
	mut prev_d := inspect.Digest{}
	mut has_prev := false
	mut last_stable_state := UpdateState.idle
	mut trailing_incomplete := false
	mut count := u64(0)

	mut cursor := u.jrn.replay_from(1) or {
		errors.destroy_error(err)
		return errors.new_literal(err_journal_failed, .unavailable, 'failed to open journal replay cursor')
	}
	for {
		mut rec, has := cursor.next(&u.bg_ctx, mut u.jrn) or {
			cursor.destroy()
			errors.destroy_error(err)
			return errors.new_literal(err_journal_failed, .corrupt, 'journal replay failed')
		}
		if !has {
			break
		}
		count++
		decoded := decode_journal_record(rec.payload_view()) or {
			rec.destroy()
			cursor.destroy()
			errors.destroy_error(err)
			return errors.new_literal(err_journal_failed, .corrupt, 'corrupt updater journal record')
		}
		rec.destroy()
		if decoded.tag == u8(1) || decoded.tag == u8(2) || decoded.tag == u8(3) {
			trailing_incomplete = true
		} else if decoded.tag == u8(4) {
			if decoded.epoch < journal_highest {
				if decoded.ticket_id.len > 0 {
					unsafe { decoded.ticket_id.free() }
				}
				cursor.destroy()
				return errors.new_literal(err_journal_failed, .corrupt, 'commit journal record violates monotonic epoch')
			}
			trailing_incomplete = false
			last_stable_state = .committed
			cur_v = decoded.version
			cur_e = decoded.epoch
			cur_d = decoded.digest
			if decoded.highest_seen_epoch > journal_highest {
				journal_highest = decoded.highest_seen_epoch
			}
			if decoded.highest_seen_epoch > highest {
				highest = decoded.highest_seen_epoch
			}
			has_prev = decoded.has_prev
			prev_v = decoded.prev_version
			prev_e = decoded.prev_epoch
			prev_d = decoded.prev_digest
		} else if decoded.tag == u8(5) {
			trailing_incomplete = false
			last_stable_state = .rolled_back
			cur_v = decoded.version
			cur_e = decoded.epoch
			cur_d = decoded.digest
			if decoded.highest_seen_epoch > journal_highest {
				journal_highest = decoded.highest_seen_epoch
			}
			if decoded.highest_seen_epoch > highest {
				highest = decoded.highest_seen_epoch
			}
			has_prev = decoded.has_prev
			prev_v = decoded.prev_version
			prev_e = decoded.prev_epoch
			prev_d = decoded.prev_digest
			if decoded.ticket_id != '' {
				mut seen := false
				for tid in new_tickets {
					if tid == decoded.ticket_id {
						seen = true
						break
					}
				}
				if !seen {
					new_tickets << decoded.ticket_id.clone()
				}
			}
		} else {
			if decoded.ticket_id.len > 0 {
				unsafe { decoded.ticket_id.free() }
			}
			cursor.destroy()
			return errors.new_literal(err_journal_failed, .corrupt, 'unknown updater journal record tag')
		}
		if decoded.ticket_id.len > 0 {
			unsafe { decoded.ticket_id.free() }
		}
	}
	cursor.destroy()
	if u.consumed_tickets.cap > 0 {
		unsafe { u.consumed_tickets.free() }
	}
	u.consumed_tickets = new_tickets
	ok = true
	u.cur_version = cur_v
	u.cur_epoch = cur_e
	u.cur_digest = cur_d
	u.highest_seen_epoch = highest
	u.prev_version = prev_v
	u.prev_epoch = prev_e
	u.prev_digest = prev_d
	u.has_prev = has_prev
	u.cur_state = last_stable_state
	return RecoveryReport{
		recovered_state:         last_stable_state
		active_version:          cur_v
		active_epoch:            cur_e
		highest_seen_epoch:      highest
		journal_records:         count
		fallback_triggered:      trailing_incomplete
		owns_secure_boot_anchor: false
	}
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
