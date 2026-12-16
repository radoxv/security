// Module policy implements the V6 `security.policy` surface: immutable,
// versioned RBAC/tenant/issuer authorization PolicySet evaluation with
// default-deny, explicit-deny dominance, strict issuer and tenant isolation,
// segment-boundary resource matching, trusted clock expiry, and auditable Decisions.
module policy

import base.errors
import inspect
import observe
import security

// Local stable error codes for module security.policy (120700..120799).
pub const err_invalid_config = 120701
pub const err_uninitialized = 120702
pub const err_invalid_input = 120703
pub const err_limit_exceeded = 120704
pub const err_duplicate_rule = 120705

// SubjectMatchKind explicitly defines how PolicyRule matches Principal.subject.
pub enum SubjectMatchKind {
	unset
	exact_subject
	any_authenticated_in_tenant
}

// RoleMatchKind explicitly defines how PolicyRule matches Principal.roles.
pub enum RoleMatchKind {
	unset
	exact_role
	any_role
}

// PolicyVersion identifies an immutable policy revision (id non-empty, revision > 0).
pub struct PolicyVersion {
pub:
	id       string
	revision u64
}

// validate rejects empty id or zero revision fail-closed.
pub fn (v PolicyVersion) validate() ! {
	if v.id == '' || v.revision == 0 || !observe.is_valid_utf8(v.id) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid policy version')
	}
}

// PolicyRule declares one issuer- and tenant-bound allow or deny authorization rule.
// Explicit .deny always overrides .allow regardless of slice order.
pub struct PolicyRule {
pub:
	id              string
	effect          security.DecisionEffect
	issuer          string
	tenant_id       string
	subject_match   SubjectMatchKind
	subject         string
	role_match      RoleMatchKind
	required_role   string
	action_verb     string
	resource_kind   string
	resource_prefix string
	not_after_unix  i64
}

// validate rejects .unset enums, empty/wildcard issuer or tenant, mismatched subject/role args, or non-canonical prefix.
pub fn (r PolicyRule) validate() ! {
	if r.id == '' || r.effect == .unset || r.issuer == '' || r.issuer == '*' || r.tenant_id == ''
		|| r.tenant_id == '*' || r.subject_match == .unset || r.role_match == .unset
		|| r.action_verb == '' || r.resource_kind == ''
		|| !security.is_canonical_path(r.resource_prefix) || r.not_after_unix < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid policy rule')
	}
	if r.subject_match == .exact_subject && r.subject == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'exact_subject requires non-empty subject')
	}
	if r.subject_match == .any_authenticated_in_tenant && r.subject != '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'any_authenticated_in_tenant requires empty subject')
	}
	if r.role_match == .exact_role && r.required_role == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'exact_role requires non-empty required_role')
	}
	if r.role_match == .any_role && r.required_role != '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'any_role requires empty required_role')
	}
}

// PolicyLimits bounds the rule count and principal role count accepted by PolicySet.
pub struct PolicyLimits {
pub:
	max_rules               int
	max_roles_per_principal int
}

// validate rejects non-positive policy limits fail-closed.
pub fn (l PolicyLimits) validate() ! {
	if l.max_rules <= 0 || l.max_roles_per_principal <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'policy limits must be positive')
	}
}

// Adaptive cutoff: R <= 32 uses effect-partitioned linear scan (zero index
// memory and build overhead); R > 32 builds an immutable bitmap inverted index
// (falling back to linear scan if safety caps are exceeded).
const bitmap_index_threshold = 32
const sparse_posting_max = 8
const sparse_min_word_span = 3
const max_index_rules = 1_000_000
const max_index_words = 33_554_432
const max_index_postings = 67_108_864
const stack_slot_cap = 16

const slot_single = u8(0)
const slot_sparse = u8(1)
const slot_dense = u8(2)
const slot_all = u8(3)

const fnv1a_offset = u64(14695981039346656037)
const fnv1a_prime = u64(1099511628211)
const hash_mix_mul = u64(0xff51afd7ed558ccd)

const debruijn64_mul = u64(0x03f79d71b4cb0a89)
const debruijn64_tab = [
	u8(0),
	1,
	48,
	2,
	57,
	49,
	28,
	3,
	61,
	58,
	50,
	42,
	38,
	29,
	17,
	4,
	62,
	55,
	59,
	36,
	53,
	51,
	43,
	22,
	45,
	39,
	33,
	30,
	24,
	18,
	12,
	5,
	63,
	47,
	56,
	27,
	60,
	41,
	37,
	16,
	54,
	35,
	52,
	21,
	44,
	32,
	23,
	11,
	46,
	26,
	40,
	15,
	34,
	20,
	31,
	10,
	25,
	14,
	19,
	9,
	13,
	8,
	7,
	6,
]!

struct StrSlotEntry {
	hash u64
	key  string // borrowed immutable view of PolicySet.rules[i].<field>; freed with PolicySet.rules
	slot i32    // 1-based slot ID into PolicyIndex.metas; 0 = empty
}

struct StrSlotTable {
mut:
	entries []StrSlotEntry
	mask    u64
	count   int
}

struct SlotMeta {
	offset  i32 // slot_single: rule_idx; slot_sparse: postings offset; slot_dense: words offset
	count   i32
	lo_word i32
	hi_word i32
	kind    u8
}

struct PolicyIndex {
mut:
	active         bool
	num_words      int
	by_issuer      StrSlotTable
	by_tenant      StrSlotTable
	by_action      StrSlotTable
	by_kind        StrSlotTable
	by_subject     StrSlotTable
	by_role        StrSlotTable
	by_prefix      StrSlotTable
	subj_wild_slot i32
	role_wild_slot i32
	pfx_root_slot  i32
	max_prefix_len int
	metas          []SlotMeta
	postings       []u32
	words          []u64
}

// PolicySet is an immutable, versioned, SHA-256 digested authorization rule bundle.
// Single owner; call destroy() idempotently under -gc none.
// Safe for concurrent read-only authorize() calls while alive.
pub struct PolicySet {
mut:
	ver         PolicyVersion
	limits      PolicyLimits
	rules       []PolicyRule // partitioned: [0..deny_count) .deny sorted by id, [deny_count..len) .allow sorted by id
	deny_count  int
	idx         PolicyIndex
	set_digest  inspect.Digest
	initialized bool
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

@[inline]
fn ctz64(x u64) int {
	return int(debruijn64_tab[int(((x & (u64(0) - x)) * debruijn64_mul) >> 58)])
}

@[inline]
fn mix64(h u64) u64 {
	mut x := h ^ (h >> 33)
	x *= hash_mix_mul
	x ^= x >> 33
	return x
}

@[inline]
fn hash_str(s string) u64 {
	mut h := fnv1a_offset
	for i := 0; i < s.len; i++ {
		h = (h ^ u64(s[i])) * fnv1a_prime
	}
	return mix64(h)
}

@[inline]
fn str_eq_prefix(key string, full string, plen int) bool {
	if key.len != plen {
		return false
	}
	for i := 0; i < plen; i++ {
		if key[i] != full[i] {
			return false
		}
	}
	return true
}

// canonical_path_contains checks segment-boundary containment on inputs already validated by security.is_canonical_path.
@[inline]
fn canonical_path_contains(parent string, child string) bool {
	if parent.len == 1 {
		return true
	}
	if child.len < parent.len {
		return false
	}
	for i := 0; i < parent.len; i++ {
		if child[i] != parent[i] {
			return false
		}
	}
	return child.len == parent.len || child[parent.len] == `/`
}

fn new_str_slot_table(init_cap int) StrSlotTable {
	mut cap := 4
	for cap < init_cap {
		cap *= 2
	}
	mut entries := []StrSlotEntry{len: cap, cap: cap}
	return StrSlotTable{
		entries: entries
		mask:    u64(cap - 1)
		count:   0
	}
}

fn (mut t StrSlotTable) destroy() {
	if t.entries.cap > 0 {
		unsafe { t.entries.free() }
	}
	t.entries = []StrSlotEntry{}
	t.mask = 0
	t.count = 0
}

fn (mut t StrSlotTable) grow() {
	new_cap := t.entries.len * 2
	new_mask := u64(new_cap - 1)
	mut new_entries := []StrSlotEntry{len: new_cap, cap: new_cap}
	for e in t.entries {
		if e.slot == 0 {
			continue
		}
		mut pos := e.hash & new_mask
		for new_entries[int(pos)].slot != 0 {
			pos = (pos + 1) & new_mask
		}
		new_entries[int(pos)] = e
	}
	unsafe { t.entries.free() }
	t.entries = new_entries
	t.mask = new_mask
}

fn (mut t StrSlotTable) get_or_insert(key string, next_slot i32) (i32, bool) {
	if (t.count + 1) * 2 > t.entries.len {
		t.grow()
	}
	h := hash_str(key)
	mut pos := h & t.mask
	for {
		e := t.entries[int(pos)]
		if e.slot == 0 {
			t.entries[int(pos)] = StrSlotEntry{
				hash: h
				key:  key
				slot: next_slot
			}
			t.count++
			return next_slot, true
		}
		if e.hash == h && e.key == key {
			return e.slot, false
		}
		pos = (pos + 1) & t.mask
	}
	return 0, false
}

@[inline]
fn (t &StrSlotTable) get(key string) i32 {
	if t.count == 0 {
		return 0
	}
	h := hash_str(key)
	mut pos := h & t.mask
	for {
		e := t.entries[int(pos)]
		if e.slot == 0 {
			return 0
		}
		if e.hash == h && e.key == key {
			return e.slot
		}
		pos = (pos + 1) & t.mask
	}
	return 0
}

@[inline]
fn (t &StrSlotTable) get_prefix_hashed(path string, plen int, h u64) i32 {
	if t.count == 0 {
		return 0
	}
	mut pos := h & t.mask
	for {
		e := t.entries[int(pos)]
		if e.slot == 0 {
			return 0
		}
		if e.hash == h && str_eq_prefix(e.key, path, plen) {
			return e.slot
		}
		pos = (pos + 1) & t.mask
	}
	return 0
}

fn (mut idx PolicyIndex) destroy() {
	if !idx.active {
		return
	}
	idx.active = false
	idx.by_issuer.destroy()
	idx.by_tenant.destroy()
	idx.by_action.destroy()
	idx.by_kind.destroy()
	idx.by_subject.destroy()
	idx.by_role.destroy()
	idx.by_prefix.destroy()
	if idx.metas.cap > 0 {
		unsafe { idx.metas.free() }
	}
	if idx.postings.cap > 0 {
		unsafe { idx.postings.free() }
	}
	if idx.words.cap > 0 {
		unsafe { idx.words.free() }
	}
	idx = PolicyIndex{}
}

fn merge_sort_rule_idxs(rules []PolicyRule, mut idxs []int) {
	n := idxs.len
	if n <= 1 {
		return
	}
	mut tmp := []int{len: n, cap: n}
	defer {
		unsafe { tmp.free() }
	}
	for start := 0; start < n; start += 16 {
		end := if start + 16 < n { start + 16 } else { n }
		for i := start + 1; i < end; i++ {
			key_idx := idxs[i]
			key_id := rules[key_idx].id
			mut j := i - 1
			for j >= start && rules[idxs[j]].id > key_id {
				idxs[j + 1] = idxs[j]
				j--
			}
			idxs[j + 1] = key_idx
		}
	}
	mut width := 16
	for width < n {
		step := width * 2
		for left := 0; left < n; left += step {
			mid := if left + width < n { left + width } else { n }
			right := if left + step < n { left + step } else { n }
			mut i := left
			mut j := mid
			mut dst := left
			for i < mid && j < right {
				if rules[idxs[i]].id <= rules[idxs[j]].id {
					tmp[dst] = idxs[i]
					i++
				} else {
					tmp[dst] = idxs[j]
					j++
				}
				dst++
			}
			for i < mid {
				tmp[dst] = idxs[i]
				i++
				dst++
			}
			for j < right {
				tmp[dst] = idxs[j]
				j++
				dst++
			}
			for k := left; k < right; k++ {
				idxs[k] = tmp[k]
			}
		}
		width *= 2
	}
}

fn build_policy_index(rules []PolicyRule) PolicyIndex {
	return build_policy_index_with_caps(rules, max_index_rules, max_index_words, max_index_postings)
}

fn build_policy_index_with_caps(rules []PolicyRule, rules_cap int, words_cap int, postings_cap int) PolicyIndex {
	n := rules.len
	if n <= bitmap_index_threshold || n > rules_cap {
		return PolicyIndex{}
	}
	num_words := (n + 63) / 64
	mut idx := PolicyIndex{
		active:     true
		num_words:  num_words
		by_issuer:  new_str_slot_table(4)
		by_tenant:  new_str_slot_table(8)
		by_action:  new_str_slot_table(8)
		by_kind:    new_str_slot_table(8)
		by_subject: new_str_slot_table(16)
		by_role:    new_str_slot_table(8)
		by_prefix:  new_str_slot_table(16)
	}

	max_slots := n * 7 + 4
	mut counts := []int{len: max_slots, cap: max_slots}
	mut first_r := []int{len: max_slots, cap: max_slots}
	mut last_r := []int{len: max_slots, cap: max_slots}
	mut rule_slots := []i32{len: n * 7, cap: n * 7}
	defer {
		unsafe {
			counts.free()
			first_r.free()
			last_r.free()
			rule_slots.free()
		}
	}

	mut next_slot := i32(1)
	mut max_pfx_len := 0
	for i := 0; i < n; i++ {
		r := &rules[i]
		base := i * 7

		s_iss, ins_iss := idx.by_issuer.get_or_insert(r.issuer, next_slot)
		if ins_iss {
			counts[s_iss] = 1
			first_r[s_iss] = i
			last_r[s_iss] = i
			next_slot++
		} else {
			counts[s_iss]++
			last_r[s_iss] = i
		}
		rule_slots[base + 0] = s_iss

		s_ten, ins_ten := idx.by_tenant.get_or_insert(r.tenant_id, next_slot)
		if ins_ten {
			counts[s_ten] = 1
			first_r[s_ten] = i
			last_r[s_ten] = i
			next_slot++
		} else {
			counts[s_ten]++
			last_r[s_ten] = i
		}
		rule_slots[base + 1] = s_ten

		s_act, ins_act := idx.by_action.get_or_insert(r.action_verb, next_slot)
		if ins_act {
			counts[s_act] = 1
			first_r[s_act] = i
			last_r[s_act] = i
			next_slot++
		} else {
			counts[s_act]++
			last_r[s_act] = i
		}
		rule_slots[base + 2] = s_act

		s_knd, ins_knd := idx.by_kind.get_or_insert(r.resource_kind, next_slot)
		if ins_knd {
			counts[s_knd] = 1
			first_r[s_knd] = i
			last_r[s_knd] = i
			next_slot++
		} else {
			counts[s_knd]++
			last_r[s_knd] = i
		}
		rule_slots[base + 3] = s_knd

		mut s_sub := i32(0)
		if r.subject_match == .any_authenticated_in_tenant {
			if idx.subj_wild_slot == 0 {
				idx.subj_wild_slot = next_slot
				counts[next_slot] = 1
				first_r[next_slot] = i
				last_r[next_slot] = i
				next_slot++
			} else {
				counts[idx.subj_wild_slot]++
				last_r[idx.subj_wild_slot] = i
			}
			s_sub = idx.subj_wild_slot
		} else {
			s_s, ins_s := idx.by_subject.get_or_insert(r.subject, next_slot)
			if ins_s {
				counts[s_s] = 1
				first_r[s_s] = i
				last_r[s_s] = i
				next_slot++
			} else {
				counts[s_s]++
				last_r[s_s] = i
			}
			s_sub = s_s
		}
		rule_slots[base + 4] = s_sub

		mut s_rol := i32(0)
		if r.role_match == .any_role {
			if idx.role_wild_slot == 0 {
				idx.role_wild_slot = next_slot
				counts[next_slot] = 1
				first_r[next_slot] = i
				last_r[next_slot] = i
				next_slot++
			} else {
				counts[idx.role_wild_slot]++
				last_r[idx.role_wild_slot] = i
			}
			s_rol = idx.role_wild_slot
		} else {
			s_r, ins_r := idx.by_role.get_or_insert(r.required_role, next_slot)
			if ins_r {
				counts[s_r] = 1
				first_r[s_r] = i
				last_r[s_r] = i
				next_slot++
			} else {
				counts[s_r]++
				last_r[s_r] = i
			}
			s_rol = s_r
		}
		rule_slots[base + 5] = s_rol

		mut s_pfx := i32(0)
		if r.resource_prefix == '/' {
			if idx.pfx_root_slot == 0 {
				idx.pfx_root_slot = next_slot
				counts[next_slot] = 1
				first_r[next_slot] = i
				last_r[next_slot] = i
				next_slot++
			} else {
				counts[idx.pfx_root_slot]++
				last_r[idx.pfx_root_slot] = i
			}
			s_pfx = idx.pfx_root_slot
		} else {
			if r.resource_prefix.len > max_pfx_len {
				max_pfx_len = r.resource_prefix.len
			}
			s_p, ins_p := idx.by_prefix.get_or_insert(r.resource_prefix, next_slot)
			if ins_p {
				counts[s_p] = 1
				first_r[s_p] = i
				last_r[s_p] = i
				next_slot++
			} else {
				counts[s_p]++
				last_r[s_p] = i
			}
			s_pfx = s_p
		}
		rule_slots[base + 6] = s_pfx
	}
	idx.max_prefix_len = max_pfx_len

	total_slots := int(next_slot)
	mut metas := []SlotMeta{len: total_slots, cap: total_slots}
	mut total_postings := 0
	mut total_words := 0
	for s := 1; s < total_slots; s++ {
		c := counts[s]
		lo_w := first_r[s] / 64
		hi_w := last_r[s] / 64
		wlen := hi_w - lo_w + 1
		if c == n {
			metas[s] = SlotMeta{
				offset:  0
				count:   i32(c)
				lo_word: 0
				hi_word: i32(num_words - 1)
				kind:    slot_all
			}
		} else if c == 1 {
			metas[s] = SlotMeta{
				offset:  i32(first_r[s])
				count:   1
				lo_word: i32(lo_w)
				hi_word: i32(hi_w)
				kind:    slot_single
			}
		} else if c <= sparse_posting_max && wlen >= sparse_min_word_span {
			if total_postings > postings_cap - c {
				unsafe { metas.free() }
				idx.destroy()
				return PolicyIndex{}
			}
			metas[s] = SlotMeta{
				offset:  i32(total_postings)
				count:   i32(c)
				lo_word: i32(lo_w)
				hi_word: i32(hi_w)
				kind:    slot_sparse
			}
			total_postings += c
		} else {
			if total_words > words_cap - wlen {
				unsafe { metas.free() }
				idx.destroy()
				return PolicyIndex{}
			}
			metas[s] = SlotMeta{
				offset:  i32(total_words)
				count:   i32(c)
				lo_word: i32(lo_w)
				hi_word: i32(hi_w)
				kind:    slot_dense
			}
			total_words += wlen
		}
	}

	mut postings := []u32{len: total_postings, cap: total_postings}
	mut words := []u64{len: total_words, cap: total_words}
	mut cursors := []int{len: total_slots, cap: total_slots}
	defer {
		unsafe { cursors.free() }
	}
	for s := 1; s < total_slots; s++ {
		if metas[s].kind == slot_sparse {
			cursors[s] = int(metas[s].offset)
		}
	}
	for i := 0; i < n; i++ {
		w_idx := i / 64
		bit := u64(1) << u64(i & 63)
		base := i * 7
		for d := 0; d < 7; d++ {
			s := rule_slots[base + d]
			m := metas[s]
			if m.kind == slot_dense {
				words[int(m.offset) + (w_idx - int(m.lo_word))] |= bit
			} else if m.kind == slot_sparse {
				postings[cursors[s]] = u32(i)
				cursors[s]++
			}
		}
	}

	idx.metas = metas
	idx.postings = postings
	idx.words = words
	return idx
}

fn write_u64_be(mut dst []u8, pos int, v u64) int {
	for i := 0; i < 8; i++ {
		dst[pos + i] = u8((v >> u64((7 - i) * 8)) & 0xff)
	}
	return pos + 8
}

fn write_u32_be(mut dst []u8, pos int, v u32) int {
	for i := 0; i < 4; i++ {
		dst[pos + i] = u8((v >> u32((3 - i) * 8)) & 0xff)
	}
	return pos + 4
}

fn write_len_str(mut dst []u8, pos int, s string) int {
	mut p := write_u32_be(mut dst, pos, u32(s.len))
	for i := 0; i < s.len; i++ {
		dst[p + i] = s[i]
	}
	return p + s.len
}

fn compute_policy_digest(ver PolicyVersion, rules []PolicyRule, sorted_idxs []int) inspect.Digest {
	tag := 'security.policy.set.v1'
	mut total := tag.len + 4 + ver.id.len + 8 + 4
	for idx in sorted_idxs {
		r := &rules[idx]
		total += (4 + r.id.len) + 1 + (4 + r.issuer.len) + (4 + r.tenant_id.len) + 1 +
			(4 + r.subject.len) + 1 + (4 + r.required_role.len) + (4 + r.action_verb.len) +
			(4 + r.resource_kind.len) + (4 + r.resource_prefix.len) + 8
	}
	mut buf := []u8{len: total, cap: total}
	defer {
		unsafe { buf.free() }
	}
	mut p := 0
	for i := 0; i < tag.len; i++ {
		buf[p] = tag[i]
		p++
	}
	p = write_len_str(mut buf, p, ver.id)
	p = write_u64_be(mut buf, p, ver.revision)
	p = write_u32_be(mut buf, p, u32(sorted_idxs.len))
	for idx in sorted_idxs {
		r := &rules[idx]
		p = write_len_str(mut buf, p, r.id)
		buf[p] = u8(r.effect)
		p++
		p = write_len_str(mut buf, p, r.issuer)
		p = write_len_str(mut buf, p, r.tenant_id)
		buf[p] = u8(r.subject_match)
		p++
		p = write_len_str(mut buf, p, r.subject)
		buf[p] = u8(r.role_match)
		p++
		p = write_len_str(mut buf, p, r.required_role)
		p = write_len_str(mut buf, p, r.action_verb)
		p = write_len_str(mut buf, p, r.resource_kind)
		p = write_len_str(mut buf, p, r.resource_prefix)
		p = write_u64_be(mut buf, p, u64(r.not_after_unix))
	}
	return inspect.sha256_bytes(buf)
}

// new_policy_set constructs an immutable validated PolicySet with order-independent length-prefixed SHA-256 digest.
pub fn new_policy_set(ver PolicyVersion, rules []PolicyRule, limits PolicyLimits) !PolicySet {
	ver.validate()!
	limits.validate()!
	if rules.len > limits.max_rules {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rule count exceeds max_rules')
	}
	for r in rules {
		r.validate()!
	}
	mut idxs := []int{len: rules.len, cap: rules.len}
	defer {
		unsafe { idxs.free() }
	}
	for i := 0; i < rules.len; i++ {
		idxs[i] = i
	}
	merge_sort_rule_idxs(rules, mut idxs)
	for i := 1; i < idxs.len; i++ {
		if rules[idxs[i]].id == rules[idxs[i - 1]].id {
			return errors.new_literal(err_duplicate_rule, .conflict, 'duplicate policy rule id')
		}
	}
	digest := compute_policy_digest(ver, rules, idxs)
	mut deny_count := 0
	for idx in idxs {
		if rules[idx].effect == .deny {
			deny_count++
		}
	}
	mut cloned_rules := []PolicyRule{len: rules.len, cap: rules.len}
	mut dpos := 0
	mut apos := deny_count
	for idx in idxs {
		r := rules[idx]
		cloned := PolicyRule{
			id:              clone_str(r.id)
			effect:          r.effect
			issuer:          clone_str(r.issuer)
			tenant_id:       clone_str(r.tenant_id)
			subject_match:   r.subject_match
			subject:         clone_str(r.subject)
			role_match:      r.role_match
			required_role:   clone_str(r.required_role)
			action_verb:     clone_str(r.action_verb)
			resource_kind:   clone_str(r.resource_kind)
			resource_prefix: clone_str(r.resource_prefix)
			not_after_unix:  r.not_after_unix
		}
		if r.effect == .deny {
			cloned_rules[dpos] = cloned
			dpos++
		} else {
			cloned_rules[apos] = cloned
			apos++
		}
	}
	index := build_policy_index(cloned_rules)
	return PolicySet{
		ver:         PolicyVersion{
			id:       clone_str(ver.id)
			revision: ver.revision
		}
		limits:      limits
		rules:       cloned_rules
		deny_count:  deny_count
		idx:         index
		set_digest:  digest
		initialized: true
	}
}

// is_valid reports whether ps is initialized.
pub fn (ps &PolicySet) is_valid() bool {
	return ps.initialized
}

// version returns a borrowed view of ps's PolicyVersion.
pub fn (ps &PolicySet) version() PolicyVersion {
	return ps.ver
}

// digest returns the order-independent canonical SHA-256 digest of ps.
pub fn (ps &PolicySet) digest() inspect.Digest {
	return ps.set_digest
}

// rule_count returns the number of rules in ps.
pub fn (ps &PolicySet) rule_count() int {
	return if ps.initialized { ps.rules.len } else { 0 }
}

// destroy releases all owned rules, index tables, and version strings idempotently under -gc none.
pub fn (mut ps PolicySet) destroy() {
	if !ps.initialized {
		return
	}
	ps.initialized = false
	// Free index tables first because StrSlotEntry.key borrows ps.rules strings.
	ps.idx.destroy()
	ps.deny_count = 0
	if ps.ver.id.len > 0 {
		unsafe { ps.ver.id.free() }
	}
	ps.ver = PolicyVersion{}
	for i := 0; i < ps.rules.len; i++ {
		if ps.rules[i].id.len > 0 {
			unsafe { ps.rules[i].id.free() }
		}
		if ps.rules[i].issuer.len > 0 {
			unsafe { ps.rules[i].issuer.free() }
		}
		if ps.rules[i].tenant_id.len > 0 {
			unsafe { ps.rules[i].tenant_id.free() }
		}
		if ps.rules[i].subject.len > 0 {
			unsafe { ps.rules[i].subject.free() }
		}
		if ps.rules[i].required_role.len > 0 {
			unsafe { ps.rules[i].required_role.free() }
		}
		if ps.rules[i].action_verb.len > 0 {
			unsafe { ps.rules[i].action_verb.free() }
		}
		if ps.rules[i].resource_kind.len > 0 {
			unsafe { ps.rules[i].resource_kind.free() }
		}
		if ps.rules[i].resource_prefix.len > 0 {
			unsafe { ps.rules[i].resource_prefix.free() }
		}
	}
	if ps.rules.cap > 0 {
		unsafe { ps.rules.free() }
	}
	ps.rules = []PolicyRule{}
}

// PolicyRequest carries the authenticated principal, action, and resource for evaluation.
pub struct PolicyRequest {
pub:
	principal security.Principal
	action    security.Action
	resource  security.ResourceRef
}

// validate verifies principal, action, and resource fail-closed.
pub fn (req PolicyRequest) validate() ! {
	req.principal.validate()!
	req.action.validate()!
	req.resource.validate()!
}

@[inline]
fn rule_matches_request(r &PolicyRule, req &PolicyRequest, now i64) bool {
	if r.not_after_unix != 0 && now > r.not_after_unix {
		return false
	}
	if r.issuer != req.principal.issuer || r.tenant_id != req.principal.tenant_id {
		return false
	}
	if r.subject_match == .exact_subject && r.subject != req.principal.subject {
		return false
	}
	if r.role_match == .exact_role && r.required_role !in req.principal.roles {
		return false
	}
	if r.action_verb != req.action.verb || r.resource_kind != req.resource.kind {
		return false
	}
	return canonical_path_contains(r.resource_prefix, req.resource.path)
}

@[inline]
fn full_word_mask(n int, w int) u64 {
	rem := n - w * 64
	if rem <= 0 {
		return 0
	}
	if rem >= 64 {
		return ~u64(0)
	}
	return (u64(1) << u64(rem)) - 1
}

@[inline]
fn slot_word(idx &PolicyIndex, n int, meta SlotMeta, w int) u64 {
	if meta.kind == slot_all {
		return full_word_mask(n, w)
	}
	if w < int(meta.lo_word) || w > int(meta.hi_word) {
		return 0
	}
	if meta.kind == slot_dense {
		return idx.words[int(meta.offset) + (w - int(meta.lo_word))]
	}
	if meta.kind == slot_single {
		return u64(1) << u64(int(meta.offset) & 63)
	}
	mut mask := u64(0)
	start := int(meta.offset)
	end := start + int(meta.count)
	for k := start; k < end; k++ {
		r_idx := int(idx.postings[k])
		rw := r_idx / 64
		if rw == w {
			mask |= u64(1) << u64(r_idx & 63)
		} else if rw > w {
			break
		}
	}
	return mask
}

@[inline]
fn eval_linear(ps &PolicySet, req &PolicyRequest, now i64) int {
	for i := 0; i < ps.rules.len; i++ {
		if rule_matches_request(&ps.rules[i], req, now) {
			return i
		}
	}
	return -1
}

fn eval_sparse_slot(ps &PolicySet, meta SlotMeta, req &PolicyRequest, now i64) int {
	if meta.kind == slot_single {
		r_idx := int(meta.offset)
		return if rule_matches_request(&ps.rules[r_idx], req, now) { r_idx } else { -1 }
	}
	start := int(meta.offset)
	end := start + int(meta.count)
	for k := start; k < end; k++ {
		r_idx := int(ps.idx.postings[k])
		if rule_matches_request(&ps.rules[r_idx], req, now) {
			return r_idx
		}
	}
	return -1
}

fn eval_bitmap(ps &PolicySet, req &PolicyRequest, now i64) int {
	idx := &ps.idx
	n := ps.rules.len

	s_iss := idx.by_issuer.get(req.principal.issuer)
	if s_iss == 0 {
		return -1
	}
	s_ten := idx.by_tenant.get(req.principal.tenant_id)
	if s_ten == 0 {
		return -1
	}
	s_act := idx.by_action.get(req.action.verb)
	if s_act == 0 {
		return -1
	}
	s_knd := idx.by_kind.get(req.resource.kind)
	if s_knd == 0 {
		return -1
	}

	m_iss := idx.metas[s_iss]
	m_ten := idx.metas[s_ten]
	m_act := idx.metas[s_act]
	m_knd := idx.metas[s_knd]

	mut best_sp := i32(0)
	mut best_sp_cnt := i32(1 << 29)
	if m_iss.kind <= slot_sparse && m_iss.count < best_sp_cnt {
		best_sp = s_iss
		best_sp_cnt = m_iss.count
	}
	if m_ten.kind <= slot_sparse && m_ten.count < best_sp_cnt {
		best_sp = s_ten
		best_sp_cnt = m_ten.count
	}
	if m_act.kind <= slot_sparse && m_act.count < best_sp_cnt {
		best_sp = s_act
		best_sp_cnt = m_act.count
	}
	if m_knd.kind <= slot_sparse && m_knd.count < best_sp_cnt {
		best_sp = s_knd
		best_sp_cnt = m_knd.count
	}

	s_sub_w := idx.subj_wild_slot
	s_sub_e := idx.by_subject.get(req.principal.subject)
	if s_sub_w == 0 && s_sub_e == 0 {
		return -1
	}
	if s_sub_w == 0 {
		m_se := idx.metas[s_sub_e]
		if m_se.kind <= slot_sparse && m_se.count < best_sp_cnt {
			best_sp = s_sub_e
			best_sp_cnt = m_se.count
		}
	}
	if best_sp != 0 {
		return eval_sparse_slot(ps, idx.metas[best_sp], req, now)
	}

	mut lo_w := int(m_iss.lo_word)
	if int(m_ten.lo_word) > lo_w {
		lo_w = int(m_ten.lo_word)
	}
	if int(m_act.lo_word) > lo_w {
		lo_w = int(m_act.lo_word)
	}
	if int(m_knd.lo_word) > lo_w {
		lo_w = int(m_knd.lo_word)
	}
	mut hi_w := int(m_iss.hi_word)
	if int(m_ten.hi_word) < hi_w {
		hi_w = int(m_ten.hi_word)
	}
	if int(m_act.hi_word) < hi_w {
		hi_w = int(m_act.hi_word)
	}
	if int(m_knd.hi_word) < hi_w {
		hi_w = int(m_knd.hi_word)
	}
	if lo_w > hi_w {
		return -1
	}

	mut sub_all := false
	mut m_sub_w := SlotMeta{}
	mut m_sub_e := SlotMeta{}
	mut sub_lo := idx.num_words
	mut sub_hi := -1
	if s_sub_w != 0 {
		m_sub_w = idx.metas[s_sub_w]
		if m_sub_w.kind == slot_all {
			sub_all = true
		}
		sub_lo = int(m_sub_w.lo_word)
		sub_hi = int(m_sub_w.hi_word)
	}
	if s_sub_e != 0 {
		m_sub_e = idx.metas[s_sub_e]
		if m_sub_e.kind == slot_all {
			sub_all = true
		}
		if int(m_sub_e.lo_word) < sub_lo {
			sub_lo = int(m_sub_e.lo_word)
		}
		if int(m_sub_e.hi_word) > sub_hi {
			sub_hi = int(m_sub_e.hi_word)
		}
	}
	if !sub_all {
		if sub_lo > lo_w {
			lo_w = sub_lo
		}
		if sub_hi < hi_w {
			hi_w = sub_hi
		}
		if lo_w > hi_w {
			return -1
		}
	}

	s_rol_w := idx.role_wild_slot
	mut m_rol_w := SlotMeta{}
	mut rol_all := false
	if s_rol_w != 0 {
		m_rol_w = idx.metas[s_rol_w]
		if m_rol_w.kind == slot_all {
			rol_all = true
		}
	}
	mut rol_stack := [16]SlotMeta{}
	mut rol_n := 0
	mut rol_extra := []SlotMeta{}
	mut rol_extra_n := 0
	defer {
		if rol_extra.cap > 0 {
			unsafe { rol_extra.free() }
		}
	}
	if !rol_all {
		mut rol_lo := if s_rol_w != 0 { int(m_rol_w.lo_word) } else { idx.num_words }
		mut rol_hi := if s_rol_w != 0 { int(m_rol_w.hi_word) } else { -1 }
		for role in req.principal.roles {
			sr := idx.by_role.get(role)
			if sr == 0 {
				continue
			}
			mr := idx.metas[sr]
			if mr.kind == slot_all {
				rol_all = true
				break
			}
			if int(mr.lo_word) < rol_lo {
				rol_lo = int(mr.lo_word)
			}
			if int(mr.hi_word) > rol_hi {
				rol_hi = int(mr.hi_word)
			}
			if rol_n < stack_slot_cap {
				rol_stack[rol_n] = mr
			} else {
				if rol_extra.len == 0 {
					rem := req.principal.roles.len - stack_slot_cap
					rol_extra = []SlotMeta{len: rem, cap: rem}
				}
				rol_extra[rol_extra_n] = mr
				rol_extra_n++
			}
			rol_n++
		}
		if !rol_all {
			if s_rol_w == 0 && rol_n == 0 {
				return -1
			}
			if s_rol_w == 0 && rol_n == 1 && rol_stack[0].kind <= slot_sparse {
				return eval_sparse_slot(ps, rol_stack[0], req, now)
			}
			if rol_lo > lo_w {
				lo_w = rol_lo
			}
			if rol_hi < hi_w {
				hi_w = rol_hi
			}
			if lo_w > hi_w {
				return -1
			}
		}
	}

	s_pfx_r := idx.pfx_root_slot
	mut m_pfx_r := SlotMeta{}
	mut pfx_all := false
	if s_pfx_r != 0 {
		m_pfx_r = idx.metas[s_pfx_r]
		if m_pfx_r.kind == slot_all {
			pfx_all = true
		}
	}
	mut pfx_stack := [16]SlotMeta{}
	mut pfx_n := 0
	mut pfx_extra := []SlotMeta{}
	mut pfx_extra_n := 0
	defer {
		if pfx_extra.cap > 0 {
			unsafe { pfx_extra.free() }
		}
	}
	if !pfx_all {
		mut pfx_lo := if s_pfx_r != 0 { int(m_pfx_r.lo_word) } else { idx.num_words }
		mut pfx_hi := if s_pfx_r != 0 { int(m_pfx_r.hi_word) } else { -1 }
		path := req.resource.path
		if idx.max_prefix_len > 0 && path.len > 1 {
			limit := if path.len < idx.max_prefix_len { path.len } else { idx.max_prefix_len }
			mut h := (fnv1a_offset ^ u64(`/`)) * fnv1a_prime
			for i := 1; i <= limit; i++ {
				if i == path.len || path[i] == `/` {
					sp := idx.by_prefix.get_prefix_hashed(path, i, mix64(h))
					if sp != 0 {
						mp := idx.metas[sp]
						if mp.kind == slot_all {
							pfx_all = true
							break
						}
						if int(mp.lo_word) < pfx_lo {
							pfx_lo = int(mp.lo_word)
						}
						if int(mp.hi_word) > pfx_hi {
							pfx_hi = int(mp.hi_word)
						}
						if pfx_n < stack_slot_cap {
							pfx_stack[pfx_n] = mp
						} else {
							if pfx_extra.len == 0 {
								// Canonical paths have no '//' so at most (limit / 2) + 1 segments exist.
								max_extra := (limit / 2) + 1
								pfx_extra = []SlotMeta{len: max_extra, cap: max_extra}
							}
							pfx_extra[pfx_extra_n] = mp
							pfx_extra_n++
						}
						pfx_n++
					}
				}
				if i < limit {
					h = (h ^ u64(path[i])) * fnv1a_prime
				}
			}
		}
		if !pfx_all {
			if s_pfx_r == 0 && pfx_n == 0 {
				return -1
			}
			if s_pfx_r == 0 && pfx_n == 1 && pfx_stack[0].kind <= slot_sparse {
				return eval_sparse_slot(ps, pfx_stack[0], req, now)
			}
			if pfx_lo > lo_w {
				lo_w = pfx_lo
			}
			if pfx_hi < hi_w {
				hi_w = pfx_hi
			}
			if lo_w > hi_w {
				return -1
			}
		}
	}

	iss_dense := m_iss.kind == slot_dense
	ten_dense := m_ten.kind == slot_dense
	act_dense := m_act.kind == slot_dense
	knd_dense := m_knd.kind == slot_dense
	lim_r := if rol_n < stack_slot_cap { rol_n } else { stack_slot_cap }
	lim_p := if pfx_n < stack_slot_cap { pfx_n } else { stack_slot_cap }

	for w := lo_w; w <= hi_w; w++ {
		mut m := full_word_mask(n, w)
		if iss_dense {
			m &= idx.words[int(m_iss.offset) + (w - int(m_iss.lo_word))]
		}
		if ten_dense {
			m &= idx.words[int(m_ten.offset) + (w - int(m_ten.lo_word))]
		}
		if act_dense {
			m &= idx.words[int(m_act.offset) + (w - int(m_act.lo_word))]
		}
		if knd_dense {
			m &= idx.words[int(m_knd.offset) + (w - int(m_knd.lo_word))]
		}
		if m == 0 {
			continue
		}

		if !sub_all {
			mut sm := u64(0)
			if s_sub_w != 0 {
				sm = slot_word(idx, n, m_sub_w, w)
			}
			if s_sub_e != 0 {
				sm |= slot_word(idx, n, m_sub_e, w)
			}
			m &= sm
			if m == 0 {
				continue
			}
		}

		if !rol_all {
			mut rm := u64(0)
			if s_rol_w != 0 {
				rm = slot_word(idx, n, m_rol_w, w)
			}
			for k := 0; k < lim_r; k++ {
				rm |= slot_word(idx, n, rol_stack[k], w)
			}
			for k := 0; k < rol_extra_n; k++ {
				rm |= slot_word(idx, n, rol_extra[k], w)
			}
			m &= rm
			if m == 0 {
				continue
			}
		}

		if !pfx_all {
			mut pm := u64(0)
			if s_pfx_r != 0 {
				pm = slot_word(idx, n, m_pfx_r, w)
			}
			for k := 0; k < lim_p; k++ {
				pm |= slot_word(idx, n, pfx_stack[k], w)
			}
			for k := 0; k < pfx_extra_n; k++ {
				pm |= slot_word(idx, n, pfx_extra[k], w)
			}
			m &= pm
		}

		for m != 0 {
			b := ctz64(m)
			m &= m - 1
			rule_idx := w * 64 + b
			na := ps.rules[rule_idx].not_after_unix
			if na != 0 && now > na {
				continue
			}
			return rule_idx
		}
	}
	return -1
}

// authorize evaluates req against ps using trusted wall clock clk (default-deny, issuer/tenant binding, explicit-deny wins).
pub fn authorize(ps &PolicySet, req &PolicyRequest, clk observe.ClockRef) !security.Decision {
	if !ps.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized policy set')
	}
	if !clk.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid policy evaluation clock')
	}
	req.validate()!
	if req.principal.roles.len > ps.limits.max_roles_per_principal {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'principal role count exceeds limit')
	}
	now := clk.now_wall()!.unix_seconds()
	if req.principal.tenant_id != req.resource.tenant_id {
		return security.Decision{
			effect:          .deny
			reason:          .tenant_mismatch
			policy_version:  clone_str(ps.ver.id)
			matched_rule_id: ''
			detail:          clone_str('principal tenant does not match resource tenant')
		}
	}
	matched_idx := if ps.idx.active {
		eval_bitmap(ps, req, now)
	} else {
		eval_linear(ps, req, now)
	}
	if matched_idx >= 0 {
		if matched_idx < ps.deny_count {
			return security.Decision{
				effect:          .deny
				reason:          .explicit_deny
				policy_version:  clone_str(ps.ver.id)
				matched_rule_id: clone_str(ps.rules[matched_idx].id)
				detail:          clone_str('denied by explicit deny rule')
			}
		}
		return security.Decision{
			effect:          .allow
			reason:          .explicit_allow
			policy_version:  clone_str(ps.ver.id)
			matched_rule_id: clone_str(ps.rules[matched_idx].id)
			detail:          clone_str('allowed by matching policy rule')
		}
	}
	return security.Decision{
		effect:          .deny
		reason:          .default_deny
		policy_version:  clone_str(ps.ver.id)
		matched_rule_id: ''
		detail:          clone_str('no matching allow rule')
	}
}
