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

// PolicySet is an immutable, versioned, SHA-256 digested authorization rule bundle.
// Single owner; call destroy() idempotently under -gc none.
pub struct PolicySet {
mut:
	ver         PolicyVersion
	limits      PolicyLimits
	rules       []PolicyRule
	set_digest  inspect.Digest
	initialized bool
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// destroy releases all owned rules and version strings idempotently under -gc none.
pub fn (mut ps PolicySet) destroy() {
	if !ps.initialized {
		return
	}
	ps.initialized = false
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}
