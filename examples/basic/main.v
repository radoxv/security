module main

import base.clock
import base.context as bctx
import base.errors
import base.resources
import codec
import inspect
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.inventory
import security.policy
import security.pqc
import security.primitives
import security.privacy
import security.privacy_compute
import security.provenance
import security.sandbox
import security.secrets
import security.updates
import security.vulnerabilities
import storage.journal
import storage.pages

fn demo_sig_self_test(_ voidptr) ! {}

fn demo_sig_verify(_ voidptr, _ []u8, _ []u8, sig []u8) !bool {
	return sig.len > 0
}

fn run() ! {
	assert security.version == '0.2.1'
	primitives.run_builtin_kat()!
	pqc_params := pqc.params_for(.ml_kem_768)!
	assert pqc_params.public_key_bytes == 1184

	wall := clock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := clock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	keys := ['token', 'secret']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	// Verify capabilities attenuation + live registry-checked file capability
	mut reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                clk
	})!
	defer {
		reg.destroy()
	}
	root_tok := reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/data'
		tenant_id:       'acme'
		rights:          capabilities.right_read | capabilities.right_delegate
		expires_at_unix: 1_700_003_600
	})!
	child_tok := reg.delegate(root_tok, capabilities.CapabilitySpec{
		scope:           '/data/reports'
		tenant_id:       'acme'
		rights:          capabilities.right_read
		expires_at_unix: 1_700_001_800
	})!
	mut fc := reg.open_file_read_capability(child_tok, '/data/reports')!
	defer {
		fc.destroy()
	}
	resolved := fc.resolve_relative_path(mut reg, 'q1.csv')!
	assert resolved == '/data/reports/q1.csv'
	unsafe { resolved.free() }

	// Verify issuer- and tenant-bound default-deny policy
	rules := [
		policy.PolicyRule{
			id:              'allow-reader'
			effect:          .allow
			issuer:          'https://idp.acme.test'
			tenant_id:       'acme'
			subject_match:   .exact_subject
			subject:         'alice'
			role_match:      .exact_role
			required_role:   'reader'
			action_verb:     'read'
			resource_kind:   'report'
			resource_prefix: '/data/reports'
			not_after_unix:  1_700_003_600
		},
	]
	defer {
		unsafe { rules.free() }
	}
	mut ps := policy.new_policy_set(policy.PolicyVersion{
		id:       'v1'
		revision: 1
	}, rules, policy.PolicyLimits{
		max_rules:               16
		max_roles_per_principal: 8
	})!
	defer {
		ps.destroy()
	}
	roles := ['reader']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	req := policy.PolicyRequest{
		principal: security.Principal{
			subject:   'alice'
			issuer:    'https://idp.acme.test'
			tenant_id: 'acme'
			roles:     roles
		}
		action:    security.Action{
			verb: 'read'
		}
		resource:  security.ResourceRef{
			kind:      'report'
			tenant_id: 'acme'
			path:      '/data/reports/q1.csv'
		}
	}
	mut dec := policy.authorize(&ps, &req, clk)!
	defer {
		dec.destroy()
	}
	assert dec.is_allowed()

	// Verify redacted hash-chained AuditLog
	mut audit := security.new_audit_log(security.AuditConfig{
		max_entries:          16
		max_identifier_bytes: 128
		max_detail_bytes:     256
		redactor:             red_ref
		clock:                clk
	})!
	defer {
		audit.destroy()
	}
	audit.append(security.AuditEventInput{
		severity:      .info
		category:      'authz'
		actor_subject: 'alice'
		tenant_id:     'acme'
		action:        'read'
		resource:      '/data/reports/q1.csv'
		outcome:       dec.effect
		detail:        'token=raw-secret'
	})!
	audit.verify_chain()!

	// Verify SecretBytes non-logging
	raw_secret := [u8(`s`), `3`, `c`, `r`, `e`, `t`]
	defer {
		unsafe { raw_secret.free() }
	}
	mut sb := secrets.new_secret_bytes(raw_secret, 64)!
	defer {
		sb.destroy()
	}
	assert sb.str() == '[SECRET REDACTED]'

	// Verify JWT HS256 issuer-bound round-trip
	hmac_raw := []u8{len: 32, init: u8(0x42)}
	defer {
		unsafe { hmac_raw.free() }
	}
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'k-hs256'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, hmac_raw)!
	defer {
		hmac_key.destroy()
	}
	tok_str := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'k-hs256'
		sub:      'alice'
		iss:      'https://idp.acme.test'
		aud:      'security-demo'
		tenant:   'acme'
		jti:      'jti-1'
		nonce:    'nonce-0123456789abcdef'
		exp_unix: 1_700_003_600
		has_nbf:  true
		nbf_unix: 1_699_999_900
		has_iat:  true
		iat_unix: 1_700_000_000
		roles:    roles
	}, &hmac_key, 2048)!
	defer {
		unsafe { tok_str.free() }
	}
	allowed_iss := ['https://idp.acme.test']
	defer {
		unsafe { (&array(&allowed_iss)).free() }
	}
	allowed_algs := [identity.TokenAlg.hs256]
	defer {
		unsafe { allowed_algs.free() }
	}
	mut tv := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    allowed_iss
		expected_audience:  'security-demo'
		allowed_algs:       allowed_algs
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	defer {
		tv.destroy()
	}
	mut verified_claims := tv.verify_hs256(tok_str, 'https://idp.acme.test', &hmac_key,
		'nonce-0123456789abcdef')!
	defer {
		verified_claims.destroy()
	}
	assert verified_claims.sub == 'alice'

	// Verify privacy budget, live consent-checked export, PURL, inventory retention, sandbox limits, updater config, provenance/attestation invariants
	mut budget := privacy_compute.new_privacy_budget(privacy_compute.PrivacyBudgetConfig{
		max_epsilon: 2.0
		max_delta:   1e-5
	})!
	defer {
		budget.destroy()
	}
	budget.spend_sequential(0.5, 1e-6)!
	assert !budget.is_exhausted()

	mut comp := vulnerabilities.parse_purl('pkg:vlang/radoxv/security@0.1.0')!
	defer {
		comp.destroy()
	}
	assert comp.name == 'security'

	p_rules := [
		privacy.FieldRule{
			field_name:     'email'
			classification: .pii
			transform:      .pseudonymize
		},
	]
	defer {
		unsafe { p_rules.free() }
	}
	mut ppol := privacy.new_privacy_policy(privacy.PrivacyPolicyConfig{
		version:           'v1'
		rules:             p_rules
		default_transform: .redact
		max_fields:        8
	})!
	defer {
		ppol.destroy()
	}
	rec_fields := [
		privacy.RecordField{
			name:  'email'
			value: 'alice@acme.test'
		},
	]
	defer {
		unsafe { rec_fields.free() }
	}
	salt := [u8(1), 2, 3, 4, 5, 6, 7, 8]
	defer {
		unsafe { salt.free() }
	}
	mut rrec := privacy.redact_record(rec_fields, &ppol, red_ref, salt)!
	defer {
		rrec.destroy()
	}
	mut consents := privacy.new_consent_store(privacy.ConsentStoreConfig{
		max_records: 8
		clock:       clk
	})!
	defer {
		consents.destroy()
	}
	consents.grant('alice', 'analytics', 1_700_003_600)!
	privacy.authorize_export(privacy.DataFlowRule{
		source_zone:        'eu-core'
		dest_zone:          'eu-analytics'
		max_classification: .pii
		clearance:          .internal_only
		required_purpose:   'analytics'
	}, 'eu-core', 'eu-analytics', &rrec, 'alice', mut consents)!

	ret := inventory.RetentionPolicy{
		data_retention_years:       15
		harvest_risk_horizon_years: 10
	}
	assert ret.requires_pqc_now()

	sb_lim := sandbox.SandboxLimits{
		memory_bytes:     resources.finite_limit(64 * 1024 * 1024)
		cpu_ms:           resources.finite_limit(1000)
		fuel:             resources.finite_limit(100_000)
		wall_timeout_ms:  2000
		max_output_bytes: 65536
		max_open_fds:     16
	}
	sb_lim.validate()!

	ctx := bctx.background()
	assert ctx.is_initialized()
	assert !provenance.digest_match_is_authority()
	assert !provenance.is_drift_release_gate()
	assert attestation.AppraisalVerdict.unknown != attestation.AppraisalVerdict.trusted

	sig_prov := primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'demo-ed25519'
		algorithm:    .ed25519
		verify_fn:    demo_sig_verify
		self_test_fn: demo_sig_self_test
	})!
	pub_bytes := [u8(1), 2, 3, 4]
	defer {
		unsafe { pub_bytes.free() }
	}
	init_digest := inspect.sha256_bytes(pub_bytes)
	mut upd := updates.open_memory(updates.UpdaterConfig{
		updater_id:         'demo-updater'
		initial_version:    updates.SemVer{
			major: 1
			minor: 0
			patch: 0
		}
		initial_epoch:      1
		initial_digest:     init_digest
		version_policy:     updates.VersionPolicy{
			min_security_epoch: 1
			min_compatible:     updates.SemVer{
				major: 1
				minor: 0
				patch: 0
			}
			rollback_mode:      .forbid_rollback
		}
		trusted_algorithm:  .ed25519
		trusted_public_key: pub_bytes
		trusted_key_id:     'root-1'
		sig_provider:       sig_prov
		durability:         pages.DurabilityMode.memory_only
		checksum:           codec.ChecksumPolicy.crc32c
		recovery:           journal.RecoveryMode.strict_fail
		max_journal_bytes:  65536
		clock:              clk
	})!
	defer {
		upd.destroy()
	}
	assert !upd.owns_secure_boot_anchor()
	println('security 0.2.1 basic example ok')
}

fn main() {
	run() or {
		errors.destroy_error(err)
		exit(1)
	}
}
