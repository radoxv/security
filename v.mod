Module {
	name: 'security'
	description: 'Explicit-policy V security library: capabilities, ABAC/RBAC authorization policy, cryptographic primitives and PQC/CBOM agility, secret vaulting, OIDC/JWT identity, fail-closed sandbox isolation, provenance, RATS remote attestation, journaled signed updates, vulnerability/VEX triage, privacy governance, and privacy-preserving compute adapters'
	version: '0.3.0'
	license: 'MIT'
	author: 'Lukasz Radkiewicz'
	repo_url: 'https://github.com/radoxv/security'
	repo_branch: 'main'
	dependencies: [
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/kernels',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/storage',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/observe',
	]
}
