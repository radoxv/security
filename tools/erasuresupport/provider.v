module erasuresupport

import security.primitives
import security.secrets

#flag linux -lcrypto
#flag -I @VMODROOT/tools/erasuresupport
#include "aes_fixture.h"

fn C.erasure_fixture_kat() i32
fn C.erasure_fixture_gcm(i32, &u8, &u8, &u8, i32, &u8, i32, &u8) i32

fn entropy(_ voidptr, mut dst []u8) ! {
	primitives.system_entropy().fill_into(mut dst)!
}

fn self_test(_ voidptr) ! {
	$if linux {
		if C.erasure_fixture_kat() == 1 {
			return
		}
	}
	return error('test AES-256-GCM unavailable or KAT failed')
}

fn seal(_ voidptr, key []u8, nonce []u8, input []u8, aad []u8, mut dst []u8) !int {
	$if linux {
		n := C.erasure_fixture_gcm(1, key.data, nonce.data, input.data, i32(input.len),
			aad.data, i32(aad.len), dst.data)
		if n >= 0 {
			return int(n)
		}
	}
	return error('test AES-256-GCM seal failed')
}

fn open_fixture(_ voidptr, key []u8, nonce []u8, input []u8, aad []u8, mut dst []u8) !int {
	$if linux {
		n := C.erasure_fixture_gcm(0, key.data, nonce.data, input.data, i32(input.len - 16),
			aad.data, i32(aad.len), dst.data)
		if n >= 0 {
			return int(n)
		}
	}
	return error('test AES-256-GCM authentication failed')
}

// provider returns the Linux test AEAD (OpenSSL EVP) and OS entropy source.
pub fn provider() secrets.ErasureProviderRef {
	return secrets.ErasureProviderRef{
		algorithm:    .aes_256_gcm
		entropy_fn:   entropy
		seal_fn:      seal
		open_fn:      open_fixture
		self_test_fn: self_test
	}
}
