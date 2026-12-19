module primitives

fn C.watch_free(ptr voidptr, size uint, label &char)
fn C.expect_wiped_free()

fn test_key_wipes_entire_owned_allocation() ! {
	raw := []u8{len: 32, init: u8(0xa5)}
	defer {
		unsafe { raw.free() }
	}
	for logical_len in [32, 13, 0]! {
		mut key := new_key(KeyConfig{
			key_id:      'wipe-probe'
			algorithm:   .aes_256_gcm
			usage:       .aead_seal_open
			policy_mode: .standard_approved_only
		}, raw)!
		unsafe { key.material.len = logical_len }
		C.watch_free(key.material.data, uint(key.material.cap), c'Key.destroy')
		key.destroy()
		C.expect_wiped_free()
		key.destroy()
	}
}

fn test_sha256_wipes_all_words_and_bytes() {
	mut ctx := sha256_ctx_new()
	for i in 0 .. ctx.buf.len {
		ctx.buf[i].v = 0xa5
	}
	ctx.zeroize()
	for word in ctx.state {
		assert word.v == 0
	}
	for byte in ctx.buf {
		assert byte.v == 0
	}
}
