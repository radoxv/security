#ifndef RADOXV_SECURITY_ERASURE_TEST_AES_H
#define RADOXV_SECURITY_ERASURE_TEST_AES_H

#ifdef __linux__
#include <openssl/evp.h>
#include <string.h>

static int erasure_fixture_gcm(int seal, const unsigned char *key,
                              const unsigned char *nonce, const unsigned char *input,
                              int len, const unsigned char *aad, int aad_len,
                              unsigned char *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int step = 0, tail = 0, ok = 0;
    if (!ctx)
        return -1;
    if (EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce, seal) != 1)
        goto done;
    if (aad_len && EVP_CipherUpdate(ctx, NULL, &step, aad, aad_len) != 1)
        goto done;
    if (!seal && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(input + len)) != 1)
        goto done;
    if (EVP_CipherUpdate(ctx, out, &step, input, len) != 1 || step != len)
        goto done;
    if (EVP_CipherFinal_ex(ctx, out + step, &tail) != 1 || tail != 0)
        goto done;
    ok = !seal || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + len) == 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok ? len + (seal ? 16 : 0) : -1;
}

static int erasure_fixture_kat(void) {
    static const unsigned char want[] = {
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19
    };
    unsigned char key[32] = {0}, nonce[12] = {0}, plain[16] = {0}, out[32];
    return erasure_fixture_gcm(1, key, nonce, plain, 16, NULL, 0, out) == 32
        && memcmp(want, out, sizeof want) == 0
        && erasure_fixture_gcm(0, key, nonce, want, 16, NULL, 0, out) == 16
        && memcmp(plain, out, sizeof plain) == 0;
}
#endif

#endif
