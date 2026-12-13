/*
 * test_aes.c - Known-answer tests for the AES implementation.
 *
 * Vectors come from public NIST standards:
 *   - FIPS-197, Appendix C.1/C.2/C.3 (AES-128/192/256 examples)
 *   - NIST SP 800-38A F.1.1 (ECB-AES128), F.2.1/F.2.2 (CBC-AES128
 *     encrypt/decrypt) and F.5.1 (CTR-AES128), four blocks each
 *   - The all-zero key/plaintext vector from the AES KAT set
 *     (AES128, key = 00..00, plaintext = 00..00)
 *
 * Wrapper tests cover PKCS#7 handling of the aes_*_ex() functions:
 * valid padding round-trips across key sizes and modes, and invalid
 * inputs (bad operation, unsupported key length, ciphertext length
 * not a multiple of 16, pad byte 0x00, pad byte > 16, corrupted CBC
 * padding) must return NULL instead of unverified data.
 *
 * Exits with EXIT_FAILURE if any check fails.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aes.h"

static int failures = 0;

static void print_hex(const char *label, const U8 *data, size_t len)
{
    printf("%s", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

static void check_block_ex(const char *name, const U8 *key, U8 key_len,
                           const U8 *plaintext, const U8 *expected_ct)
{
    AES_ctx ctx;
    U8 buf[AES_BLOCKLEN];

    if (AES_init_ctx_ex(&ctx, key, key_len) != 0)
    {
        printf("FAIL: %s (AES_init_ctx_ex rejected key length %u)\n", name, key_len);
        failures++;
        return;
    }

    memcpy(buf, plaintext, AES_BLOCKLEN);
    AES_ECB_encrypt(&ctx, buf);
    if (memcmp(buf, expected_ct, AES_BLOCKLEN) != 0)
    {
        printf("FAIL: %s (encrypt)\n", name);
        print_hex("  expected: ", expected_ct, AES_BLOCKLEN);
        print_hex("  got:      ", buf, AES_BLOCKLEN);
        failures++;
        return;
    }

    memcpy(buf, expected_ct, AES_BLOCKLEN);
    AES_ECB_decrypt(&ctx, buf);
    if (memcmp(buf, plaintext, AES_BLOCKLEN) != 0)
    {
        printf("FAIL: %s (decrypt)\n", name);
        print_hex("  expected: ", plaintext, AES_BLOCKLEN);
        print_hex("  got:      ", buf, AES_BLOCKLEN);
        failures++;
        return;
    }

    printf("PASS: %s\n", name);
}

static void check_block(const char *name, const U8 *key,
                        const U8 *plaintext, const U8 *expected_ct)
{
    check_block_ex(name, key, AES_KEYLEN_128, plaintext, expected_ct);
}

static void check_bytes(const char *name, const U8 *got, const U8 *expected, size_t len)
{
    if (memcmp(got, expected, len) != 0)
    {
        printf("FAIL: %s\n", name);
        print_hex("  expected: ", expected, len);
        print_hex("  got:      ", got, len);
        failures++;
        return;
    }
    printf("PASS: %s\n", name);
}

static void test_fips197(void)
{
    /* FIPS-197 Appendix C.1, AES-128 */
    static const U8 key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const U8 pt[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const U8 ct[16] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};

    check_block("FIPS-197 C.1 AES-128", key, pt, ct);
}

static void test_sp800_38a_ecb(void)
{
    /* NIST SP 800-38A F.1.1, ECB-AES128 */
    static const U8 key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const U8 pt[4][16] = {
        {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
         0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a},
        {0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
         0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51},
        {0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
         0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef},
        {0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
         0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10}};
    static const U8 ct[4][16] = {
        {0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
         0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97},
        {0xf5, 0xd3, 0xd5, 0x85, 0x03, 0xb9, 0x69, 0x9d,
         0xe7, 0x85, 0x89, 0x5a, 0x96, 0xfd, 0xba, 0xaf},
        {0x43, 0xb1, 0xcd, 0x7f, 0x59, 0x8e, 0xce, 0x23,
         0x88, 0x1b, 0x00, 0xe3, 0xed, 0x03, 0x06, 0x88},
        {0x7b, 0x0c, 0x78, 0x5e, 0x27, 0xe8, 0xad, 0x3f,
         0x82, 0x23, 0x20, 0x71, 0x04, 0x72, 0x5d, 0xd4}};

    for (int i = 0; i < 4; i++)
    {
        char name[64];
        snprintf(name, sizeof(name), "SP 800-38A F.1.1 ECB-AES128 block %d", i + 1);
        check_block(name, key, pt[i], ct[i]);
    }
}

static void test_zero_vector(void)
{
    /* AES KAT: key = 00..00, plaintext = 00..00 */
    static const U8 key[16] = {0};
    static const U8 pt[16] = {0};
    static const U8 ct[16] = {
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
        0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};

    check_block("AES KAT all-zero AES-128", key, pt, ct);
}

static void test_fips197_192_256(void)
{
    static const U8 pt[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    /* FIPS-197 Appendix C.2, AES-192 */
    static const U8 key192[24] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    static const U8 ct192[16] = {
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
        0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91};
    /* FIPS-197 Appendix C.3, AES-256 */
    static const U8 key256[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const U8 ct256[16] = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};

    check_block_ex("FIPS-197 C.2 AES-192", key192, AES_KEYLEN_192, pt, ct192);
    check_block_ex("FIPS-197 C.3 AES-256", key256, AES_KEYLEN_256, pt, ct256);
}

/* Plaintext shared by the SP 800-38A ECB/CBC/CTR examples. */
static const U8 sp800_pt[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
    0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
    0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
    0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};

static const U8 sp800_key[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

static void test_sp800_38a_cbc(void)
{
    /* NIST SP 800-38A F.2.1 (encrypt) / F.2.2 (decrypt), CBC-AES128 */
    static const U8 iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const U8 ct[64] = {
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
        0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
        0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b,
        0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
        0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
        0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7};

    AES_ctx ctx;
    U8 buf[64];
    AES_init_ctx(&ctx, sp800_key);

    memcpy(buf, sp800_pt, sizeof(buf));
    AES_CBC_encrypt_buffer(&ctx, buf, sizeof(buf), iv);
    check_bytes("SP 800-38A F.2.1 CBC-AES128.Encrypt (4 blocks)", buf, ct, sizeof(ct));

    memcpy(buf, ct, sizeof(buf));
    AES_CBC_decrypt_buffer(&ctx, buf, sizeof(buf), iv);
    check_bytes("SP 800-38A F.2.2 CBC-AES128.Decrypt (4 blocks)", buf, sp800_pt, sizeof(sp800_pt));
}

static void test_sp800_38a_ctr(void)
{
    /* NIST SP 800-38A F.5.1, CTR-AES128.Encrypt */
    static const U8 iv[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
    static const U8 ct[64] = {
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
        0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
        0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
        0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
        0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e,
        0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
        0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1,
        0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee};

    AES_ctx ctx;
    U8 buf[64];
    AES_init_ctx(&ctx, sp800_key);

    memcpy(buf, sp800_pt, sizeof(buf));
    AES_CTR_xcrypt_buffer(&ctx, buf, sizeof(buf), iv);
    check_bytes("SP 800-38A F.5.1 CTR-AES128.Encrypt (4 blocks)", buf, ct, sizeof(ct));

    /* CTR decryption is the same operation. */
    AES_CTR_xcrypt_buffer(&ctx, buf, sizeof(buf), iv);
    check_bytes("SP 800-38A F.5.1 CTR-AES128.Decrypt (4 blocks)", buf, sp800_pt, sizeof(sp800_pt));
}

static void expect_null(const char *name, U8 *result)
{
    if (result != NULL)
    {
        printf("FAIL: %s (expected NULL, got a buffer)\n", name);
        failures++;
        free(result);
        return;
    }
    printf("PASS: %s\n", name);
}

static void test_wrapper(void)
{
    static const U8 key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const U8 msg[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    /* FIPS-197 C.1 ciphertext for msg under key; decrypts to a block
       ending in 0xff, i.e. an invalid pad length of 255. */
    static const U8 fips_ct[16] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    /* All-zero KAT ciphertext under the zero key; decrypts to a block
       ending in 0x00, i.e. an invalid pad length of 0. */
    static const U8 zero_key[16] = {0};
    static const U8 zero_ct[16] = {
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
        0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e};

    U32 enc_len = 0, dec_len = 0;
    U8 *enc = aes128_ex(msg, sizeof(msg), key, AES_BLOCKLEN, ENCRYPT, &enc_len);
    if (!enc || enc_len != 32)
    {
        printf("FAIL: wrapper encrypt 16 bytes (expected 32-byte ciphertext)\n");
        failures++;
    }
    else
    {
        U8 *dec = aes128_ex(enc, enc_len, key, AES_BLOCKLEN, DECRYPT, &dec_len);
        if (!dec || dec_len != sizeof(msg) || memcmp(dec, msg, sizeof(msg)) != 0)
        {
            printf("FAIL: wrapper round-trip 16 bytes\n");
            failures++;
        }
        else
        {
            printf("PASS: wrapper round-trip 16 bytes (full padding block)\n");
        }
        free(dec);
    }
    free(enc);

    /* Empty plaintext encrypts to a single padding block. */
    enc = aes128_ex(msg, 0, key, AES_BLOCKLEN, ENCRYPT, &enc_len);
    if (!enc || enc_len != AES_BLOCKLEN)
    {
        printf("FAIL: wrapper encrypt 0 bytes (expected 16-byte ciphertext)\n");
        failures++;
    }
    else
    {
        U8 *dec = aes128_ex(enc, enc_len, key, AES_BLOCKLEN, DECRYPT, &dec_len);
        if (!dec || dec_len != 0)
        {
            printf("FAIL: wrapper round-trip 0 bytes\n");
            failures++;
        }
        else
        {
            printf("PASS: wrapper round-trip 0 bytes\n");
        }
        free(dec);
    }
    free(enc);

    /* Negative tests: every one of these must return NULL. */
    expect_null("wrapper rejects invalid operation",
                aes128_ex(msg, sizeof(msg), key, AES_BLOCKLEN, 2, NULL));
    expect_null("wrapper rejects ciphertext length 15",
                aes128_ex(fips_ct, 15, key, AES_BLOCKLEN, DECRYPT, NULL));
    expect_null("wrapper rejects empty ciphertext",
                aes128_ex(fips_ct, 0, key, AES_BLOCKLEN, DECRYPT, NULL));
    expect_null("wrapper rejects pad length 255",
                aes128_ex(fips_ct, AES_BLOCKLEN, key, AES_BLOCKLEN, DECRYPT, NULL));
    expect_null("wrapper rejects pad length 0",
                aes128_ex(zero_ct, AES_BLOCKLEN, zero_key, AES_BLOCKLEN, DECRYPT, NULL));
    expect_null("wrapper rejects NULL data",
                aes128_ex(NULL, 0, key, AES_BLOCKLEN, ENCRYPT, NULL));
    expect_null("wrapper rejects wrong key length",
                aes128_ex(msg, sizeof(msg), key, 15, ENCRYPT, NULL));
}

typedef U8 *(*padded_fn)(const U8 *, U32, const U8 *, U8, U8, U32 *);

static void check_padded_round_trip(const char *name, padded_fn fn,
                                    const U8 *msg, U32 msg_len,
                                    const U8 *key, U8 key_len)
{
    U32 enc_len = 0, dec_len = 0;
    U32 expected_enc_len = ((msg_len / AES_BLOCKLEN) + 1) * AES_BLOCKLEN;
    U8 *enc = fn(msg, msg_len, key, key_len, ENCRYPT, &enc_len);
    if (!enc || enc_len != expected_enc_len)
    {
        printf("FAIL: %s (encrypt, expected %u-byte ciphertext)\n", name, expected_enc_len);
        failures++;
        free(enc);
        return;
    }
    U8 *dec = fn(enc, enc_len, key, key_len, DECRYPT, &dec_len);
    if (!dec || dec_len != msg_len || (msg_len > 0 && memcmp(dec, msg, msg_len) != 0))
    {
        printf("FAIL: %s (decrypt round-trip)\n", name);
        failures++;
        free(enc);
        free(dec);
        return;
    }
    printf("PASS: %s\n", name);
    free(enc);
    free(dec);
}

static U8 *cbc128_adapter(const U8 *data, U32 len, const U8 *key, U8 key_len, U8 op, U32 *out_len)
{
    static const U8 iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    return aes_cbc_ex(data, len, key, key_len, iv, op, out_len);
}

static void test_modes_wrapper(void)
{
    static const U8 key128[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const U8 key256[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const U8 iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    U8 msg[100];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (U8)(i * 37 + 11);

    check_padded_round_trip("CBC-AES128 wrapper round-trip 37 bytes",
                            cbc128_adapter, msg, 37, key128, AES_KEYLEN_128);
    check_padded_round_trip("CBC-AES128 wrapper round-trip 0 bytes",
                            cbc128_adapter, msg, 0, key128, AES_KEYLEN_128);
    check_padded_round_trip("CBC-AES256 wrapper round-trip 100 bytes",
                            cbc128_adapter, msg, 100, key256, AES_KEYLEN_256);
    check_padded_round_trip("ECB-AES256 wrapper round-trip 33 bytes",
                            aes_ecb_ex, msg, 33, key256, AES_KEYLEN_256);

    /* CTR: output length equals input length, any length works. */
    {
        U32 enc_len = 0, dec_len = 0;
        U8 *enc = aes_ctr_ex(msg, 37, key128, AES_KEYLEN_128, iv, ENCRYPT, &enc_len);
        U8 *dec = enc ? aes_ctr_ex(enc, enc_len, key128, AES_KEYLEN_128, iv, DECRYPT, &dec_len) : NULL;
        if (!enc || !dec || enc_len != 37 || dec_len != 37 || memcmp(dec, msg, 37) != 0)
        {
            printf("FAIL: CTR-AES128 wrapper round-trip 37 bytes\n");
            failures++;
        }
        else
        {
            printf("PASS: CTR-AES128 wrapper round-trip 37 bytes\n");
        }
        free(enc);
        free(dec);
    }
    {
        U32 enc_len = 0, dec_len = 0;
        U8 *enc = aes_ctr_ex(msg, 0, key256, AES_KEYLEN_256, iv, ENCRYPT, &enc_len);
        U8 *dec = enc ? aes_ctr_ex(enc, enc_len, key256, AES_KEYLEN_256, iv, DECRYPT, &dec_len) : NULL;
        if (!enc || !dec || enc_len != 0 || dec_len != 0)
        {
            printf("FAIL: CTR-AES256 wrapper round-trip 0 bytes\n");
            failures++;
        }
        else
        {
            printf("PASS: CTR-AES256 wrapper round-trip 0 bytes\n");
        }
        free(enc);
        free(dec);
    }

    /* Negative tests for the new entry points. */
    expect_null("CBC wrapper rejects key length 15",
                aes_cbc_ex(msg, 16, key128, 15, iv, ENCRYPT, NULL));
    expect_null("CBC wrapper rejects key length 17",
                aes_cbc_ex(msg, 16, key128, 17, iv, ENCRYPT, NULL));
    expect_null("CBC wrapper rejects NULL IV",
                aes_cbc_ex(msg, 16, key128, AES_KEYLEN_128, NULL, ENCRYPT, NULL));
    expect_null("CTR wrapper rejects key length 31",
                aes_ctr_ex(msg, 16, key256, 31, iv, ENCRYPT, NULL));
    expect_null("CTR wrapper rejects invalid operation",
                aes_ctr_ex(msg, 16, key128, AES_KEYLEN_128, iv, 2, NULL));
    expect_null("ECB wrapper rejects key length 20",
                aes_ecb_ex(msg, 16, key256, 20, ENCRYPT, NULL));
    /* aes128_ex stays AES-128-only for compatibility. */
    expect_null("aes128_ex rejects 32-byte key (AES-128 only)",
                aes128_ex(msg, 16, key256, AES_KEYLEN_256, ENCRYPT, NULL));

    /* Corrupted CBC padding must be rejected deterministically:
       raw-CBC-encrypt a block whose last byte is 0x00 (invalid pad
       length), then the padded wrapper must refuse it. */
    {
        U8 block[AES_BLOCKLEN] = {0};
        AES_ctx ctx;
        AES_init_ctx(&ctx, key128);
        AES_CBC_encrypt_buffer(&ctx, block, AES_BLOCKLEN, iv);
        expect_null("CBC wrapper rejects corrupted padding (pad length 0)",
                    aes_cbc_ex(block, AES_BLOCKLEN, key128, AES_KEYLEN_128, iv, DECRYPT, NULL));
    }
    /* A valid CBC ciphertext with its last byte flipped must also be
       rejected unless the flip happens to keep a valid pad; use the
       deterministic block above plus a length check here instead. */
    expect_null("CBC wrapper rejects ciphertext length 17",
                aes_cbc_ex(msg, 17, key128, AES_KEYLEN_128, iv, DECRYPT, NULL));
}

int main(void)
{
    test_fips197();
    test_fips197_192_256();
    test_sp800_38a_ecb();
    test_sp800_38a_cbc();
    test_sp800_38a_ctr();
    test_zero_vector();
    test_wrapper();
    test_modes_wrapper();

    if (failures != 0)
    {
        printf("%d test(s) FAILED\n", failures);
        return EXIT_FAILURE;
    }
    printf("All known-answer tests passed.\n");
    return EXIT_SUCCESS;
}
