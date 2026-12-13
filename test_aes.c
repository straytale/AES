/*
 * test_aes.c - Known-answer tests for the AES-128 implementation.
 *
 * Block-level vectors come from public NIST standards:
 *   - FIPS-197, Appendix C.1 (AES-128 example)
 *   - NIST SP 800-38A, Section F.1.1 (ECB-AES128, four blocks)
 *   - The all-zero key/plaintext vector from the AES KAT set
 *     (AES128, key = 00..00, plaintext = 00..00)
 *
 * Wrapper tests cover PKCS#7 handling of aes128_ex(): valid padding
 * round-trips, and invalid inputs (bad operation, ciphertext length
 * not a multiple of 16, pad byte 0x00, pad byte > 16) must return
 * NULL instead of unverified data.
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

static void check_block(const char *name, const U8 *key,
                        const U8 *plaintext, const U8 *expected_ct)
{
    AES_ctx ctx;
    U8 buf[AES_BLOCKLEN];

    AES_init_ctx(&ctx, key);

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

int main(void)
{
    test_fips197();
    test_sp800_38a_ecb();
    test_zero_vector();
    test_wrapper();

    if (failures != 0)
    {
        printf("%d test(s) FAILED\n", failures);
        return EXIT_FAILURE;
    }
    printf("All known-answer tests passed.\n");
    return EXIT_SUCCESS;
}
