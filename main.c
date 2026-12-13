/*
 * main.c - Round-trip demo/tests for the aes128_ex() wrapper.
 *
 * For standard known-answer vectors see test_aes.c (run via
 * `make test`). Every check here verifies return values and output
 * lengths; any failure makes the program exit with EXIT_FAILURE.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "aes.h"

static int failures = 0;

void print_hex(const char *label, const U8 *data, size_t len)
{
    printf("%s", label);
    for (size_t i = 0; i < len; i++)
    {
        printf("%02X ", data[i]);
    }
    printf("\n");
}

static void check_round_trip(const char *name, const U8 *input, U32 len, const U8 *key)
{
    U32 enc_len = 0, dec_len = 0;
    U32 expected_enc_len = ((len / AES_BLOCKLEN) + 1) * AES_BLOCKLEN;

    U8 *enc = aes128_ex(input, len, key, AES_BLOCKLEN, ENCRYPT, &enc_len);
    if (!enc || enc_len != expected_enc_len)
    {
        printf("%s: FAILED (encryption)\n", name);
        failures++;
        free(enc);
        return;
    }

    U8 *dec = aes128_ex(enc, enc_len, key, AES_BLOCKLEN, DECRYPT, &dec_len);
    if (!dec || dec_len != len || (len > 0 && memcmp(dec, input, len) != 0))
    {
        printf("%s: FAILED (decryption)\n", name);
        failures++;
        free(enc);
        free(dec);
        return;
    }

    printf("%s: PASSED\n", name);
    free(enc);
    free(dec);
}

void test_null_input()
{
    U8 key[AES_BLOCKLEN] = {0};
    int ok = aes128_ex(NULL, 0, key, AES_BLOCKLEN, ENCRYPT, NULL) == NULL &&
             aes128_ex((U8 *)"test", 4, NULL, AES_BLOCKLEN, ENCRYPT, NULL) == NULL &&
             aes128_ex((U8 *)"test", 4, key, 10, ENCRYPT, NULL) == NULL &&
             aes128_ex((U8 *)"test", 4, key, AES_BLOCKLEN, 2, NULL) == NULL;
    if (!ok)
    {
        printf("NULL input test: FAILED\n");
        failures++;
        return;
    }
    printf("NULL input test: PASSED\n");
}

void test_exact_5_bytes()
{
    U8 key[AES_BLOCKLEN] = {0};
    U8 input[5] = "HELLO";
    check_round_trip("5-byte input test", input, 5, key);
}

void test_exact_16_bytes()
{
    U8 key[AES_BLOCKLEN] = {0};
    U8 input[16] = "1234567890ABCDEF";
    /* A full block of plaintext still gets a full padding block,
       so the ciphertext is 32 bytes. */
    check_round_trip("16-byte input test", input, 16, key);
}

void test_18_bytes()
{
    U8 key[AES_BLOCKLEN] = {0};
    U8 input[18] = "1234567890ABCDEFGH"; // 18 bytes
    check_round_trip("18-byte input test", input, 18, key);
}

void test_32_bytes()
{
    U8 key[AES_BLOCKLEN] = {0};
    U8 input[32] = "ABCDEFGHIJKLMNOPQRSTUVWX12345678"; // exactly 32 bytes
    check_round_trip("32-byte input test", input, 32, key);
}

void test_34_bytes()
{
    U8 key[AES_BLOCKLEN] = {0};
    U8 input[34] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678"; // 34 bytes
    check_round_trip("34-byte input test", input, 34, key);
}

void test_random_stress()
{
    U8 key[AES_BLOCKLEN] = "1234567890ABCDEF";
    /* Fixed seed, set once: reproducible, and each iteration gets
       fresh pseudo-random bytes. */
    srand(12345);
    for (int i = 0; i < 1000; i++)
    {
        U32 len = (U32)i;
        U8 *input = malloc(len > 0 ? len : 1);
        if (!input)
        {
            printf("Random stress test: FAILED (malloc)\n");
            failures++;
            return;
        }
        for (U32 j = 0; j < len; j++)
            input[j] = (U8)(rand() % 256);

        U32 enc_len = 0, dec_len = 0;
        U8 *enc = aes128_ex(input, len, key, AES_BLOCKLEN, ENCRYPT, &enc_len);
        U8 *dec = enc ? aes128_ex(enc, enc_len, key, AES_BLOCKLEN, DECRYPT, &dec_len) : NULL;
        if (!enc || !dec || dec_len != len || (len > 0 && memcmp(dec, input, len) != 0))
        {
            printf("Random stress test: FAILED at length %u\n", len);
            failures++;
            free(input);
            free(enc);
            free(dec);
            return;
        }

        free(input);
        free(enc);
        free(dec);
    }
    printf("Random stress test: PASSED\n");
}

int main()
{
    test_null_input();
    test_exact_5_bytes();
    test_exact_16_bytes();
    test_18_bytes();
    test_32_bytes();
    test_34_bytes();
    test_random_stress();

    if (failures != 0)
    {
        printf("%d test(s) FAILED\n", failures);
        return EXIT_FAILURE;
    }
    printf("All AES-128 ECB tests passed.\n");
    return EXIT_SUCCESS;
}
