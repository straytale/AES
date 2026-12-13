#ifndef AES_H
#define AES_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AES_BLOCKLEN 16 // Block length in bytes - AES is 128b block only
#define BASE128 AES_BLOCKLEN // Kept for compatibility with existing code

#define ENCRYPT 0
#define DECRYPT 1

typedef uint8_t U8;
typedef uint16_t U16;
typedef uint32_t U32;

typedef struct
{
    U8 RoundKey[176]; // AES-128 only: 11 rounds * 16 bytes each
} AES_ctx;

/**
 * @brief Expand a 128-bit key into round keys stored in ctx.
 *
 * @param ctx Context to initialize (must not be NULL).
 * @param key Pointer to the 16-byte AES-128 key (must not be NULL).
 */
void AES_init_ctx(AES_ctx *ctx, const U8 *key);

/**
 * @brief Encrypt one 16-byte block in place (ECB primitive, no padding).
 *
 * @param ctx Initialized context.
 * @param buf Pointer to exactly AES_BLOCKLEN bytes; overwritten with ciphertext.
 */
void AES_ECB_encrypt(const AES_ctx *ctx, U8 *buf);

/**
 * @brief Decrypt one 16-byte block in place (ECB primitive, no padding).
 *
 * @param ctx Initialized context.
 * @param buf Pointer to exactly AES_BLOCKLEN bytes; overwritten with plaintext.
 */
void AES_ECB_decrypt(const AES_ctx *ctx, U8 *buf);

/**
 * @brief AES-128 encryption or decryption in ECB mode with PKCS#7 padding.
 *
 * Encryption accepts any data_len (including 0) and always appends
 * PKCS#7 padding, so the ciphertext length is ((data_len / 16) + 1) * 16.
 * Decryption requires data_len to be a non-zero multiple of 16 and
 * strictly validates the PKCS#7 padding: the pad length must be in
 * [1, 16] and every pad byte must equal the pad length.
 *
 * @param data      Pointer to the input data buffer (must not be NULL).
 * @param data_len  Length of the input data in bytes.
 * @param key       Pointer to the 128-bit AES key (must not be NULL).
 * @param key_len   Length of the key; must be 16 (AES-128).
 * @param operation ENCRYPT (0) or DECRYPT (1). Any other value is an error.
 * @param out_len   If not NULL, receives the valid output length:
 *                  ciphertext length for encryption, real plaintext
 *                  length (padding removed) for decryption.
 * @return          Newly allocated output buffer (caller must free()),
 *                  or NULL on any error: NULL input, wrong key length,
 *                  invalid operation, ciphertext length not a non-zero
 *                  multiple of 16, invalid padding, or allocation failure.
 *                  On decryption failure no plaintext is returned.
 */
U8 *aes128_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation, U32 *out_len);

/**
 * @brief Compatibility wrapper around aes128_ex() without out_len.
 *
 * Same behavior as aes128_ex() with out_len == NULL. After a successful
 * decryption the padding bytes are zeroed, but callers handling binary
 * data should prefer aes128_ex() to learn the exact plaintext length.
 */
U8 *aes128(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation);

#ifdef __cplusplus
}
#endif

#endif
