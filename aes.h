#ifndef AES_H
#define AES_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AES_BLOCKLEN 16 // Block length in bytes - AES is 128b block only
#define BASE128 AES_BLOCKLEN // Kept for compatibility with existing code

#define AES_KEYLEN_128 16
#define AES_KEYLEN_192 24
#define AES_KEYLEN_256 32

#define ENCRYPT 0
#define DECRYPT 1

typedef uint8_t U8;
typedef uint16_t U16;
typedef uint32_t U32;

typedef struct
{
    /* Sized for AES-256: (14 + 1) rounds * 16 bytes. AES-128 uses the
       first 176 bytes, AES-192 the first 208 bytes. */
    U8 RoundKey[240];
    U8 Nr; /* Number of rounds: 10, 12 or 14 depending on key length. */
} AES_ctx;

/**
 * @brief Expand a key of 16, 24 or 32 bytes into round keys in ctx.
 *
 * @param ctx     Context to initialize (must not be NULL).
 * @param key     Pointer to the key (must not be NULL).
 * @param key_len Key length in bytes: 16 (AES-128), 24 (AES-192) or
 *                32 (AES-256).
 * @return        0 on success, -1 on NULL input or unsupported key_len.
 */
int AES_init_ctx_ex(AES_ctx *ctx, const U8 *key, U8 key_len);

/**
 * @brief Expand a 128-bit key into round keys stored in ctx.
 *
 * Compatibility wrapper: equivalent to AES_init_ctx_ex(ctx, key, 16).
 * Does nothing if ctx or key is NULL.
 *
 * @param ctx Context to initialize (must not be NULL).
 * @param key Pointer to the 16-byte AES-128 key (must not be NULL).
 */
void AES_init_ctx(AES_ctx *ctx, const U8 *key);

/**
 * @brief Encrypt one 16-byte block in place (ECB primitive, no padding).
 *
 * @param ctx Initialized context (any key size).
 * @param buf Pointer to exactly AES_BLOCKLEN bytes; overwritten with ciphertext.
 */
void AES_ECB_encrypt(const AES_ctx *ctx, U8 *buf);

/**
 * @brief Decrypt one 16-byte block in place (ECB primitive, no padding).
 *
 * @param ctx Initialized context (any key size).
 * @param buf Pointer to exactly AES_BLOCKLEN bytes; overwritten with plaintext.
 */
void AES_ECB_decrypt(const AES_ctx *ctx, U8 *buf);

/**
 * @brief Encrypt a buffer in CBC mode in place (no padding).
 *
 * @param ctx    Initialized context (any key size).
 * @param buf    Buffer of exactly @p length bytes; overwritten with ciphertext.
 * @param length Length in bytes; must be a multiple of AES_BLOCKLEN.
 *               Other values (and NULL arguments) leave the buffer untouched.
 * @param iv     16-byte initialization vector (must not be NULL). CBC
 *               requires an unpredictable IV for each message under the
 *               same key.
 */
void AES_CBC_encrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv);

/**
 * @brief Decrypt a buffer in CBC mode in place (no padding).
 *
 * Same argument rules as AES_CBC_encrypt_buffer(). Padding, if any,
 * is the caller's responsibility; see aes_cbc_ex() for the padded
 * wrapper.
 */
void AES_CBC_decrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv);

/**
 * @brief Encrypt or decrypt a buffer in CTR mode in place.
 *
 * CTR turns AES into a stream cipher: encryption and decryption are
 * the same operation, any length is accepted and no padding is used.
 * The 128-bit counter starts at @p iv and is incremented as a
 * big-endian integer after each block (the standard increment
 * function of NIST SP 800-38A with m = 128).
 *
 * @param ctx    Initialized context (any key size).
 * @param buf    Buffer of exactly @p length bytes; overwritten with output.
 * @param length Length in bytes; any value (including 0) is accepted.
 * @param iv     16-byte initial counter block (must not be NULL).
 *               A (key, IV) pair must never be reused: reusing a
 *               counter block exposes the XOR of the two plaintexts.
 */
void AES_CTR_xcrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv);

/**
 * @brief AES encryption or decryption in ECB mode with PKCS#7 padding.
 *
 * Encryption accepts any data_len (including 0) and always appends
 * PKCS#7 padding, so the ciphertext length is ((data_len / 16) + 1) * 16.
 * Decryption requires data_len to be a non-zero multiple of 16 and
 * strictly validates the PKCS#7 padding: the pad length must be in
 * [1, 16] and every pad byte must equal the pad length.
 *
 * ECB leaks plaintext patterns (equal plaintext blocks produce equal
 * ciphertext blocks) and is not recommended for confidentiality; it
 * is provided for teaching and compatibility.
 *
 * @param data      Pointer to the input data buffer (must not be NULL).
 * @param data_len  Length of the input data in bytes.
 * @param key       Pointer to the AES key (must not be NULL).
 * @param key_len   Key length: 16, 24 or 32 bytes.
 * @param operation ENCRYPT (0) or DECRYPT (1). Any other value is an error.
 * @param out_len   If not NULL, receives the valid output length:
 *                  ciphertext length for encryption, real plaintext
 *                  length (padding removed) for decryption.
 * @return          Newly allocated output buffer (caller must free()),
 *                  or NULL on any error: NULL input, unsupported key
 *                  length, invalid operation, ciphertext length not a
 *                  non-zero multiple of 16, invalid padding, or
 *                  allocation failure. On decryption failure no
 *                  plaintext is returned.
 */
U8 *aes_ecb_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation, U32 *out_len);

/**
 * @brief AES encryption or decryption in CBC mode with PKCS#7 padding.
 *
 * Same padding and error contract as aes_ecb_ex(). CBC requires an
 * unpredictable IV for each message encrypted under the same key.
 *
 * @param iv        16-byte initialization vector (must not be NULL).
 *                  All other parameters follow aes_ecb_ex().
 */
U8 *aes_cbc_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, const U8 *iv, U8 operation, U32 *out_len);

/**
 * @brief AES encryption or decryption in CTR mode (no padding).
 *
 * Output length always equals data_len. ENCRYPT and DECRYPT perform
 * the identical operation. The counter is the 128-bit big-endian
 * integer starting at @p iv, incremented after each block (NIST
 * SP 800-38A standard increment function, m = 128). A (key, IV)
 * pair must never be reused.
 *
 * @param iv        16-byte initial counter block (must not be NULL).
 *                  All other parameters follow aes_ecb_ex(), except
 *                  that decryption accepts any data_len, including 0
 *                  and non-multiples of 16.
 * @return          Newly allocated output buffer (caller must free()),
 *                  or NULL on NULL input, unsupported key length,
 *                  invalid operation, or allocation failure.
 */
U8 *aes_ctr_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, const U8 *iv, U8 operation, U32 *out_len);

/**
 * @brief AES-128 encryption or decryption in ECB mode with PKCS#7 padding.
 *
 * Compatibility entry point kept from the AES-128-only version: it
 * accepts only 16-byte keys (key_len must be 16) and otherwise behaves
 * exactly like aes_ecb_ex() with a 128-bit key. Use aes_ecb_ex(),
 * aes_cbc_ex() or aes_ctr_ex() for AES-192/256 and other modes.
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
