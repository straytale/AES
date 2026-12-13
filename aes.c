/*
 * aes.c - AES block cipher (128/192/256-bit keys) with ECB, CBC and
 * CTR modes, plus PKCS#7 wrappers for ECB/CBC.
 *
 * The block-cipher core (sbox/rsbox tables and the round functions)
 * follows the structure of the public-domain tiny-AES-c implementation
 * by kokke (https://github.com/kokke/tiny-AES-c). This file is
 * distributed under the MIT License; see LICENSE.
 *
 * Educational implementation: ECB mode leaks plaintext patterns and
 * the table lookups are not constant-time (constant-time behaviour
 * has not been analysed or verified). Do not use for real data.
 */
#include "aes.h"
#include <string.h>
#include <stdlib.h>

#define Nb 4

static const U8 sbox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16};

static const U8 rsbox[256] = {
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
    0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87,
    0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D,
    0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2,
    0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA,
    0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A,
    0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02,
    0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA,
    0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85,
    0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89,
    0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20,
    0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31,
    0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D,
    0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0,
    0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26,
    0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D};

static const U8 Rcon[11] = {
    0x00, 0x01, 0x02, 0x04,
    0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36};

/* FIPS-197 key expansion for Nk = 4, 6 or 8 words (128/192/256-bit
   keys); the round count is Nr = Nk + 6 (10, 12 or 14). */
static void KeyExpansion(U8 *RoundKey, const U8 *Key, unsigned Nk)
{
    unsigned i, j;
    unsigned Nr = Nk + 6;
    U8 temp[4];

    for (i = 0; i < Nk; ++i)
    {
        RoundKey[i * 4 + 0] = Key[i * 4 + 0];
        RoundKey[i * 4 + 1] = Key[i * 4 + 1];
        RoundKey[i * 4 + 2] = Key[i * 4 + 2];
        RoundKey[i * 4 + 3] = Key[i * 4 + 3];
    }

    for (i = Nk; i < Nb * (Nr + 1); ++i)
    {
        for (j = 0; j < 4; ++j)
        {
            temp[j] = RoundKey[(i - 1) * 4 + j];
        }
        if (i % Nk == 0)
        {
            U8 t = temp[0];
            temp[0] = sbox[temp[1]];
            temp[1] = sbox[temp[2]];
            temp[2] = sbox[temp[3]];
            temp[3] = sbox[t];
            temp[0] ^= Rcon[i / Nk];
        }
        else if (Nk == 8 && i % Nk == 4)
        {
            /* AES-256 only: extra SubWord halfway through each key. */
            for (j = 0; j < 4; ++j)
                temp[j] = sbox[temp[j]];
        }
        for (j = 0; j < 4; ++j)
        {
            RoundKey[i * 4 + j] = RoundKey[(i - Nk) * 4 + j] ^ temp[j];
        }
    }
}

static void AddRoundKey(U8 round, U8 *state, const U8 *RoundKey)
{
    for (U8 i = 0; i < 16; ++i)
    {
        state[i] ^= RoundKey[round * Nb * 4 + i];
    }
}

static void SubBytes(U8 *state)
{
    for (U8 i = 0; i < 16; ++i)
    {
        state[i] = sbox[state[i]];
    }
}

static void InvSubBytes(U8 *state)
{
    for (U8 i = 0; i < 16; ++i)
    {
        state[i] = rsbox[state[i]];
    }
}

static void ShiftRows(U8 *state)
{
    U8 tmp;

    tmp = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = tmp;

    tmp = state[2];
    state[2] = state[10];
    state[10] = tmp;
    tmp = state[6];
    state[6] = state[14];
    state[14] = tmp;

    tmp = state[3];
    state[3] = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = tmp;
}

static void InvShiftRows(U8 *state)
{
    U8 tmp;

    tmp = state[13];
    state[13] = state[9];
    state[9] = state[5];
    state[5] = state[1];
    state[1] = tmp;

    tmp = state[2];
    state[2] = state[10];
    state[10] = tmp;
    tmp = state[6];
    state[6] = state[14];
    state[14] = tmp;

    tmp = state[3];
    state[3] = state[7];
    state[7] = state[11];
    state[11] = state[15];
    state[15] = tmp;
}

static U8 xtime(U8 x)
{
    return (x << 1) ^ ((x >> 7) * 0x1b);
}

static void MixColumns(U8 *state)
{
    U8 Tmp, Tm, t;
    for (U8 i = 0; i < 4; ++i)
    {
        t = state[i * 4 + 0];
        Tmp = state[i * 4 + 0] ^ state[i * 4 + 1] ^ state[i * 4 + 2] ^ state[i * 4 + 3];
        Tm = state[i * 4 + 0] ^ state[i * 4 + 1];
        Tm = xtime(Tm);
        state[i * 4 + 0] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 1] ^ state[i * 4 + 2];
        Tm = xtime(Tm);
        state[i * 4 + 1] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 2] ^ state[i * 4 + 3];
        Tm = xtime(Tm);
        state[i * 4 + 2] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 3] ^ t;
        Tm = xtime(Tm);
        state[i * 4 + 3] ^= Tm ^ Tmp;
    }
}

static U8 mul(U8 x, U8 y)
{
    return (((y & 1) * x) ^
            ((y >> 1 & 1) * xtime(x)) ^
            ((y >> 2 & 1) * xtime(xtime(x))) ^
            ((y >> 3 & 1) * xtime(xtime(xtime(x)))) ^
            ((y >> 4 & 1) * xtime(xtime(xtime(xtime(x))))));
}

static void InvMixColumns(U8 *state)
{
    U8 a, b, c, d;
    for (U8 i = 0; i < 4; ++i)
    {
        a = state[i * 4 + 0];
        b = state[i * 4 + 1];
        c = state[i * 4 + 2];
        d = state[i * 4 + 3];

        state[i * 4 + 0] = mul(a, 0x0e) ^ mul(b, 0x0b) ^ mul(c, 0x0d) ^ mul(d, 0x09);
        state[i * 4 + 1] = mul(a, 0x09) ^ mul(b, 0x0e) ^ mul(c, 0x0b) ^ mul(d, 0x0d);
        state[i * 4 + 2] = mul(a, 0x0d) ^ mul(b, 0x09) ^ mul(c, 0x0e) ^ mul(d, 0x0b);
        state[i * 4 + 3] = mul(a, 0x0b) ^ mul(b, 0x0d) ^ mul(c, 0x09) ^ mul(d, 0x0e);
    }
}

static void Cipher(U8 *state, const U8 *RoundKey, U8 Nr)
{
    AddRoundKey(0, state, RoundKey);
    for (U8 round = 1; round < Nr; ++round)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(round, state, RoundKey);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(Nr, state, RoundKey);
}

static void InvCipher(U8 *state, const U8 *RoundKey, U8 Nr)
{
    AddRoundKey(Nr, state, RoundKey);
    for (U8 round = (U8)(Nr - 1); round > 0; --round)
    {
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(round, state, RoundKey);
        InvMixColumns(state);
    }
    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(0, state, RoundKey);
}

int AES_init_ctx_ex(AES_ctx *ctx, const U8 *key, U8 key_len)
{
    if (!ctx || !key)
        return -1;
    if (key_len != AES_KEYLEN_128 && key_len != AES_KEYLEN_192 && key_len != AES_KEYLEN_256)
        return -1;
    ctx->Nr = (U8)(key_len / 4 + 6);
    KeyExpansion(ctx->RoundKey, key, key_len / 4);
    return 0;
}

void AES_init_ctx(AES_ctx *ctx, const U8 *key)
{
    (void)AES_init_ctx_ex(ctx, key, AES_KEYLEN_128);
}

void AES_ECB_encrypt(const AES_ctx *ctx, U8 *buf)
{
    if (!ctx || !buf)
        return;
    Cipher(buf, ctx->RoundKey, ctx->Nr);
}

void AES_ECB_decrypt(const AES_ctx *ctx, U8 *buf)
{
    if (!ctx || !buf)
        return;
    InvCipher(buf, ctx->RoundKey, ctx->Nr);
}

void AES_CBC_encrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv)
{
    if (!ctx || !buf || !iv || (length % AES_BLOCKLEN) != 0)
        return;
    U8 prev[AES_BLOCKLEN];
    memcpy(prev, iv, AES_BLOCKLEN);
    for (U32 i = 0; i < length; i += AES_BLOCKLEN)
    {
        for (U8 j = 0; j < AES_BLOCKLEN; ++j)
            buf[i + j] ^= prev[j];
        Cipher(buf + i, ctx->RoundKey, ctx->Nr);
        memcpy(prev, buf + i, AES_BLOCKLEN);
    }
}

void AES_CBC_decrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv)
{
    if (!ctx || !buf || !iv || (length % AES_BLOCKLEN) != 0)
        return;
    U8 prev[AES_BLOCKLEN];
    U8 saved[AES_BLOCKLEN];
    memcpy(prev, iv, AES_BLOCKLEN);
    for (U32 i = 0; i < length; i += AES_BLOCKLEN)
    {
        memcpy(saved, buf + i, AES_BLOCKLEN);
        InvCipher(buf + i, ctx->RoundKey, ctx->Nr);
        for (U8 j = 0; j < AES_BLOCKLEN; ++j)
            buf[i + j] ^= prev[j];
        memcpy(prev, saved, AES_BLOCKLEN);
    }
}

/* SP 800-38A standard increment function with m = 128: the whole
   128-bit counter block is incremented as a big-endian integer. */
static void ctr_increment(U8 counter[AES_BLOCKLEN])
{
    for (int i = AES_BLOCKLEN - 1; i >= 0; --i)
    {
        if (++counter[i] != 0)
            break;
    }
}

void AES_CTR_xcrypt_buffer(const AES_ctx *ctx, U8 *buf, U32 length, const U8 *iv)
{
    if (!ctx || !buf || !iv)
        return;
    U8 counter[AES_BLOCKLEN];
    U8 keystream[AES_BLOCKLEN];
    memcpy(counter, iv, AES_BLOCKLEN);
    U32 offset = 0;
    while (offset < length)
    {
        memcpy(keystream, counter, AES_BLOCKLEN);
        Cipher(keystream, ctx->RoundKey, ctx->Nr);
        U32 chunk = length - offset;
        if (chunk > AES_BLOCKLEN)
            chunk = AES_BLOCKLEN;
        for (U32 j = 0; j < chunk; ++j)
            buf[offset + j] ^= keystream[j];
        ctr_increment(counter);
        offset += chunk;
    }
}

/* Best-effort wipe that the compiler may not optimize away. */
static void secure_zero(void *ptr, size_t len)
{
    volatile U8 *p = (volatile U8 *)ptr;
    while (len-- > 0)
        *p++ = 0;
}

/* Shared ECB/CBC wrapper with PKCS#7. iv == NULL selects ECB.
   See aes.h for the full contract. */
static U8 *aes_padded_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len,
                         const U8 *iv, U8 operation, U32 *out_len)
{
    if (!data || !key)
        return NULL;
    if (key_len != AES_KEYLEN_128 && key_len != AES_KEYLEN_192 && key_len != AES_KEYLEN_256)
        return NULL;

    /* An unknown operation must never fall through and return the
       input (plaintext) unchanged. */
    if (operation != ENCRYPT && operation != DECRYPT)
        return NULL;

    U32 padded_len;
    if (operation == ENCRYPT)
    {
        /* Guard the padding arithmetic against U32 wraparound. */
        if (data_len > UINT32_MAX - AES_BLOCKLEN)
            return NULL;
        padded_len = ((data_len / AES_BLOCKLEN) + 1) * AES_BLOCKLEN;
    }
    else
    {
        /* Ciphertext is a whole number of blocks and is never empty:
           even an empty plaintext encrypts to one padding block. */
        if (data_len == 0 || (data_len % AES_BLOCKLEN) != 0)
            return NULL;
        padded_len = data_len;
    }

    U8 *buffer = malloc(padded_len);
    if (!buffer)
        return NULL;

    memcpy(buffer, data, data_len);

    AES_ctx ctx;
    if (AES_init_ctx_ex(&ctx, key, key_len) != 0)
    {
        secure_zero(buffer, padded_len);
        free(buffer);
        return NULL;
    }

    if (operation == ENCRYPT)
    {
        /* PKCS#7 padding: pad is always in [1, 16]. */
        U8 pad = (U8)(padded_len - data_len);
        for (U32 i = data_len; i < padded_len; i++)
            buffer[i] = pad;

        if (iv)
        {
            AES_CBC_encrypt_buffer(&ctx, buffer, padded_len, iv);
        }
        else
        {
            for (U32 i = 0; i < padded_len; i += AES_BLOCKLEN)
                AES_ECB_encrypt(&ctx, buffer + i);
        }

        if (out_len)
            *out_len = padded_len;
    }
    else
    {
        if (iv)
        {
            AES_CBC_decrypt_buffer(&ctx, buffer, padded_len, iv);
        }
        else
        {
            for (U32 i = 0; i < padded_len; i += AES_BLOCKLEN)
                AES_ECB_decrypt(&ctx, buffer + i);
        }

        /* Strictly validate PKCS#7 padding before touching the
           buffer: pad must be in [1, 16] and every pad byte must
           equal pad. Any mismatch is an error, never raw output. */
        U8 pad = buffer[padded_len - 1];
        U8 bad = (pad < 1 || pad > AES_BLOCKLEN) ? 1 : 0;
        if (!bad)
        {
            for (U32 i = 0; i < pad; i++)
                bad |= (buffer[padded_len - 1 - i] != pad) ? 1 : 0;
        }
        if (bad)
        {
            secure_zero(&ctx, sizeof(ctx));
            secure_zero(buffer, padded_len);
            free(buffer);
            return NULL;
        }

        U32 plain_len = padded_len - pad;
        /* Zero the pad area so legacy aes128() callers that scan for
           a terminator still behave; aes128_ex() callers should use
           out_len, which is exact even for binary plaintext. */
        secure_zero(buffer + plain_len, pad);
        if (out_len)
            *out_len = plain_len;
    }

    secure_zero(&ctx, sizeof(ctx));
    return buffer;
}

U8 *aes_ecb_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation, U32 *out_len)
{
    return aes_padded_ex(data, data_len, key, key_len, NULL, operation, out_len);
}

U8 *aes_cbc_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, const U8 *iv, U8 operation, U32 *out_len)
{
    if (!iv)
        return NULL;
    return aes_padded_ex(data, data_len, key, key_len, iv, operation, out_len);
}

U8 *aes_ctr_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, const U8 *iv, U8 operation, U32 *out_len)
{
    if (!data || !key || !iv)
        return NULL;
    if (key_len != AES_KEYLEN_128 && key_len != AES_KEYLEN_192 && key_len != AES_KEYLEN_256)
        return NULL;
    if (operation != ENCRYPT && operation != DECRYPT)
        return NULL;

    U8 *buffer = malloc(data_len > 0 ? data_len : 1);
    if (!buffer)
        return NULL;
    memcpy(buffer, data, data_len);

    AES_ctx ctx;
    if (AES_init_ctx_ex(&ctx, key, key_len) != 0)
    {
        secure_zero(buffer, data_len);
        free(buffer);
        return NULL;
    }
    AES_CTR_xcrypt_buffer(&ctx, buffer, data_len, iv);
    secure_zero(&ctx, sizeof(ctx));

    if (out_len)
        *out_len = data_len;
    return buffer;
}

U8 *aes128_ex(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation, U32 *out_len)
{
    /* Kept AES-128-only for compatibility: 24/32-byte keys are
       rejected here; use aes_ecb_ex() for AES-192/256. */
    if (key_len != AES_KEYLEN_128)
        return NULL;
    return aes_padded_ex(data, data_len, key, key_len, NULL, operation, out_len);
}

U8 *aes128(const U8 *data, U32 data_len, const U8 *key, U8 key_len, U8 operation)
{
    return aes128_ex(data, data_len, key, key_len, operation, NULL);
}
