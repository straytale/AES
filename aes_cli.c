/*
 * aes_cli.c - Command-line file encryption tool for the AES library.
 *
 * Usage:
 *   aes_cli enc|dec --mode ecb|cbc|ctr (--key-hex HEX | --key-file FILE)
 *           [--iv-hex HEX] INPUT OUTPUT
 *
 * Key: --key-hex takes 32, 48 or 64 hex characters (AES-128/192/256).
 *      --key-file reads a file holding either the raw key bytes
 *      (16/24/32 bytes) or the same hex text (surrounding whitespace
 *      is ignored).
 *
 * IV handling:
 *   - ECB never uses an IV; the output file is the raw ciphertext.
 *   - CBC/CTR encryption with --iv-hex uses that IV and writes only
 *     the ciphertext. Without --iv-hex a random IV is generated from
 *     /dev/urandom and stored as the first 16 bytes of the output
 *     file, followed by the ciphertext.
 *   - CBC/CTR decryption mirrors this: with --iv-hex the whole input
 *     is ciphertext; without it, the first 16 bytes are read as the
 *     IV and the rest as ciphertext.
 *
 * Errors (bad key length, unreadable input, invalid padding, ...)
 * print a message to stderr and exit non-zero; no output file is
 * left behind on failure.
 *
 * Exit codes: 0 success, 1 usage error, 2 file I/O error,
 *             3 cryptographic failure (e.g. padding validation).
 *
 * Security notes: ECB leaks plaintext patterns and is not suitable
 * for confidentiality. CBC needs an unpredictable IV per message;
 * the auto-generated random IV satisfies this, a fixed --iv-hex
 * generally does not. CTR (key, IV) pairs must never repeat. None
 * of these modes authenticates the data; tampering is not detected
 * (except when it happens to break CBC/ECB padding).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "aes.h"

static void print_usage(FILE *out)
{
    fprintf(out,
            "Usage: aes_cli enc|dec --mode ecb|cbc|ctr\n"
            "               (--key-hex HEX | --key-file FILE)\n"
            "               [--iv-hex HEX] INPUT OUTPUT\n"
            "\n"
            "  --key-hex   32/48/64 hex chars (AES-128/192/256)\n"
            "  --key-file  file with raw key bytes or hex text\n"
            "  --iv-hex    32 hex chars; CBC/CTR only. When omitted,\n"
            "              encryption prepends a random IV (first 16\n"
            "              bytes of the output) and decryption reads\n"
            "              the IV back from the first 16 input bytes.\n");
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Parse exactly out_len bytes from a hex string. Returns 0 on success. */
static int parse_hex(const char *text, U8 *out, size_t out_len)
{
    if (strlen(text) != out_len * 2)
        return -1;
    for (size_t i = 0; i < out_len; i++)
    {
        int hi = hex_value(text[i * 2]);
        int lo = hex_value(text[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (U8)((hi << 4) | lo);
    }
    return 0;
}

/* Parse a key from hex text of length 32/48/64. Returns key_len or -1. */
static int parse_key_hex(const char *text, U8 *key, size_t key_cap)
{
    size_t hex_len = strlen(text);
    if (hex_len != 32 && hex_len != 48 && hex_len != 64)
        return -1;
    size_t key_len = hex_len / 2;
    if (key_len > key_cap)
        return -1;
    if (parse_hex(text, key, key_len) != 0)
        return -1;
    return (int)key_len;
}

static U8 *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return NULL;
    }
    long size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0)
    {
        fclose(f);
        return NULL;
    }
    U8 *data = malloc(size > 0 ? (size_t)size : 1);
    if (!data)
    {
        fclose(f);
        return NULL;
    }
    if (size > 0 && fread(data, 1, (size_t)size, f) != (size_t)size)
    {
        free(data);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)size;
    return data;
}

static int write_file(const char *path, const U8 *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len)
    {
        fclose(f);
        remove(path);
        return -1;
    }
    if (fclose(f) != 0)
    {
        remove(path);
        return -1;
    }
    return 0;
}

/* Load a key file: raw 16/24/32 bytes, or hex text. Returns key_len or -1. */
static int load_key_file(const char *path, U8 *key, size_t key_cap)
{
    size_t len = 0;
    U8 *data = read_file(path, &len);
    if (!data)
        return -1;

    int result = -1;
    if (len == 16 || len == 24 || len == 32)
    {
        if (len <= key_cap)
        {
            memcpy(key, data, len);
            result = (int)len;
        }
    }
    else
    {
        /* Hex text: strip whitespace, then parse. */
        char *text = malloc(len + 1);
        if (text)
        {
            size_t n = 0;
            for (size_t i = 0; i < len; i++)
            {
                if (!isspace((unsigned char)data[i]))
                    text[n++] = (char)data[i];
            }
            text[n] = '\0';
            result = parse_key_hex(text, key, key_cap);
            free(text);
        }
    }
    free(data);
    return result;
}

static int random_iv(U8 iv[AES_BLOCKLEN])
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return -1;
    size_t got = fread(iv, 1, AES_BLOCKLEN, f);
    fclose(f);
    return got == AES_BLOCKLEN ? 0 : -1;
}

enum mode
{
    MODE_ECB,
    MODE_CBC,
    MODE_CTR
};

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        print_usage(stderr);
        return 1;
    }

    U8 operation;
    if (strcmp(argv[1], "enc") == 0)
        operation = ENCRYPT;
    else if (strcmp(argv[1], "dec") == 0)
        operation = DECRYPT;
    else
    {
        fprintf(stderr, "error: first argument must be 'enc' or 'dec'\n");
        print_usage(stderr);
        return 1;
    }

    enum mode mode = MODE_ECB;
    int mode_set = 0;
    const char *key_hex = NULL;
    const char *key_file = NULL;
    const char *iv_hex = NULL;
    const char *input_path = NULL;
    const char *output_path = NULL;

    for (int i = 2; i < argc; i++)
    {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc)
        {
            const char *m = argv[++i];
            if (strcmp(m, "ecb") == 0)
                mode = MODE_ECB;
            else if (strcmp(m, "cbc") == 0)
                mode = MODE_CBC;
            else if (strcmp(m, "ctr") == 0)
                mode = MODE_CTR;
            else
            {
                fprintf(stderr, "error: unknown mode '%s' (use ecb, cbc or ctr)\n", m);
                return 1;
            }
            mode_set = 1;
        }
        else if (strcmp(argv[i], "--key-hex") == 0 && i + 1 < argc)
        {
            key_hex = argv[++i];
        }
        else if (strcmp(argv[i], "--key-file") == 0 && i + 1 < argc)
        {
            key_file = argv[++i];
        }
        else if (strcmp(argv[i], "--iv-hex") == 0 && i + 1 < argc)
        {
            iv_hex = argv[++i];
        }
        else if (argv[i][0] == '-')
        {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            print_usage(stderr);
            return 1;
        }
        else if (!input_path)
        {
            input_path = argv[i];
        }
        else if (!output_path)
        {
            output_path = argv[i];
        }
        else
        {
            fprintf(stderr, "error: too many file arguments\n");
            print_usage(stderr);
            return 1;
        }
    }

    if (!mode_set || !input_path || !output_path || (!key_hex && !key_file) || (key_hex && key_file))
    {
        fprintf(stderr, "error: --mode, exactly one of --key-hex/--key-file, INPUT and OUTPUT are required\n");
        print_usage(stderr);
        return 1;
    }
    if (mode == MODE_ECB && iv_hex)
    {
        fprintf(stderr, "error: --iv-hex is not used with ECB mode\n");
        return 1;
    }
    if (strcmp(input_path, output_path) == 0)
    {
        fprintf(stderr, "error: INPUT and OUTPUT must be different files\n");
        return 1;
    }

    U8 key[AES_KEYLEN_256];
    int key_len;
    if (key_hex)
    {
        key_len = parse_key_hex(key_hex, key, sizeof(key));
        if (key_len < 0)
        {
            fprintf(stderr, "error: --key-hex must be 32, 48 or 64 hex characters\n");
            return 1;
        }
    }
    else
    {
        key_len = load_key_file(key_file, key, sizeof(key));
        if (key_len < 0)
        {
            fprintf(stderr, "error: cannot load a 16/24/32-byte key from '%s'\n", key_file);
            return 2;
        }
    }

    U8 iv[AES_BLOCKLEN];
    int iv_from_header = 0; /* CBC/CTR without --iv-hex */
    if (mode != MODE_ECB)
    {
        if (iv_hex)
        {
            if (parse_hex(iv_hex, iv, AES_BLOCKLEN) != 0)
            {
                fprintf(stderr, "error: --iv-hex must be 32 hex characters\n");
                return 1;
            }
        }
        else
        {
            iv_from_header = 1;
        }
    }

    size_t in_len = 0;
    U8 *in_data = read_file(input_path, &in_len);
    if (!in_data)
    {
        fprintf(stderr, "error: cannot read input file '%s'\n", input_path);
        return 2;
    }
    if (in_len > UINT32_MAX - AES_BLOCKLEN)
    {
        fprintf(stderr, "error: input file too large\n");
        free(in_data);
        return 2;
    }

    const U8 *cipher_input = in_data;
    size_t cipher_len = in_len;
    if (operation == DECRYPT && iv_from_header)
    {
        if (in_len < AES_BLOCKLEN)
        {
            fprintf(stderr, "error: input too short to contain an IV header\n");
            free(in_data);
            return 3;
        }
        memcpy(iv, in_data, AES_BLOCKLEN);
        cipher_input = in_data + AES_BLOCKLEN;
        cipher_len = in_len - AES_BLOCKLEN;
    }
    if (operation == ENCRYPT && iv_from_header)
    {
        if (random_iv(iv) != 0)
        {
            fprintf(stderr, "error: cannot obtain a random IV from /dev/urandom\n");
            free(in_data);
            return 2;
        }
    }

    U32 out_len = 0;
    U8 *out_data = NULL;
    if (mode == MODE_ECB)
        out_data = aes_ecb_ex(cipher_input, (U32)cipher_len, key, (U8)key_len, operation, &out_len);
    else if (mode == MODE_CBC)
        out_data = aes_cbc_ex(cipher_input, (U32)cipher_len, key, (U8)key_len, iv, operation, &out_len);
    else
        out_data = aes_ctr_ex(cipher_input, (U32)cipher_len, key, (U8)key_len, iv, operation, &out_len);

    if (!out_data)
    {
        if (operation == DECRYPT && mode != MODE_CTR)
            fprintf(stderr, "error: decryption failed (wrong key or corrupted ciphertext / invalid padding)\n");
        else
            fprintf(stderr, "error: %s failed\n", operation == ENCRYPT ? "encryption" : "decryption");
        free(in_data);
        return 3;
    }

    int write_rc;
    if (operation == ENCRYPT && iv_from_header)
    {
        /* Output format: IV (16 bytes) || ciphertext. */
        U8 *framed = malloc(AES_BLOCKLEN + (size_t)out_len);
        if (!framed)
        {
            fprintf(stderr, "error: out of memory\n");
            free(out_data);
            free(in_data);
            return 2;
        }
        memcpy(framed, iv, AES_BLOCKLEN);
        memcpy(framed + AES_BLOCKLEN, out_data, out_len);
        write_rc = write_file(output_path, framed, AES_BLOCKLEN + (size_t)out_len);
        free(framed);
    }
    else
    {
        write_rc = write_file(output_path, out_data, out_len);
    }

    free(out_data);
    free(in_data);
    if (write_rc != 0)
    {
        fprintf(stderr, "error: cannot write output file '%s'\n", output_path);
        return 2;
    }
    return 0;
}
