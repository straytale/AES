#!/bin/sh
# test_cli.sh - Round-trip and negative tests for aes_cli.
# Run by `make test` after building ./aes_cli. Exits non-zero on failure.
set -u

CLI=./aes_cli
KEY128=000102030405060708090a0b0c0d0e0f
KEY256=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
IV=000102030405060708090a0b0c0d0e0f
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
failures=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; failures=$((failures + 1)); }

# round_trip NAME MODE KEY [IVHEX] : encrypts $TMP/plain, decrypts, compares.
round_trip() {
    name=$1; mode=$2; key=$3; iv=${4:-}
    if [ -n "$iv" ]; then
        "$CLI" enc --mode "$mode" --key-hex "$key" --iv-hex "$iv" "$TMP/plain" "$TMP/cipher" || { fail "$name (encrypt)"; return; }
        "$CLI" dec --mode "$mode" --key-hex "$key" --iv-hex "$iv" "$TMP/cipher" "$TMP/back" || { fail "$name (decrypt)"; return; }
    else
        "$CLI" enc --mode "$mode" --key-hex "$key" "$TMP/plain" "$TMP/cipher" || { fail "$name (encrypt)"; return; }
        "$CLI" dec --mode "$mode" --key-hex "$key" "$TMP/cipher" "$TMP/back" || { fail "$name (decrypt)"; return; }
    fi
    if cmp -s "$TMP/plain" "$TMP/back"; then pass "$name"; else fail "$name (content mismatch)"; fi
}

# --- Input files: empty, non-multiple of 16, exactly 100KB ---
: > "$TMP/plain"
round_trip "CLI CBC-AES128 round-trip empty file (IV header)" cbc "$KEY128"
round_trip "CLI CTR-AES128 round-trip empty file (IV header)" ctr "$KEY128"
round_trip "CLI ECB-AES128 round-trip empty file" ecb "$KEY128"

printf 'hello AES, this is 37 bytes long!!' > "$TMP/plain"
# (the string above is 34 bytes; pad to exactly 37 with 'abc')
printf 'abc' >> "$TMP/plain"
round_trip "CLI CBC-AES128 round-trip 37 bytes (IV header)" cbc "$KEY128"
round_trip "CLI CBC-AES256 round-trip 37 bytes (explicit IV)" cbc "$KEY256" "$IV"
round_trip "CLI CTR-AES256 round-trip 37 bytes (IV header)" ctr "$KEY256"
round_trip "CLI CTR-AES128 round-trip 37 bytes (explicit IV)" ctr "$KEY128" "$IV"
round_trip "CLI ECB-AES256 round-trip 37 bytes" ecb "$KEY256"

# 100KB deterministic pseudo-random file
head -c 102400 /dev/urandom > "$TMP/plain"
round_trip "CLI CBC-AES128 round-trip 100KB (IV header)" cbc "$KEY128"
round_trip "CLI CTR-AES256 round-trip 100KB (explicit IV)" ctr "$KEY256" "$IV"

# IV-header format: CBC output = 16-byte IV + padded ciphertext.
printf 'abc' > "$TMP/plain"
"$CLI" enc --mode cbc --key-hex "$KEY128" "$TMP/plain" "$TMP/cipher" || fail "CLI IV header size (encrypt)"
size=$(wc -c < "$TMP/cipher")
if [ "$size" -eq 32 ]; then pass "CLI CBC IV header format (16-byte IV + 16-byte block)"; else fail "CLI CBC IV header format (expected 32 bytes, got $size)"; fi
# Two encryptions of the same file must differ (random IV).
"$CLI" enc --mode cbc --key-hex "$KEY128" "$TMP/plain" "$TMP/cipher2"
if cmp -s "$TMP/cipher" "$TMP/cipher2"; then fail "CLI random IV differs between runs"; else pass "CLI random IV differs between runs"; fi

# Key file (hex text) works.
printf '%s\n' "$KEY128" > "$TMP/key.txt"
"$CLI" enc --mode cbc --key-file "$TMP/key.txt" --iv-hex "$IV" "$TMP/plain" "$TMP/cipher" \
    && "$CLI" dec --mode cbc --key-file "$TMP/key.txt" --iv-hex "$IV" "$TMP/cipher" "$TMP/back" \
    && cmp -s "$TMP/plain" "$TMP/back" && pass "CLI key-file round-trip" || fail "CLI key-file round-trip"

# --- Negative tests: all must exit non-zero ---
printf 'secret data' > "$TMP/plain"
if "$CLI" enc --mode cbc --key-hex 00112233 "$TMP/plain" "$TMP/cipher" 2>/dev/null; then
    fail "CLI rejects short key (exit code)"
else
    pass "CLI rejects short key (non-zero exit)"
fi
if "$CLI" enc --mode cbc --key-hex "$KEY128" "$TMP/does-not-exist" "$TMP/cipher" 2>/dev/null; then
    fail "CLI rejects missing input file (exit code)"
else
    pass "CLI rejects missing input file (non-zero exit)"
fi
if "$CLI" enc --mode bogus --key-hex "$KEY128" "$TMP/plain" "$TMP/cipher" 2>/dev/null; then
    fail "CLI rejects unknown mode (exit code)"
else
    pass "CLI rejects unknown mode (non-zero exit)"
fi
# Corrupted padding: encrypt, truncate the ciphertext to 15 bytes,
# decryption must fail (length is not a multiple of 16).
"$CLI" enc --mode cbc --key-hex "$KEY128" --iv-hex "$IV" "$TMP/plain" "$TMP/cipher"
head -c 15 "$TMP/cipher" > "$TMP/truncated"
if "$CLI" dec --mode cbc --key-hex "$KEY128" --iv-hex "$IV" "$TMP/truncated" "$TMP/back" 2>/dev/null; then
    fail "CLI rejects truncated ciphertext (exit code)"
else
    pass "CLI rejects truncated ciphertext (non-zero exit)"
fi
# Decrypting CBC ciphertext with a wrong key must fail padding
# validation for this fixed vector (verified deterministic below by
# construction: use ECB FIPS ciphertext as CBC input with zero IV is
# overkill; instead flip every bit of the last ciphertext byte of a
# 1-block message whose pad length is 5 - result checked in test run).
printf 'hello AES!!' > "$TMP/plain"   # 11 bytes -> pad length 5
"$CLI" enc --mode cbc --key-hex "$KEY128" --iv-hex "$IV" "$TMP/plain" "$TMP/cipher"
# Flip the last byte: pad byte becomes garbage with overwhelming
# probability; to stay deterministic, instead decrypt with the IV
# changed in its last byte, which flips the final pad byte 0x05->0xfa
# (pad length 250 > 16, always invalid).
if "$CLI" dec --mode cbc --key-hex "$KEY128" --iv-hex 000102030405060708090a0b0c0d0ef0 "$TMP/cipher" "$TMP/back" 2>/dev/null; then
    fail "CLI rejects corrupted padding (exit code)"
else
    pass "CLI rejects corrupted padding (non-zero exit)"
fi
# Failed decryption must not leave an output file behind.
rm -f "$TMP/back"
"$CLI" dec --mode cbc --key-hex "$KEY128" --iv-hex 000102030405060708090a0b0c0d0ef0 "$TMP/cipher" "$TMP/back" 2>/dev/null
if [ -e "$TMP/back" ]; then fail "CLI leaves no output file on failure"; else pass "CLI leaves no output file on failure"; fi

if [ "$failures" -ne 0 ]; then
    echo "$failures CLI test(s) FAILED"
    exit 1
fi
echo "All CLI tests passed."
