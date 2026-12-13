# AES

以純 C 從零實作的 AES 區塊加密，支援 AES-128／192／256 三種金鑰長度與 ECB、CBC、CTR 三種模式，可加解密任意長度資料，並附檔案加解密 CLI 工具。零外部相依、結構清晰，適合作為密碼學學習範例或嵌入式專案的輕量加密模組。

本專案定位為教學／示範用途：各模式的安全條件與限制見「安全與限制」，使用前請先讀完該節。

## 功能特色

- 完整 AES 加解密：KeyExpansion（Nk=4／6／8，對應 10／12／14 輪）、SubBytes、ShiftRows、MixColumns 與對應逆運算
- 三種模式：ECB、CBC（PKCS#7 padding）、CTR（串流式、無 padding，counter 為 128-bit big-endian 遞增，依 SP 800-38A 標準遞增函式）
- 一站式 API：`aes_ecb_ex()`、`aes_cbc_ex()`、`aes_ctr_ex()` 傳入資料、金鑰（16／24／32 bytes，依 `key_len` 自動選擇 AES-128／192／256）與 IV 即可加解密，並透過 `out_len` 回傳真實輸出長度
- 解密嚴格驗證 padding：pad 長度必須在 1–16 且所有 pad byte 相等，驗證失敗回傳 NULL，不回傳未驗證資料
- CLI 工具 `aes_cli`：檔案加解密，支援 `--key-hex`／`--key-file` 給金鑰；CBC／CTR 未指定 `--iv-hex` 時自動產生隨機 IV 並前置於輸出檔檔頭（前 16 bytes），解密時自動讀回
- 底層單區塊與緩衝區介面 `AES_init_ctx_ex()`、`AES_ECB_encrypt()`／`AES_ECB_decrypt()`、`AES_CBC_encrypt_buffer()`／`AES_CBC_decrypt_buffer()`、`AES_CTR_xcrypt_buffer()`，方便自行組裝
- 輸入驗證：NULL 指標、不支援的金鑰長度、非法 operation、密文長度非 16 倍數與記憶體配置失敗皆回傳 NULL；CLI 錯誤印至 stderr 並以非零結束碼退出，失敗不留輸出檔
- 相容包裝：`aes128_ex()`／`aes128()`／`AES_init_ctx()` 保留舊簽名與 AES-128 專屬行為（`aes128_ex()` 仍只接受 16-byte 金鑰）
- 內建測試程式：NIST 已知答案向量測試（`test_aes.c`）、往返與隨機壓力測試（`main.c`）、CLI 往返與負面測試（`test_cli.sh`）

## 前置需求

- 作業系統：跨平台（Windows／Linux／macOS 皆可，僅用 C 標準函式庫；CLI 自動產生 IV 使用 `/dev/urandom`，非 POSIX 環境請改以 `--iv-hex` 明確指定 IV）
- 支援 C11 的編譯器，如 GCC 或 Clang
- `make`（或直接以編譯器指令建置，見下）
- 無第三方相依套件；`aes_*_ex()` 包裝函式使用 `malloc`，底層緩衝區函式不需要動態記憶體

## 建置 / 安裝

```bash
make
```

或不用 make 直接編譯：

```bash
gcc -Wall -Wextra -std=c11 -O2 -I. -o aes_test main.c aes.c
gcc -Wall -Wextra -std=c11 -O2 -I. -o test_aes test_aes.c aes.c
gcc -Wall -Wextra -std=c11 -O2 -I. -o aes_cli aes_cli.c aes.c
```

要把 AES 用進自己的專案，只需複製 `aes.c` 與 `aes.h` 並一併編譯。

## 使用方式

### CLI 工具

```bash
# CBC 加密（自動產生隨機 IV，存於輸出檔前 16 bytes）
./aes_cli enc --mode cbc --key-hex 000102030405060708090a0b0c0d0e0f plain.txt cipher.bin
# 解密（自動讀回檔頭 IV）
./aes_cli dec --mode cbc --key-hex 000102030405060708090a0b0c0d0e0f cipher.bin plain.out

# CTR + AES-256 + 明確指定 IV（輸出不含 IV 檔頭）
./aes_cli enc --mode ctr --key-hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --iv-hex 000102030405060708090a0b0c0d0e0f plain.txt cipher.bin

# 金鑰改由檔案提供（原始 16／24／32 bytes，或 hex 文字）
./aes_cli enc --mode cbc --key-file key.bin plain.txt cipher.bin
```

| 參數 | 說明 |
|---|---|
| `enc`／`dec` | 加密或解密（第一個參數） |
| `--mode ecb\|cbc\|ctr` | 模式（必填） |
| `--key-hex HEX` | 金鑰 hex 字串：32／48／64 字元（AES-128／192／256） |
| `--key-file FILE` | 金鑰檔：原始金鑰 bytes（16／24／32）或 hex 文字（忽略空白） |
| `--iv-hex HEX` | IV，32 個 hex 字元（16 bytes）；僅 CBC／CTR。未指定時加密自動產生隨機 IV 並前置於輸出檔（前 16 bytes），解密自動讀回 |
| `INPUT OUTPUT` | 輸入與輸出檔案路徑（不可相同） |

結束碼：0 成功、1 用法錯誤、2 檔案 I/O 錯誤、3 加解密失敗（例如 padding 驗證失敗）。失敗時不留下輸出檔。

輸出檔格式：ECB 與指定 `--iv-hex` 的 CBC／CTR 為純密文；未指定 `--iv-hex` 的 CBC／CTR 為「IV（16 bytes）‖ 密文」。

### 程式庫 API

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aes.h"

int main(void)
{
    const U8 key[AES_KEYLEN_256] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    const U8 iv[AES_BLOCKLEN] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    const U8 msg[] = "hello AES";
    U32 enc_len = 0, dec_len = 0;

    U8 *enc = aes_cbc_ex(msg, 9, key, AES_KEYLEN_256, iv, ENCRYPT, &enc_len);
    if (!enc) return 1;               /* 加密失敗 */
    U8 *dec = aes_cbc_ex(enc, enc_len, key, AES_KEYLEN_256, iv, DECRYPT, &dec_len);
    if (!dec) { free(enc); return 1; } /* 解密或 padding 驗證失敗 */

    printf("dec_len=%u, dec=%.*s\n", dec_len, (int)dec_len, dec);
    free(enc);
    free(dec);
    return 0;
}
```

API 參數說明（`aes_ecb_ex()`／`aes_cbc_ex()`／`aes_ctr_ex()` 共通）：

| 參數 | 說明 |
|---|---|
| `data` | 輸入資料（加密為明文、解密為密文），不可為 NULL |
| `data_len`（`U32`） | 輸入長度（bytes）。加密可為任意值（含 0）；ECB／CBC 解密必須是 16 的非零倍數；CTR 解密任意值皆可 |
| `key` | AES 金鑰，不可為 NULL |
| `key_len` | 金鑰長度：16／24／32（AES-128／192／256） |
| `iv` | 16-byte IV（CBC／CTR 用），不可為 NULL；CTR 時為起始 counter |
| `operation` | `ENCRYPT`（0）或 `DECRYPT`（1）；其他值回傳 NULL。CTR 加解密為同一運算 |
| `out_len` | 可為 NULL；非 NULL 時寫入輸出長度（ECB／CBC 加密為密文長度、解密為去除 padding 後的明文長度；CTR 與輸入等長） |
| 回傳值 | 新配置的輸出緩衝區，呼叫者負責 `free()`；任何錯誤回傳 NULL |

相容介面：`aes128_ex()`／`aes128()` 與 `AES_init_ctx()` 行為與 AES-128 專屬版本相同——`aes128_ex()` 只接受 16-byte 金鑰，24／32-byte 金鑰請改用 `aes_ecb_ex()` 等通用介面。

底層介面：先以 `AES_init_ctx_ex(&ctx, key, key_len)` 展開金鑰（回傳 0 成功、-1 失敗），再以 `AES_ECB_encrypt(&ctx, buf)`／`AES_ECB_decrypt(&ctx, buf)` 就地處理單一區塊，或以 `AES_CBC_encrypt_buffer()`／`AES_CBC_decrypt_buffer()`（長度須為 16 倍數、不含 padding）、`AES_CTR_xcrypt_buffer()`（任意長度）就地處理緩衝區。

## 輸出範例

執行測試套件（實測輸出）：

```
$ make test
./test_aes
PASS: FIPS-197 C.1 AES-128
PASS: FIPS-197 C.2 AES-192
PASS: FIPS-197 C.3 AES-256
PASS: SP 800-38A F.1.1 ECB-AES128 block 1
PASS: SP 800-38A F.1.1 ECB-AES128 block 2
PASS: SP 800-38A F.1.1 ECB-AES128 block 3
PASS: SP 800-38A F.1.1 ECB-AES128 block 4
PASS: SP 800-38A F.2.1 CBC-AES128.Encrypt (4 blocks)
PASS: SP 800-38A F.2.2 CBC-AES128.Decrypt (4 blocks)
PASS: SP 800-38A F.5.1 CTR-AES128.Encrypt (4 blocks)
PASS: SP 800-38A F.5.1 CTR-AES128.Decrypt (4 blocks)
PASS: AES KAT all-zero AES-128
PASS: wrapper round-trip 16 bytes (full padding block)
PASS: wrapper round-trip 0 bytes
PASS: wrapper rejects invalid operation
PASS: wrapper rejects ciphertext length 15
PASS: wrapper rejects empty ciphertext
PASS: wrapper rejects pad length 255
PASS: wrapper rejects pad length 0
PASS: wrapper rejects NULL data
PASS: wrapper rejects wrong key length
PASS: CBC-AES128 wrapper round-trip 37 bytes
PASS: CBC-AES128 wrapper round-trip 0 bytes
PASS: CBC-AES256 wrapper round-trip 100 bytes
PASS: ECB-AES256 wrapper round-trip 33 bytes
PASS: CTR-AES128 wrapper round-trip 37 bytes
PASS: CTR-AES256 wrapper round-trip 0 bytes
PASS: CBC wrapper rejects key length 15
PASS: CBC wrapper rejects key length 17
PASS: CBC wrapper rejects NULL IV
PASS: CTR wrapper rejects key length 31
PASS: CTR wrapper rejects invalid operation
PASS: ECB wrapper rejects key length 20
PASS: aes128_ex rejects 32-byte key (AES-128 only)
PASS: CBC wrapper rejects corrupted padding (pad length 0)
PASS: CBC wrapper rejects ciphertext length 17
All known-answer tests passed.
./aes_test
NULL input test: PASSED
5-byte input test: PASSED
16-byte input test: PASSED
18-byte input test: PASSED
32-byte input test: PASSED
34-byte input test: PASSED
Random stress test: PASSED
All AES-128 ECB tests passed.
sh ./test_cli.sh
PASS: CLI CBC-AES128 round-trip empty file (IV header)
PASS: CLI CTR-AES128 round-trip empty file (IV header)
PASS: CLI ECB-AES128 round-trip empty file
PASS: CLI CBC-AES128 round-trip 37 bytes (IV header)
PASS: CLI CBC-AES256 round-trip 37 bytes (explicit IV)
PASS: CLI CTR-AES256 round-trip 37 bytes (IV header)
PASS: CLI CTR-AES128 round-trip 37 bytes (explicit IV)
PASS: CLI ECB-AES256 round-trip 37 bytes
PASS: CLI CBC-AES128 round-trip 100KB (IV header)
PASS: CLI CTR-AES256 round-trip 100KB (explicit IV)
PASS: CLI CBC IV header format (16-byte IV + 16-byte block)
PASS: CLI random IV differs between runs
PASS: CLI key-file round-trip
PASS: CLI rejects short key (non-zero exit)
PASS: CLI rejects missing input file (non-zero exit)
PASS: CLI rejects unknown mode (non-zero exit)
PASS: CLI rejects truncated ciphertext (non-zero exit)
PASS: CLI rejects corrupted padding (non-zero exit)
PASS: CLI leaves no output file on failure
All CLI tests passed.
```

CLI 實測範例（9-byte 明文，CBC 未指定 IV：輸出 32 bytes ＝ IV 16 bytes ＋ 密文 16 bytes）：

```
$ printf 'hello AES' > demo.txt
$ ./aes_cli enc --mode cbc --key-hex 000102030405060708090a0b0c0d0e0f demo.txt demo.enc
$ ./aes_cli dec --mode cbc --key-hex 000102030405060708090a0b0c0d0e0f demo.enc demo.out
$ cat demo.out
hello AES
$ ./aes_cli enc --mode cbc --key-hex 0011 demo.txt x.enc
error: --key-hex must be 32, 48 or 64 hex characters
（結束碼 1）
```

上方 API 範例程式的輸出：

```
dec_len=9, dec=hello AES
```

## 專案結構

| 檔案 | 說明 |
|---|---|
| `aes.c` | AES 核心實作（S-box、KeyExpansion、各輪運算）、ECB／CBC／CTR 模式與 PKCS#7 包裝層 |
| `aes.h` | 型別、`AES_ctx` 與公開函式宣告 |
| `aes_cli.c` | 檔案加解密 CLI 工具（`aes_cli`） |
| `main.c` | 往返測試與隨機壓力測試程式（`aes_test`） |
| `test_aes.c` | NIST 已知答案向量與負面測試（`test_aes`） |
| `test_cli.sh` | CLI 往返、IV 檔頭與負面測試 |
| `Makefile` | 建置與 `test` 目標 |
| `LICENSE` | MIT 授權 |

## 運作原理

AES 以金鑰展開出 Nr+1 組 round key（AES-128／192／256 的 Nr 為 10／12／14，KeyExpansion 依 FIPS-197：Nk=8 時每組金鑰中段額外做一次 SubWord），對每個 16-byte 區塊進行 Nr 輪運算：初始 AddRoundKey 後，前 Nr−1 輪依序執行 SubBytes、ShiftRows、MixColumns、AddRoundKey，最後一輪省略 MixColumns；解密以對應逆運算反向執行。模式依 SP 800-38A：ECB 逐塊獨立加密；CBC 加密前先與前一密文區塊（第一塊與 IV）XOR，解密後再 XOR 回來；CTR 把遞增的 counter（128-bit big-endian，SP 800-38A 標準遞增函式）加密成 keystream 與資料 XOR，加解密相同。包裝層在 ECB／CBC 加密前依 PKCS#7 補齊至 16 的倍數（明文恰為整數倍時補一整塊），解密時嚴格驗證並移除 padding，任一檢查失敗即回傳 NULL；CTR 不使用 padding。CLI 未指定 IV 時以 `/dev/urandom` 產生隨機 IV 並前置於輸出檔。

## 安全與限制

- **ECB 不建議用於保密**：相同明文區塊產生相同密文區塊，會洩漏資料模式；僅適合教學與理解區塊加密原理。需要保密時請用 CBC 或 CTR，並注意下列條件。
- **CBC 需要不可預測的 IV**：同一把金鑰下，每則訊息的 IV 必須不可預測（例如隨機產生）；固定或可預測的 IV 會洩漏訊息開頭是否相同等資訊。CLI 未指定 `--iv-hex` 時自動產生隨機 IV，符合此要求；以 `--iv-hex` 固定 IV 僅適合測試。
- **CTR 的 (key, IV) 不可重用**：同一把金鑰下重用相同 IV（counter 起點）會使兩份密文的 XOR 等於兩份明文的 XOR，直接洩漏內容。CLI 隨機 IV 使重用機率極低，但大量訊息下仍應規劃 nonce 管理；資料長度也不可使 counter 繞回起點（單一 IV 最多加密 2^128 個區塊，實務上遠低於此）。
- **無完整性保護**：ECB／CBC／CTR 都不驗證密文是否被竄改。解密回傳 NULL 只代表 padding 不合法；攻擊者若能反覆查詢解密結果，仍可能發動 padding oracle 攻擊，CTR 密文被翻轉位元更會直接翻轉對應明文位元。需要驗證來源時必須另加 MAC／AEAD（如 GCM，本專案未實作）。
- **非 constant-time（未驗證）**：S-box 查表與位元乘法可能受 cache timing 側通道影響；本專案未做 constant-time 分析或驗證，不宣稱抗側通道，不適合在可被量測時間的環境中保護高價值金鑰。
- **金鑰管理不在範圍內**：金鑰的產生、儲存與傳輸需由使用方負責；本實作使用後會清除內部的 round key 副本，但呼叫者的金鑰緩衝區需自行妥善處理。CLI 以命令列傳入金鑰會出現在 process 列表中，敏感環境請改用 `--key-file` 並妥善保管該檔。
- 加密長度上限受 `U32` 參數限制，接近上限時回傳 NULL 而非溢位；CLI 將整個檔案讀入記憶體，不適合超大檔案。

## 測試

```bash
make test
```

測試覆蓋：

- `test_aes`：已知答案向量——FIPS-197 附錄 C.1／C.2／C.3（AES-128／192／256）、NIST SP 800-38A F.1.1 ECB-AES128 四個區塊、F.2.1／F.2.2 CBC-AES128 加解密四個區塊、F.5.1 CTR-AES128 加解密四個區塊、全零金鑰／明文向量；包裝層往返（ECB／CBC／CTR × AES-128／256，含 0、33、37、100 bytes）；負面測試（非法 operation、密文長度非 16 倍數、pad 長度 0 與 255、CBC 損壞 padding、NULL 輸入、NULL IV、金鑰長度 15／17／20／31、`aes128_ex()` 拒絕 32-byte 金鑰）皆須回傳 NULL。任一失敗以非零結束碼退出，失敗時印出 expected／got hex。
- `aes_test`：NULL 輸入、5／16／18／32／34 bytes 往返測試（驗證輸出長度與內容），以及固定種子的 1000 次隨機長度壓力測試。
- `test_cli.sh`：CLI 往返——空檔、37 bytes、100KB × ECB／CBC／CTR × AES-128／256，涵蓋 IV 檔頭與明確 `--iv-hex` 兩種格式；IV 檔頭格式與隨機 IV 每次不同；`--key-file` 往返；負面測試（金鑰太短、輸入檔不存在、未知模式、密文截斷、padding 損壞）皆須非零結束碼，且失敗不留下輸出檔。

## 授權

MIT License，見 `LICENSE`。

區塊加密核心的寫法參考了 kokke 的 tiny-AES-c（public domain，https://github.com/kokke/tiny-AES-c）；本專案以 MIT 授權釋出。
