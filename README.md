# AES

以純 C 從零實作的 AES-128 區塊加密，支援 ECB 模式與 PKCS#7 padding，可加解密任意長度資料。零外部相依、結構清晰，適合作為密碼學學習範例或嵌入式專案的輕量加密模組。

本專案定位為教學／示範用途：ECB 模式不適合保護真實資料，原因見「安全與限制」。

## 功能特色

- 完整 AES-128 加解密：KeyExpansion、SubBytes、ShiftRows、MixColumns 與對應逆運算
- `aes128_ex()` 一站式 API：傳入資料與 16-byte 金鑰即可加解密，自動處理 PKCS#7 padding，並透過 `out_len` 回傳真實輸出長度
- 解密嚴格驗證 padding：pad 長度必須在 1–16 且所有 pad byte 相等，驗證失敗回傳 NULL，不回傳未驗證資料
- 底層單區塊介面 `AES_init_ctx()`、`AES_ECB_encrypt()`／`AES_ECB_decrypt()`，方便自行組裝其他模式
- 輸入驗證：NULL 指標、錯誤金鑰長度、非法 operation、密文長度非 16 倍數與記憶體配置失敗皆回傳 NULL
- 內建測試程式：NIST 已知答案向量測試（`test_aes.c`），以及往返與 1000 次隨機壓力測試（`main.c`）
- 相容包裝 `aes128()`：保留舊簽名，內部呼叫 `aes128_ex()`
- （規劃中）AES-192／AES-256 支援
- （規劃中）CBC、CTR 等模式與 CLI 工具

## 前置需求

- 作業系統：跨平台（Windows／Linux／macOS 皆可，僅用 C 標準函式庫）
- 支援 C11 的編譯器，如 GCC 或 Clang
- `make`（或直接以編譯器指令建置，見下）
- 無第三方相依套件；`aes128_ex()`／`aes128()` 使用 `malloc`，底層單區塊函式不需要動態記憶體

## 建置 / 安裝

```bash
make
```

或不用 make 直接編譯：

```bash
gcc -Wall -Wextra -std=c11 -O2 -I. -o aes_test main.c aes.c
gcc -Wall -Wextra -std=c11 -O2 -I. -o test_aes test_aes.c aes.c
```

要把 AES 用進自己的專案，只需複製 `aes.c` 與 `aes.h` 並一併編譯。

## 使用方式

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aes.h"

int main(void)
{
    const U8 key[AES_BLOCKLEN] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    const U8 msg[] = "hello AES";
    U32 enc_len = 0, dec_len = 0;

    U8 *enc = aes128_ex(msg, 9, key, AES_BLOCKLEN, ENCRYPT, &enc_len);
    if (!enc) return 1;               /* 加密失敗 */
    U8 *dec = aes128_ex(enc, enc_len, key, AES_BLOCKLEN, DECRYPT, &dec_len);
    if (!dec) { free(enc); return 1; } /* 解密或 padding 驗證失敗 */

    printf("dec_len=%u, dec=%.*s\n", dec_len, (int)dec_len, dec);
    free(enc);
    free(dec);
    return 0;
}
```

API 參數說明：

| 參數 | 說明 |
|---|---|
| `data` | 輸入資料（加密為明文、解密為密文），不可為 NULL |
| `data_len`（`U32`） | 輸入長度（bytes）。加密可為任意值（含 0）；解密必須是 16 的非零倍數 |
| `key` | 16-byte AES-128 金鑰，不可為 NULL |
| `key_len` | 金鑰長度，必須為 16 |
| `operation` | `ENCRYPT`（0）或 `DECRYPT`（1）；其他值回傳 NULL |
| `out_len` | 可為 NULL；非 NULL 時寫入輸出長度（加密為密文長度、解密為去除 padding 後的明文長度） |
| 回傳值 | 新配置的輸出緩衝區，呼叫者負責 `free()`；任何錯誤回傳 NULL |

底層介面：先以 `AES_init_ctx(&ctx, key)` 展開金鑰，再以 `AES_ECB_encrypt(&ctx, buf)`／`AES_ECB_decrypt(&ctx, buf)` 就地處理單一 16-byte 區塊（不含 padding）。

## 輸出範例

執行已知答案測試（範例輸出，實際內容以本機執行結果為準）：

```
$ make test
./test_aes
PASS: FIPS-197 C.1 AES-128
PASS: SP 800-38A F.1.1 ECB-AES128 block 1
PASS: SP 800-38A F.1.1 ECB-AES128 block 2
PASS: SP 800-38A F.1.1 ECB-AES128 block 3
PASS: SP 800-38A F.1.1 ECB-AES128 block 4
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
```

上方使用方式範例程式的輸出（範例）：

```
dec_len=9, dec=hello AES
```

## 專案結構

| 檔案 | 說明 |
|---|---|
| `aes.c` | AES-128 核心實作（S-box、KeyExpansion、各輪運算）與 ECB＋PKCS#7 包裝層 |
| `aes.h` | 型別、`AES_ctx` 與公開函式宣告 |
| `main.c` | 往返測試與隨機壓力測試程式（`aes_test`） |
| `test_aes.c` | NIST 已知答案向量與負面測試（`test_aes`） |
| `Makefile` | 建置與 `test` 目標 |
| `LICENSE` | MIT 授權 |

## 運作原理

AES-128 以 16-byte 金鑰展開出 11 組 round key，對每個 16-byte 區塊進行 10 輪運算：初始 AddRoundKey 後，前 9 輪依序執行 SubBytes、ShiftRows、MixColumns、AddRoundKey，最後一輪省略 MixColumns；解密以對應逆運算反向執行。包裝層 `aes128_ex()` 在加密前依 PKCS#7 補齊至 16 的倍數（明文恰為整數倍時補一整塊），逐塊以 ECB 加密；解密時逐塊解密後嚴格驗證並移除 padding，任一檢查失敗即回傳 NULL。實作依循 FIPS-197。

## 安全與限制

- **ECB 模式不安全**：相同明文區塊產生相同密文區塊，會洩漏資料模式；僅適合教學與理解區塊加密原理。真實應用請改用 CBC、CTR 搭配 MAC，或 GCM 等 AEAD 模式（本專案皆為規劃中）。
- **無完整性保護**：本實作不驗證密文是否被竄改。解密回傳 NULL 只代表 padding 不合法；攻擊者若能反覆查詢解密結果，仍可能發動 padding oracle 攻擊。需要驗證來源時必須另加 MAC／AEAD。
- **非 constant-time**：S-box 查表與位元乘法可能受 cache timing 側通道影響，不適合在可被量測時間的環境中保護高價值金鑰。
- **僅支援 AES-128**：`AES_ctx` 的 RoundKey 固定為 176 bytes，AES-192／256 為規劃中。
- **金鑰管理不在範圍內**：金鑰的產生、儲存與傳輸需由使用方負責；本實作使用後會清除內部的 round key 副本，但呼叫者的金鑰緩衝區需自行妥善處理。
- 加密長度上限受 `U32` 參數限制，接近上限時回傳 NULL 而非溢位。

## 測試

```bash
make test
```

測試覆蓋：

- `test_aes`：已知答案向量——FIPS-197 附錄 C.1、NIST SP 800-38A F.1.1 ECB-AES128 四個區塊、全零金鑰／明文向量，各驗證加密與解密；包裝層往返（0 與 16 bytes 邊界）；負面測試（非法 operation、密文長度非 16 倍數、pad 長度 0 與 255、NULL 輸入、錯誤金鑰長度）皆須回傳 NULL。任一失敗以非零結束碼退出。
- `aes_test`：NULL 輸入、5／16／18／32／34 bytes 往返測試（驗證輸出長度與內容），以及固定種子的 1000 次隨機長度壓力測試。

## 授權

MIT License，見 `LICENSE`。

區塊加密核心的寫法參考了 kokke 的 tiny-AES-c（public domain，https://github.com/kokke/tiny-AES-c）；本專案以 MIT 授權釋出。
