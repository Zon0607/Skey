<div align="center">

# 🔐SKey

**離線硬體密碼管理器 ・ Offline Hardware Password Manager**

[![Version](https://img.shields.io/badge/version-3.0.0--Secure-blue.svg)](https://github.com/Zon0607/Skey)
[![Platform](https://img.shields.io/badge/platform-ESP32--S3-green.svg)](https://www.espressif.com/)
[![License](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![PlatformIO](https://img.shields.io/badge/built%20with-PlatformIO-purple.svg)](https://platformio.org/)

</div>

---

## 中文

### 專案簡介

SKey 是一款完全離線的硬體密碼管理裝置，以 ESP32-S3 為核心，支援 TOTP 動態驗證碼、USB HID 自動填入帳號密碼，以及透過裝置 Wifi 連接，以手機瀏覽器管理帳號資料。所有資料均加密儲存於裝置本機，不依賴任何雲端服務。

> 本專案為個人自主學習作品，開發過程中混合使用 Claude、Copilot、Gemini、ChatGPT 等 AI 工具輔助程式碼生成與安全審查，架構設計、功能規劃與實機測試由本人主導完成。

---

### 功能列表

| 功能 | 說明 |
|------|------|
| 🔑 TOTP 動態驗證碼 | 相容 Google Authenticator 等主流標準，30秒自動更新 |
| ⌨️ USB HID 自動填入 | 模擬鍵盤輸入，支援密碼、帳號+密碼（Tab/Enter）三種模式 |
| 📱 WiFi 管理介面 | 連上裝置 AP 後透過手機瀏覽器新增、編輯、排序帳號 |
| 🔒 AES-256-CBC 加密 | 搭配 HMAC-SHA256 完整性驗證，HKDF 衍生獨立子金鑰 |
| 🛡️ PIN 保護 | 6種字元組合（1/2/3/A/B/C），加鹽雜湊儲存，遞增式錯誤鎖定 |
| 🆘 Recovery Code | 12碼緊急恢復碼，加鹽 PBKDF2-HMAC-SHA256 雜湊落地，明文不儲存 |
| 💾 NVS 密鑰儲存 | 主密鑰存於 ESP32 NVS 安全區域，比 LittleFS 更難提取 |
| 🌙 亮度/震動與休眠 | 5階可調（即時生效），閒置 60 秒自動關閉 OLED 防烙印（任意鍵喚醒） |

---

### v3.0 新功能總覽（FIDO2 / WebUSB / 新版 Web UI）

- **USB 雙模式（System Menu → `USB Mode`）**：
  - **`Hybrid (KBD+FIDO)`（預設）**：單一 USB 同時暴露 **HID 鍵盤**、**WebUSB 管理介面**與 **FIDO2 CTAPHID**（3 介面），插上即可直接註冊／登入 Passkey、自動打帳密／TOTP 及開啟 WebUSB 管理。
  - **`FIDO-Only`**：僅暴露 **WebUSB + FIDO2**（2 介面），供少數對 3 介面複合裝置較挑剔的行動端（iOS / 部分 Android OTG）作為備援。
- **FIDO2 / CTAP2.1 硬體 Passkey**：
  - 純 CTAP2.1（不含舊版 U2F），支援 `MakeCredential`、`GetAssertion`、`GetNextAssertion`、`Selection`、`Reset`（開機 10 秒內獨立清除 FIDO 區，不影響帳密與 TOTP）。
  - 完整 **`ClientPIN`（Protocol 2 / 1）**：3 次錯誤斷電鎖定、8 次錯誤永久鎖定。
  - **加密 Resident Keys（Passkeys，最多 64 筆）**：支援 `credProtect` (1–3) 與 **`hmac-secret`** 擴充（磁碟／密碼庫硬體解鎖）。
  - **`CredentialManagement (0x0A)`**：實作標準 CTAP2.1 憑證管理協定，可搭配支援該協定的工具／系統介面（如 `fido2-token`、macOS / Linux Chrome）；Windows 上瀏覽器內建管理頁未必顯示外接金鑰，建議直接透過本機 OLED `Passkeys` 列表或 WebUSB 管理頁檢視與刪除。
  - **`FIDO Backup` 雙策略**（僅 RK 為空時可切換）：預設 `Hardware-Bound`（不可匯出、單調遞增 `signCount`）或 `Exportable Seed`（允許加密備份還原、固定 `signCount = 0`）。
  - **OLED `Passkeys` 列表與自動鑰匙圖示**：System Menu → `Passkeys` 可檢視已收錄 Passkey 與對應 Vault 帳號，主畫面 TOTP/帳密自動偵測並顯示鑰匙圖示。
- **WebUSB 免驅 PC 管理頁（[web/skey-web.html](web/skey-web.html)）**：
  - 線上管理頁：[https://zon0607.github.io/Skey/](https://zon0607.github.io/Skey/)（純靜態零外部依賴，亦可透過 System Menu → `USB Notify` 開關插拔通知，預設開啟）。
  - 單檔離線零 CDN，支援鍵盤／觸控 PIN 解鎖、自動 UTC 校時、即時搜尋與排序、16 碼密碼產生、15 秒倒數明文顯示＋複製、單筆刪除 Passkey、透過 USB 修改裝置 PIN，以及 **端對端加密備份／還原（`.skeybak`，PBKDF2-SHA256 600,000 次 + AES-256-GCM，密碼至少 12 字元，解密端向下相容舊版 200,000 次備份）**。
  - WebUSB 需在安全環境（`https://` 或 `localhost`）開啟，本機啟動範例：
    ```bash
    python3 -m http.server 8080 --directory web
    # 用 Chrome / Edge 開啟 http://localhost:8080/skey-web.html
    ```
- **Linux 權限設定（[udev/99-skey-fido.rules](udev/99-skey-fido.rules)）**：
  ```bash
  sudo cp udev/99-skey-fido.rules /etc/udev/rules.d/
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- **開機密碼學自檢（POST / KAT）**：開機載入主金鑰前自動以 Known-Answer Test 驗證 TRNG、SHA-256、HMAC-SHA256、AES-256-GCM（含竄改拒收）、P-256 公鑰／ECDH／ECDSA 簽章與驗簽，異常即 Fail-Closed 停機；通過狀態透過 WebUSB `info` 回報 `postOk: true`。
- **PC 一鍵健檢與產測腳本（[scripts/skey_check.py](scripts/skey_check.py)）**：
  ```bash
  # 預設唯讀健檢（日常機安全：只測 USB 3 介面、CTAPHID、GetInfo、ClientPIN 唯讀指令、WebUSB info/postOk）
  python3 scripts/skey_check.py

  # 空機／測試機完整驗證（新增並自動刪除臨時測試帳號、DS3231 校時、.skeybak 加解密往返）
  python3 scripts/skey_check.py --full --pin 123A

  # 無硬體離線自測腳本本身
  python3 scripts/skey_check.py --selftest
  ```
- **新版 Wi-Fi AP 後台與兩頁式 OLED**：深色玻璃擬態主題、即時搜尋、無刷新 DOM 排序、摺疊新增表單、15 秒倒數顯示與全站 Toast 提示；裝置 AP 畫面採兩頁式（第 1 頁完整留白 QR Code、第 2 頁 SSID／密碼，`K1/K2` 翻頁），並提供 `AP Pass` 模式切換（預設每次隨機 8 碼，或固定綁定密碼＋登入時須在裝置按 `K3` 確認）。

---

### 硬體零件表

| 零件 | 規格 | 數量 | 用途 | 參考購買連結 |
|------|------|------|------|------| 
| ESP32-S3 開發板 | N16R8，含 USB OTG | 1 | 主控制器 | 161$NTD [shopee](https://shopee.tw/ESP32-S3%E6%A0%B8%E5%BF%83%E6%9D%BFN8R2%E5%85%BC%E5%AE%B9DevKitC-1-WROOM-1-ESP32S3-i.405745673.24795173794) |
| OLED 螢幕 | SSD1306，128×64，I2C | 1 | 顯示介面 | 63$NTD [shopee](https://shopee.tw/0.96%E5%AF%B8OLED%E9%A1%AF%E7%A4%BA%E5%B1%8F12864%E5%B1%8F%E6%A8%A1%E5%A1%8A%E5%B8%B6%E7%9F%A9%E9%99%A34%E5%80%8B%E6%8C%89%E9%8D%B5%E6%8E%A5%E5%8F%A3-%E9%8D%B5%E7%9B%A4IIC-SSD1306-i.405745673.28580133513) |
| RTC 模組 | DS3231 | 1 | 即時時鐘（TOTP 時間源）| 63$NTD [shopee](https://shopee.tw/DS3231-AT24C32-%E9%AB%98%E7%B2%BE%E5%BA%A6%E6%99%82%E9%90%98%E6%A8%A1%E5%A1%8A-IIC%E6%A8%A1%E5%A1%8A-%E5%AD%98%E5%84%B2%E6%A8%A1%E5%A1%8A-i.405745673.56801274577) |
| 扁平震動馬達 | 3V | 1 | 操作回饋 | 8$NTD [shopee](https://shopee.tw/1030%E6%89%81%E5%B9%B3%E6%89%8B%E6%A9%9F%E9%A6%AC%E9%81%94-%E9%9C%87%E5%8B%95%E5%99%A8%E9%A6%AC%E9%81%94%E5%B0%8F%E5%9E%8B%E9%9C%87%E5%8B%95%E6%8C%AF%E5%AD%90%E9%A6%AC%E9%81%94%E5%BE%AE%E5%9E%8B%E9%9B%BB%E6%A9%9F-i.405745673.17469624966) |
| NPN 電晶體 | S8050 或 2N2222 | 1 | 馬達驅動 |
| 二極體 | 1N4148 或 1N4007 | 1 | 馬達反向電動勢保護 |
| 電阻 | 10kΩ | 1 | 電晶體基極限流 |
| 連接線 | 杜邦線 | 若干 | 焊接用 |
| 連接線(USB) | Type C to any | 1 | 連接主板和電腦 |

---

### 接線說明

```
ESP32-S3          OLED (SSD1306)
GPIO 9  ───────── SDA
GPIO 10 ───────── SCL
3.3V    ───────── VCC
GND     ───────── GND

ESP32-S3          DS3231 RTC
GPIO 9  ───────── SDA  （與 OLED 共用 I2C）
GPIO 10 ───────── SCL
3.3V    ───────── VCC
GND     ───────── GND

ESP32-S3          按鍵
GPIO 15 ───────── K1
GPIO 16 ───────── K2
GPIO 17 ───────── K3
GPIO 18 ───────── K4

ESP32-S3          震動馬達電路
GPIO 13 ──[10kΩ]── NPN Base  （早期 v1.0 接線為 GPIO 4，可於 include/pin_config.h 調整）
                   NPN Collector ── 馬達(+) ── 3.3V
                   NPN Emitter   ── GND
                   二極體並聯於馬達兩端（陰極接+）

```

---

### 編譯與燒錄

#### 環境需求

- [PlatformIO](https://platformio.org/)（VS Code 擴充或 CLI）
- ESP32 Arduino Core

#### platformio.ini 參考設定

```ini
[platformio]
default_envs = esp32s3-n16r8

[env]
platform = espressif32 @ ^6.13.0
board = esp32-s3-devkitc-1
framework = arduino

monitor_speed = 921600
build_unflags = -DARDUINO_USB_MODE=1

build_flags = 
    -DBOARD_HAS_PSRAM
    -DARDUINO_USB_MODE=0
    -DARDUINO_USB_CDC_ON_BOOT=0

extra_scripts = pre:scripts/qrcode_c17.py

lib_deps =
    olikraus/U8g2 @ ^2.36.17
    adafruit/RTClib @ ^2.1.4
    ricmoo/QRCode @ ^0.0.1
    bblanchon/ArduinoJson @ ^7.4.2
    adafruit/Adafruit NeoPixel @ ^1.15.2

[env:esp32s3-n16r8]
board_upload.flash_size = 16MB
board_build.partitions = default_16MB.csv
board_build.arduino.memory_type = qio_opi
board_build.f_flash = 80000000L
board_build.flash_mode = qio
```

#### 燒錄步驟

```bash
# 1. Clone 專案
git clone https://github.com/Zon0607/Skey.git
cd Skey

# 2. 完整格式化裝置
pio run --target erase 

# 3. 編譯並燒錄韌體（ESP32-S3 N16R8）
pio run --target upload

# 4. 開啟 Serial Monitor（選用）
pio device monitor --baud 921600
```

> 若需開啟除錯輸出，在 `build_flags` 加入 `-D DEBUG_MODE`

---

### 首次使用流程

```
開機
 ↓
顯示 12 碼 Recovery Code（請抄下保存）
 ↓
按任意鍵繼續
 ↓
設定 4 位 PIN（字元：1/2/3/A/B/C）
 ↓
再次輸入確認 PIN
 ↓
進入主介面
```

> ⚠️ Recovery Code 僅顯示一次，明文不儲存，請務必抄下保存於安全處。

> 🔐 **立即設定 FIDO2 PIN**：開機設定的 **4 碼裝置 PIN（`1/2/3/A/B/C`）與 FIDO2 PIN 是完全獨立的**。初始化完成後，請立即在**受信任的電腦**透過「Windows 設定 → 帳戶 → 登入選項 → 安全性金鑰」（或首次註冊 Passkey 時）建立 FIDO2 PIN，避免未受信任的主機搶先設定。

---

### 按鍵說明

#### 通用對應

| 按鍵 | 短按 | 長按（>0.6秒）|
|------|------|--------------|
| K1 | 輸入「1」/ 上一個帳號 | 輸入「A」|
| K2 | 輸入「2」/ 下一個帳號 | 輸入「B」|
| K3 | 輸入「3」/ 確認 | 輸入「C」|
| K4 | 刪除 | 返回 / 取消 / 進入後台AP連線 |
| K1+K2 同按 | 進入設定選單 | — |

#### 主介面

| 操作 | 說明 |
|------|------|
| K1 短按 | 切換上一個帳號 |
| K2 短按 | 切換下一個帳號 |
| K3 任意 | 進入填入模式選單 |
| K4 長按 | 進入 Wi-Fi 管理模式（顯示 QR Code）|
| K1+K2 | 進入設定選單 |
| 任意鍵（休眠時） | 僅喚醒 OLED 螢幕，不觸發按鍵操作 |

#### 填入模式選單（K3進入）

| 選項 | 說明 |
|------|------|
| 1. Password | 僅輸入密碼 + Enter |
| 2. Acct+PW (Ent) | 帳號 → Enter → 等待 → 密碼 → Enter |
| 3. Acct+PW (Tab) | 帳號 → Tab → 密碼 → Enter |
| 4. TOTP Code | 輸出當前 6 位動態驗證碼 → Enter |

#### 設定選單（K1+K2進入）

| 選項 | 說明 |
|------|------|
| Brightness | K1加 / K2減（5階），K3儲存，K4長按取消 |
| Vibration | K1加 / K2減（5階），K3儲存，K4長按取消 |
| Recovery Code | 輸入 12 碼 Recovery Code 重設 PIN |
| Reset PIN | 輸入舊 PIN 後設定新 PIN |
| Factory Reset | 輸入 PIN 確認後清除所有資料並重開機 |

---

### Wi-Fi 管理介面

1. 在主介面長按 K4 進入管理模式
2. OLED 顯示 QR Code 與 Wi-Fi 密碼（每次進入皆隨機產生）
3. 手機掃描 QR Code 或手動連接 `SKey-Admin`
4. 開啟瀏覽器，輸入裝置 PIN 登入
5. 可進行以下操作：
   - 新增 / 編輯 / 刪除帳號（支援 UTF-8 標籤；帳號與密碼限制為可列印 ASCII 以確保 USB HID 填入正確；編輯頁預設不回填舊密碼與 TOTP 密鑰，點擊 `Show` 才透過 `POST /reveal` 動態載入並於 15 秒後自動隱藏）
   - 上下排序帳號
   - 修改 PIN（需先驗證舊 PIN）
6. 按 K4 短按或長按退出管理模式（閒置超過 10 分鐘亦會自動關閉 AP 與工作階段）

> 管理介面採用 CSRF 防護、Session Cookie（SameSite=Strict），所有帳號資料傳輸後立即加密儲存。

---

### 安全機制說明

| 機制 | 說明 |
|------|------|
| AES-256-CBC | 所有帳號資料加密，每筆使用獨立隨機 IV |
| HMAC-SHA256 | 解密前驗證資料完整性，防止篡改 |
| HKDF 子金鑰 | AES 與 HMAC 使用獨立衍生子金鑰 |
| PIN 加鹽雜湊 | PBKDF2-HMAC-SHA256（10,000 次迭代 + 隨機 salt），明文不儲存 |
| NVS 主密鑰 | 儲存於 ESP32 NVS 區域，比 LittleFS 更難提取 |
| 遞增式鎖定 | 失敗 5/10/15 次分別鎖定 1/10/60 分鐘，20 次永久鎖定（本機與 Web 共用 NVS 持久化計數） |
| Recovery Code | 12 碼（1/2/3/A/B/C 字元集），加鹽 PBKDF2-HMAC-SHA256 儲存 |
| CSRF 防護 | 所有 POST 路由驗證 session 衍生 token（含登出） |
| XSS 防護 | 所有 HTML 輸出進行完整 Escape |

> 💡 **威脅模型與實體防 Flash Dump 說明**：為保留 DIY 重複燒錄與教學彈性，預設韌體**不燒錄** ESP32-S3 硬體 eFuse。這代表本機與 Web 介面可完整抵禦線上／實體按鍵暴力破解與檔案竄改；但若裝置遺失且遭拆機透過 `esptool` 直接傾印完整 Flash/NVS，未啟用硬體加密時仍可能同時讀出 NVS 主金鑰與 `/vault.json`。若作為高機密資安載具使用，請於正式部署時啟用 ESP32-S3 **Flash Encryption** 與 **Secure Boot v2**（並視需求關閉 UART Download Mode；⚠️ eFuse 燒錄不可逆）。

---

### 版本更新紀錄

#### v2.0.6-Secure（安全硬化、狀態機與 TOTP 穩定性全面修復）
- **加密與 Fail-Closed 驗證強化**：PIN 與 Recovery Code 改採加鹽 PBKDF2-HMAC-SHA256 (10,000 次迭代)；恢復 Vault v3 (`0x03`) 格式，驗證 NVS `vaultVer` 寫入後即永久關閉 v0/v1/v2 降級路徑；改採 `volatile` 記憶體清除與存檔失敗回滾；`/config.json`、`/vault.json`、v1 `/device.key` 遷移或 NVS 異常時強制 Fail-Closed 停機保護。
- **防暴力破解與跨重啟冷卻**：每次 PIN / Recovery 失敗即時持久化至 NVS；Web `/auth` 與 `/verifyoldpin` 共用同一套持久化鎖定與永久鎖定機制（觸發鎖定即作廢既有 Session）；修改 PIN 後輪換 Session Cookie；無 RTC 或 RTC 掉電時以 `LOCK_EPOCH_UNAVAILABLE` 哨兵跨重開機保留冷卻秒數，並於 `/set_time` 校時後重錨定進行中的冷卻時間。
- **Web 編輯頁按需解密與表單完整性**：`/edit` 頁面預設不於 HTML 回傳密碼與 TOTP 密鑰明文，點擊 `Show` 才經由 CSRF 保護的 `POST /reveal` 動態載入，並於 15 秒後或離開頁面時自動清空隱藏；未勾選 `clear_s` 時提交僅含空白字元的 TOTP 輸入會保留既有密鑰，輸入上限與表單 `maxlength` 同步提升至 208 字元（完整支援 128-byte Base32 + `=` 補齊）。
- **TOTP 與 RTC 穩定性修正**：TOTP 改以 mbedTLS HMAC-SHA1 計算（支援至 128 bytes 密鑰、強化 Base32 驗證並自動過濾複製夾帶的不可見 UTF-8 空白），I2C 匯流排鎖定為 100kHz，DS3231 直接讀取並檢查 I2C 回傳、寫入回讀驗證、BCD、12/24 小時制與異常跳變濾波，根除驗證碼偶發錯誤。
- **USB HID 與帳號穩定性**：限制帳號/密碼為可列印 ASCII（排除控制字元與非 ASCII HID 鍵碼誤觸），改以就緒等待與重試發送 HID Report、校正鍵壓／Shift／重複字元間隔防漏鍵、監聽 `CapsLock` LED 自動補償英文字母大小寫，並在 TOTP 輸出時自動偵測／暫開並復原 `NumLock` 改採小鍵盤數字以繞過中文輸入法；Web 帳號操作改採穩定 ID 防競態誤刪。
- **狀態機、原子寫檔與省電防烙印**：修復 `MODE_PIN_LOCKED` 無法進入 Recovery（並於新 PIN 確認後才解鎖）、修復 `MODE_RC_WIPE` 長按/取消死碼；恢復原廠前驗證 `LittleFS.format()` 與 NVS `prefs.clear()` 成功；OLED 改採 Dirty-Flag 節流並將閒置自動休眠涵蓋全畫面（初次開機 3 分鐘、其餘畫面 60 秒）；Web AP 10 分鐘閒置自動關閉；Vault/Config 寫檔以 `measureJson`＋`flush()`＋`f.size()` 驗證完整長度後才原子 `rename`；於 [platformio.ini](platformio.ini) 提供 `esp32s3-n16r8` 環境設定。

#### v2.0.5（儲存格式修正與 TOTP 修復）
- 新寫入的 vault 欄位統一以 HKDF 衍生的 AES 子金鑰加密。
- 保留並遷移 v1 LittleFS 主金鑰，開機時會將 v1 CBC、舊主金鑰寫入的 v2，以及 alpha v0 ECB 資料重寫為 v2 格式。
- RTC 固定保存 UTC Unix 時間以計算 TOTP；Web 校時會額外保存瀏覽器時區，OLED 則以該當地時區顯示。

> ⚠️ **已知安全與穩定性問題（已於 `v2.0.6-Secure` 修復，不建議留存使用）**
> - **Vault 版本與降級風險**：合併衝突使 Vault 版本識別退回 `0x02`（未能隔離 `0x03`），且遷移完成後未永久關閉 v0/v1/v2 降級路徑（仍可能退回硬編碼 v0 金鑰與未認證 CBC）。
> - **承襲 `v2.0.4` 之缺陷**：單輪 SHA-256 PIN／未加鹽 Recovery 雜湊、重開機洗掉前 4 次 PIN 失敗、Web 與本機鎖定未持久同步、`MODE_PIN_LOCKED` / `MODE_RC_WIPE` 狀態機死碼，以及 `TOTP-Arduino` 有號位移 UB 與未檢查 DS3231 I2C 回傳造成的間歇性 TOTP 錯碼。

#### v2.0.4（原標記 `v2.0.4-Secure`，已移除 Secure 標記）
- PIN 改存 `SHA-256(salt+PIN)`，明文不落地
- AES 主密鑰移至 NVS
- HMAC-SHA256 完整性驗證，HKDF 衍生獨立子金鑰
- 遞增式鎖定，失敗計數跨重開機持久化
- CSRF 防護、XSS Escape 補完整
- Web 改 PIN 需先驗證舊 PIN

> ⚠️ **已知安全漏洞與嚴重問題（因此移除 `Secure` 標記，請升級至 `v2.0.6-Secure`）**
> - **雜湊強度不足**：PIN 僅採單輪 `SHA-256(salt+PIN)`、Recovery Code 採未加鹽單輪 `SHA-256`（皆於 `v2.0.6-Secure` 升級為 10,000 次加鹽 PBKDF2-HMAC-SHA256）。
> - **暴力破解與鎖定繞過**：NVS 僅在跨階（第 5/10/15/20 次）寫入，重開機即可洗掉前 4 次嘗試；Web `/auth` 與 `/verifyoldpin` 失敗計數未寫入 NVS、不共用永久鎖定且跨重開機歸零。
> - **加密認證與寫檔缺陷**：`decrypt()` 永久保留未認證 v1 CBC 與硬編碼金鑰 v0 ECB 降級路徑，v2 欄位實以原始 `deviceMasterKey` 而非 HKDF `aesKey` 加密；設定與 Vault 非原子寫檔（斷電可能損毀）。
> - **Web Session 與輸出暴露**：Session Token 僅 16 字元且採非常數時間比對、`Cookie` 以 `indexOf()` 寬鬆比對、`/logout` 缺少 CSRF 驗證、`/edit` 直接把密碼與 TOTP 明文嵌入 HTML。
> - **狀態機死碼與 HID／TOTP 錯誤**：`MODE_PIN_LOCKED` 無法進入 Recovery、Recovery 50 次失敗長按／取消處於死碼路徑、HID 未過濾非 ASCII／控制字元、DS3231 混存當地時間且未檢查 I2C／TOTP 位移溢位導致驗證碼偶發錯誤。

#### v2.0.0 – v2.0.3（功能完善）
- 按鍵重構：1/2/3/A/B/C 六種輸入
- 首次開機 Recovery Code 流程
- 設定選單（亮度、震動、Reset）
- 網頁後台 PIN 登入、帳號排序
- 系統選單捲動式 UI
- 多項 UI 與安全 Bug 修復

#### v1.0.0（初始版本）
- TOTP 動態驗證碼
- USB HID 自動填入
- AES-256 加密
- Wi-Fi 管理介面

---

### License

GNU General Public License v3.0 (GPL-3.0) © 2026 Zon0607 — 詳見 [LICENSE](LICENSE)

---

---


## English

### Project Overview

SKey is a fully offline hardware password manager powered by the ESP32-S3 microcontroller. It supports TOTP dynamic verification codes, USB HID automatic credential injection (auto-fill), and a local Wi-Fi portal that allows users to manage account credentials securely via a mobile browser. All data is encrypted and stored locally on the device, remaining completely independent of any cloud services.

> This project is a personal independent study work. Throughout the development process, AI tools such as Claude, Copilot, Gemini, and ChatGPT were leveraged to assist with code generation and security audits. The architecture design, feature planning, and hardware testing were completely driven and executed by myself.

---

### Features

| Feature | Description |
|------|------|
| 🔑 TOTP Dynamic Verification | Fully compatible with mainstream standards like Google Authenticator, featuring 30-second automatic refreshes. |
| ⌨️ USB HID Auto-Fill | Emulates a keyboard to inject credentials. Supports three input modes: password only, credentials (Tab), and credentials (Enter). |
| 📱 WiFi Management Portal | Add, edit, delete, and reorder credentials via a mobile browser by connecting to the device's local Access Point (AP). |
| 🔒 AES-256-CBC Encryption | Combined with HMAC-SHA256 integrity verification, using HKDF to derive independent subkeys. |
| 🛡️ PIN Protection | Utilizes 6 distinct character combinations (1/2/3/A/B/C) stored as salted hashes, featuring an incremental rate-limiting lockout mechanism. |
| 🆘 Recovery Code | A 12-character emergency recovery code saved via salted PBKDF2-HMAC-SHA256 hashing; the raw plain text is never stored. |
| 💾 NVS Key Storage | The master encryption key is securely stored within the ESP32 Non-Volatile Storage (NVS) area, making it significantly harder to extract than files in LittleFS. |
| 🌙 Display, Haptics & Sleep | 5 levels of adjustable screen brightness and vibration intensity with instant feedback; OLED auto-sleeps after 60s of inactivity (any key wakes). |

---

### v3.0 Overview (FIDO2 / WebUSB / Redesigned Web UI)

- **Dual USB Modes (System Menu → `USB Mode`)**:
  - **`Hybrid (KBD+FIDO)` (Default)**: Exposes **HID Keyboard**, **WebUSB vendor interface**, and **FIDO2 CTAPHID** (3 interfaces) simultaneously for Passkey sign-in, auto-fill/TOTP typing, and WebUSB management.
  - **`FIDO-Only`**: Exposes **WebUSB + FIDO2** (2 interfaces) as a compatibility fallback for mobile OTG hosts that dislike 3-interface composites.
- **FIDO2 / CTAP2.1 Hardware Passkeys**:
  - Pure CTAP2.1 (no legacy U2F), supporting `MakeCredential`, `GetAssertion`, `GetNextAssertion`, `Selection`, and `Reset` (independent FIDO wipe within 10s of boot without touching Vault accounts/TOTP).
  - Full **`ClientPIN` (Protocol 2 / 1)**: 3 consecutive errors trigger power-cycle lockout; 8 errors trigger permanent lockout.
  - **Encrypted Resident Keys (Passkeys, up to 64)**: Supports `credProtect` (1–3) and the **`hmac-secret`** extension.
  - **`CredentialManagement (0x0A)`**: Implements the standard CTAP2.1 credential management protocol for compatible tools/OS interfaces (e.g., `fido2-token`, macOS/Linux Chrome). On Windows, browser built-in Passkey managers may not display external security keys—use the on-device OLED `Passkeys` list or the WebUSB console to view and delete them.
  - **`FIDO Backup` Policy** (changeable only when RK count is 0): Defaults to `Hardware-Bound` (non-exportable, monotonic `signCount`), with an optional `Exportable Seed` mode for end-to-end encrypted backup/restore.
  - **On-device `Passkeys` List & Key Icon**: System Menu → `Passkeys` lists stored Passkeys and linked Vault accounts; the main TOTP/account browser shows a key icon when a matching Passkey is detected.
- **Driverless WebUSB PC Console ([web/skey-web.html](web/skey-web.html))**:
  - Hosted at [https://zon0607.github.io/Skey/](https://zon0607.github.io/Skey/) (static, zero external dependencies; plug-in notification can be toggled via System Menu → `USB Notify`, enabled by default).
  - Supports PIN unlock, automatic UTC time sync, live search & reordering, 16-char password generation, 15s timed secret reveal/copy, per-Passkey deletion, USB device PIN changes, and **end-to-end encrypted `.skeybak` backup/restore (PBKDF2-SHA256 600,000 iterations + AES-256-GCM, min 12-char password; decryption remains backward-compatible with legacy 200,000-iteration backups)**.
  - WebUSB requires a secure context (`https://` or `localhost`):
    ```bash
    python3 -m http.server 8080 --directory web
    # Open http://localhost:8080/skey-web.html in Chrome / Edge
    ```
- **Linux Permissions ([udev/99-skey-fido.rules](udev/99-skey-fido.rules))**:
  ```bash
  sudo cp udev/99-skey-fido.rules /etc/udev/rules.d/
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- **Boot Cryptographic Self-Test (POST / KAT)**: Runs Known-Answer Tests before loading master keys (TRNG, SHA-256, HMAC-SHA-256, AES-256-GCM including tamper rejection, P-256 public key/ECDH/ECDSA sign & verify) and halts fail-closed on failure; reported via WebUSB `info` (`postOk: true`).
- **PC Diagnostic Script ([scripts/skey_check.py](scripts/skey_check.py))**:
  ```bash
  # Default read-only check (safe for daily-driver devices)
  python3 scripts/skey_check.py

  # Full QA on blank/test devices (temporary account CRUD, DS3231 sync, .skeybak round-trip)
  python3 scripts/skey_check.py --full --pin 123A

  # Offline self-test without hardware
  python3 scripts/skey_check.py --selftest
  ```
- **Redesigned Wi-Fi AP Portal & Two-Page OLED**: Dark glassmorphic UI with live search, smooth DOM reordering, 15s timed reveal, and toast alerts. The device AP screen uses two pages (`K1/K2` to toggle: Page 1 quiet-zone QR Code, Page 2 SSID/password) and adds an `AP Pass` mode switch (random 8-char password per session by default, or fixed bound password requiring `K3` physical confirmation on login).

---

### Bill of Materials (BOM)

| Component | Specifications | Qty | Purpose | Reference Purchase Link |
|------|------|------|------|------| 
| ESP32-S3 Dev Board | N16R8, Supports USB OTG | 1 | Main Controller | 161$NTD [shopee](https://shopee.tw/ESP32-S3%E6%A0%B8%E5%BF%83%E6%9D%BFN8R2%E5%85%BC%E5%AE%B9DevKitC-1-WROOM-1-ESP32S3-i.405745673.24795173794) |
| OLED Display | SSD1306, 128×64, I2C | 1 | Display Interface | 63$NTD [shopee](https://shopee.tw/0.96%E5%AF%B8OLED%E9%A1%AF%E7%A4%BA%E5%B1%8F12864%E5%B1%8F%E6%A8%A1%E5%A1%8A%E5%B8%B6%E7%9F%A9%E9%99%A34%E5%80%8B%E6%8C%89%E9%8D%B5%E6%8E%A5%E5%8F%A3-%E9%8D%B5%E7%9B%A4IIC-SSD1306-i.405745673.28580133513) |
| RTC Module | DS3231 | 1 | Real-Time Clock (Time source for TOTP) | 63$NTD [shopee](https://shopee.tw/DS3231-AT24C32-%E9%AB%98%E7%B2%BE%E5%BA%A6%E6%99%82%E9%90%98%E6%A8%A1%E5%A1%8A-IIC%E6%A8%A1%E5%A1%8A-%E5%AD%98%E5%84%B2%E6%A8%A1%E5%A1%8A-i.405745673.56801274577) |
| Flat Vibration Motor | 3V | 1 | Haptic Feedback | 8$NTD [shopee](https://shopee.tw/1030%E6%89%81%E5%B9%B3%E6%89%8B%E6%A9%9F%E9%A6%AC%E9%81%94-%E9%9C%87%E5%8B%95%E5%99%A8%E9%A6%AC%E9%81%94%E5%B0%8F%E5%9E%8B%E9%9C%87%E5%8B%95%E6%8C%AF%E5%AD%90%E9%A6%AC%E9%81%94%E5%BE%AE%E5%9E%8B%E9%9B%BB%E6%A9%9F-i.405745673.17469624966) |
| NPN Transistor | S8050 or 2N2222 | 1 | Motor Driver | N/A |
| Diode | 1N4148 or 1N4007 | 1 | Flyback Protection (Motor Back-EMF) | N/A |
| Resistor | 10kΩ | 1 | Transistor Base Current Limiter | N/A |
| Jumper Wires | Dupont wires | Variant | For Soldering & Assembly | N/A |
| USB Cable | Type-C to any | 1 | For PC-to-Device connection | N/A |

---

### Wiring Guide


```

ESP32-S3          OLED (SSD1306)
GPIO 9  ───────── SDA
GPIO 10 ───────── SCL
3.3V    ───────── VCC
GND     ───────── GND

ESP32-S3          DS3231 RTC
GPIO 9  ───────── SDA   (Shared I2C with OLED)
GPIO 10 ───────── SCL
3.3V    ───────── VCC
GND     ───────── GND

ESP32-S3          Tactile Switches
GPIO 15 ───────── K1
GPIO 16 ───────── K2
GPIO 17 ───────── K3
GPIO 18 ───────── K4

ESP32-S3          Vibration Motor Circuit
GPIO 13 ──[10kΩ]── NPN Base  (Early v1.0 used GPIO 4; configurable in include/pin_config.h)
NPN Collector ── Motor(-)
3.3V          ── Motor(+)
NPN Emitter   ── GND
* Flyback diode connected in parallel across the motor
(Cathode/Silver ring connected to 3.3V)

```

---

### Compilation and Flashing

#### Prerequisites

- [PlatformIO](https://platformio.org/) (VS Code Extension or CLI)
- ESP32 Arduino Core

#### platformio.ini Configuration Reference

```ini
[platformio]
default_envs = esp32s3-n16r8

[env]
platform = espressif32 @ ^6.13.0
board = esp32-s3-devkitc-1
framework = arduino

monitor_speed = 921600
build_unflags = -DARDUINO_USB_MODE=1

build_flags = 
    -DBOARD_HAS_PSRAM
    -DARDUINO_USB_MODE=0
    -DARDUINO_USB_CDC_ON_BOOT=0

extra_scripts = pre:scripts/qrcode_c17.py

lib_deps =
    olikraus/U8g2 @ ^2.36.17
    adafruit/RTClib @ ^2.1.4
    ricmoo/QRCode @ ^0.0.1
    bblanchon/ArduinoJson @ ^7.4.2
    adafruit/Adafruit NeoPixel @ ^1.15.2

[env:esp32s3-n16r8]
board_upload.flash_size = 16MB
board_build.partitions = default_16MB.csv
board_build.arduino.memory_type = qio_opi
board_build.f_flash = 80000000L
board_build.flash_mode = qio
```

#### Flashing Steps

```bash
# 1. Clone the project repository
git clone https://github.com/Zon0607/Skey.git
cd Skey

# 2. Fully erase the device flash
pio run --target erase 

# 3. Compile and upload the firmware (ESP32-S3 N16R8)
pio run --target upload

# 4. Open Serial Monitor (Optional)
pio device monitor --baud 921600

```

> To enable detailed debug outputs, add `-D DEBUG_MODE` to `build_flags`.

---

### Initial Setup Flow

```
Boot Up
 ↓
Display 12-char Recovery Code (Write down and save securely)
 ↓
Press Any Key to Continue
 ↓
Set 4-digit PIN (Allowed characters: 1/2/3/A/B/C)
 ↓
Confirm 4-digit PIN
 ↓
Enter Main UI

```

> ⚠️ The Recovery Code is only displayed once and its plain text is never stored. Please ensure you document it and store it in a safe place.

> 🔐 **Set Your FIDO2 PIN Immediately**: The **4-character device PIN (`1/2/3/A/B/C`) and the FIDO2 PIN are completely independent**. Immediately after initial setup, connect to a **trusted computer** and set your FIDO2 PIN via OS security-key settings (e.g., Windows Settings → Accounts → Sign-in options → Security key) or during your first Passkey registration, so an untrusted host cannot claim it first.

---

### Button Controls

#### Key Mappings

| Button | Short Press | Long Press (>0.6s) |
| --- | --- | --- |
| K1 | Input "1" / Previous Account | Input "A" |
| K2 | Input "2" / Next Account | Input "B" |
| K3 | Input "3" / Confirm | Input "C" |
| K4 | Delete / Backspace | Back / Cancel / Enter Web Admin AP |
| K1+K2 | Enter Settings Menu | — |

#### Main Interface

| Action | Description |
| --- | --- |
| K1 Short Press | Navigate to the previous account. |
| K2 Short Press | Navigate to the next account. |
| K3 Any Press | Enter the Auto-Fill Mode Selection Menu. |
| K4 Long Press | Activate Wi-Fi Admin Mode (Displays portal QR Code). |
| K1+K2 Simultaneously | Enter the Device Settings Menu. |
| Any Key (when OLED asleep) | Wakes OLED display only without triggering unintended actions. |

#### Auto-Fill Selection Menu (Triggered by K3)

| Option | Description |
| --- | --- |
| 1. Password | Injects Password followed by an Enter key. |
| 2. Acct+PW (Ent) | Injects Account → Enter → Delays → Injects Password → Enter. |
| 3. Acct+PW (Tab) | Injects Account → Tab → Injects Password → Enter. |
| 4. TOTP Code | Emulates typing the current 6-digit TOTP code followed by an Enter key. |

#### Device Settings Menu (Triggered by K1+K2)

| Option | Description |
| --- | --- |
| Brightness | K1 to Increase / K2 to Decrease (5 Levels). K3 to Save, K4 Long Press to Cancel. |
| Vibration | K1 to Increase / K2 to Decrease (5 Levels). K3 to Save, K4 Long Press to Cancel. |
| Recovery Code | Enter your 12-character Recovery Code to reset your forgotten PIN. |
| Reset PIN | Authenticate with your old PIN, then set a new one. |
| Factory Reset | Authenticate with PIN to wipe all user data and restart the device. |

---

### Wi-Fi Management Portal

1. Long press **K4** on the main screen to enter Web Admin Mode.
2. The OLED screen will display a QR Code and a Wi-Fi password (randomly generated each time Web Admin Mode starts).
3. Scan the QR Code with your smartphone or connect manually to the SSID: `SKey-Admin`.
4. Open a browser on your phone and type in the device PIN to authenticate and log in.
5. Supported operations on the dashboard:
* Add, Edit, or Delete account items (UTF-8 labels supported; usernames/passwords restricted to printable ASCII for reliable USB HID injection; `/edit` leaves passwords and TOTP secrets blank by default and loads them on demand via `Show` -> `POST /reveal` with 15s auto-hide).
* Reorder and sort accounts (Move Up / Move Down).
* Change device PIN (Requires current PIN validation).


6. Short or long press **K4** to exit Web Admin Mode and shut down the AP (also auto-closes after 10 minutes of inactivity).

> The web portal implements comprehensive CSRF protection, Session Cookies (`SameSite=Strict`), and encrypts all account payload inputs immediately upon receipt.

---

### Security Architecture

| Security Mechanism | Specification & Implementation Details |
| --- | --- |
| AES-256-CBC | All credential data is encrypted at rest; every entry utilizes an independent, pseudo-random IV. |
| HMAC-SHA256 | Validates data integrity prior to decryption to prevent ciphertext tampering or padding oracle attacks. |
| HKDF Derivation | Employs HMAC-based Extract-and-Expand Key Derivation to split distinct subkeys for AES and HMAC operations. |
| Salted PIN Hashing | Evaluates PBKDF2-HMAC-SHA256 (10,000 iterations) with a random salt; raw PIN plain text is discarded. |
| NVS Master Key | The master cryptographic key is locked within the ESP32 NVS security compartment, preventing conventional file-system extractions. |
| Incremental Lockout | Authentication failures at 5/10/15 attempts enforce a cooldown of 1/10/60 minutes respectively. Permanent lockout executes at 20 consecutive failures, shared and persisted across physical and web interfaces. |
| Recovery Hashing | The 12-digit recovery string (drawn from the 1/2/3/A/B/C character set) is saved exclusively as a salted PBKDF2-HMAC-SHA256 hash. |
| CSRF Protection | Enforces anti-CSRF challenge token validation across all state-changing POST endpoints (including logout) on the local webserver. |
| XSS Mitigation | Sanitizes and applies contextual escaping to all dynamic HTML outputs rendered by the web application. |

> 💡 **Threat Model & Physical Flash-Dump Protection**: To preserve DIY reflashing flexibility, default builds do **not** burn ESP32-S3 hardware eFuses. While physical keypad and Web interfaces enforce strict authenticated encryption and persistent brute-force lockouts, an attacker with physical PCB/USB access who dumps raw Flash + NVS via `esptool` on an unencrypted chip can extract both the NVS master key and `/vault.json`. For high-assurance production deployments, enable ESP32-S3 **Flash Encryption** and **Secure Boot v2** eFuses (⚠️ irreversible once burned).

---

### Changelog

#### v2.0.6-Secure (Security Hardening, State-Machine & TOTP Reliability Fixes)
* **Cryptographic & Fail-Closed Hardening**: Upgraded PIN and Recovery Code hashing to salted PBKDF2-HMAC-SHA256 (10,000 iterations). Restored authenticated vault format `v3` (`0x03`), verified NVS `vaultVer` persistence before permanently disabling legacy v0/v1/v2 downgrade paths, added volatile memory wiping and rollback on config save failures, and enforced fail-closed halts on corrupt/missing `/config.json`, `/vault.json`, v1 `/device.key` migration, or NVS errors.
* **Complete Brute-Force Protection & RTC-Loss Cooldowns**: Persisted every PIN/Recovery failure immediately to NVS, unified Web `/auth` and `/verifyoldpin` with the same persistent lockout and permanent lockout policy (invalidating active sessions on lockout), rotated session cookies after PIN changes, preserved cooldowns across reboots when the RTC is unreadable or lost power (`LOCK_EPOCH_UNAVAILABLE`), and re-anchored active cooldowns when `/set_time` updates the clock.
* **On-Demand Secret Reveal & Form Integrity**: Left passwords and TOTP secrets blank in `/edit` HTML by default, adding `Show` buttons that dynamically fetch values via CSRF-protected `POST /reveal` and auto-clear after 15 seconds or on `pagehide`; preserved existing TOTP secrets on whitespace-only `/edit` submissions unless `clear_s` is checked, and raised the Base32 input/form limit to 208 chars (full 128-byte secrets + `=` padding).
* **TOTP & DS3231 Reliability Fixes**: Replaced `TOTP-Arduino` with direct mbedTLS HMAC-SHA1 (RFC 6238/4226, up to 128-byte secrets, strict Base32 validation with invisible UTF-8 whitespace filtering), locked shared I2C to 100kHz, and added direct DS3231 register reads with I2C/BCD/12-24h/calendar checks, write readback verification, and glitch filtering to eliminate intermittent wrong OTP codes.
* **USB HID & Account Reliability**: Restricted usernames/passwords to printable ASCII to prevent non-ASCII/control-char HID key misinterpretation, switched to readiness-gated retried HID reports with calibrated key hold/Shift/repeat-char timing to prevent dropped keys, added CapsLock LED compensation and TOTP smart Keypad/NumLock auto-toggle & restore to bypass Chinese IMEs, and switched Web portal account actions to stable account IDs.
* **State-Machine, Atomic Storage & OLED Burn-In Fixes**: Fixed `MODE_PIN_LOCKED` blocking entry to Recovery Code (unlocking only after confirming the new PIN), fixed non-blocking `MODE_RC_WIPE` hold/cancel handling, verified `LittleFS.format()` + NVS clear on factory wipe, added OLED dirty-flag throttling and idle sleep across all modes (3m on `MODE_FIRST_BOOT`, 60s elsewhere), added 10m Web AP idle auto-off, verified `measureJson` + `flush()` + `f.size()` before atomic `.tmp` -> `rename`, and configured `esp32s3-n16r8` in [platformio.ini](platformio.ini).

#### v2.0.5 (Storage Format and TOTP Fixes)
* New vault fields are encrypted with the HKDF-derived AES subkey.
* The v1 LittleFS master key is preserved before migration; v1 CBC, legacy-master-key v2, and alpha v0 ECB fields are upgraded to v2 on boot.
* The RTC stores a UTC Unix timestamp for TOTP, while the OLED renders the browser-provided local timezone.

> ⚠️ **Known Security & Reliability Issues (Fixed in `v2.0.6-Secure`)**
> * **Vault Version & Legacy Downgrade**: A merge conflict reverted vault version detection to `0x02` (failing to isolate `0x03`), and legacy v0/v1/v2 fallback paths remained permanently enabled after migration.
> * **Inherited `v2.0.4` Issues**: Single-round SHA-256 PIN and unsalted Recovery hashes, NVS fail-count reset via reboot before 5 attempts, unpersisted/unshared Web lockout, `MODE_PIN_LOCKED` / `MODE_RC_WIPE` state-machine deadlocks, and intermittent wrong TOTP codes from signed-shift UB in `TOTP-Arduino` and unchecked DS3231 I2C reads.

#### v2.0.4 (Formerly `v2.0.4-Secure`; `Secure` Label Removed)

* Refactored PIN validation to use `SHA-256(salt + PIN)`; eliminated plain-text exposure in storage.
* Relocated the master AES key to the hardware-isolated NVS partition.
* Added HMAC-SHA256 authenticated encryption along with HKDF subkey derivation.
* Implemented persistent, cross-reboot failure counters for the incremental lockout system.
* Incorporated anti-CSRF mechanism and comprehensive contextual HTML escaping for XSS protection.
* Required current PIN verification before processing PIN modifications via the web interface.

> ⚠️ **Known Security Vulnerabilities & Critical Issues (`Secure` Label Removed — Please Upgrade to `v2.0.6-Secure`)**
> * **Weak Hashing**: Used single-round `SHA-256(salt + PIN)` and unsalted single-round `SHA-256` for Recovery Codes (upgraded to 10,000-iteration salted PBKDF2-HMAC-SHA256 in `v2.0.6-Secure`).
> * **Brute-Force & Lockout Bypasses**: Failure counts were only persisted to NVS on tier thresholds (5/10/15/20), allowing attackers to reset the first 4 attempts by rebooting; Web `/auth` and `/verifyoldpin` used separate unpersisted RAM counters and ignored permanent lockout.
> * **Crypto Downgrade & Non-Atomic Storage**: `decrypt()` kept permanent unauthenticated v1 CBC and hardcoded-key v0 ECB fallback paths, while v2 fields were encrypted with `deviceMasterKey` instead of the HKDF `aesKey`; config and vault writes were non-atomic.
> * **Web Session & Secret Exposure**: Short 16-char session tokens with non-constant-time comparison, loose `Cookie.indexOf()` matching, missing CSRF on `/logout`, and plaintext passwords/TOTP secrets embedded directly in `/edit` HTML.
> * **State-Machine Deadlocks & HID/TOTP Bugs**: `MODE_PIN_LOCKED` blocked entry to Recovery Code, `MODE_RC_WIPE` hold/cancel was unreachable dead code, HID did not filter non-ASCII/control characters, and DS3231 local-time storage + unchecked I2C/`TOTP-Arduino` shifts caused intermittent OTP failures.

#### v2.0.0 – v2.0.3 (Feature Polish & UI Refinement)

* Overhauled key input handling to fully support multi-state combinations mapping to 1/2/3/A/B/C.
* Introduced the initial boot flow featuring one-time Recovery Code initialization.
* Added physical configuration menus (on-device Brightness, Haptics, and Reset commands).
* Enabled web interface authentication and account reordering (Move Up/Down).
* Redesigned the system interface with a scrolling list UI layout.
* Fixed multiple low-level UI edge cases and memory safety bugs.

#### v1.0.0 (Initial Release)

* Core TOTP authentication engine implementation.
* Virtual USB HID keyboard credential injection support.
* Local AES-256 data encryption layer.
* Embedded local Wi-Fi configuration wizard.

---

### License

GNU General Public License v3.0 (GPL-3.0) © 2026 Zon0607 — see [LICENSE](LICENSE)