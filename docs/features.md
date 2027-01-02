# Features & Security / 功能與安全機制

[← Back to README](../README.md) · [中文門面](../README.zh-TW.md)

## English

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
- **Driverless WebUSB PC Console ([web/skey-web.html](../web/skey-web.html))**:
  - Hosted at [https://zon0607.github.io/Skey/](https://zon0607.github.io/Skey/) (static, zero external dependencies; plug-in notification can be toggled via System Menu → `USB Notify`, enabled by default).
  - Supports PIN unlock, automatic UTC time sync, live search & reordering, 16-char password generation, 15s timed secret reveal/copy, per-Passkey deletion, USB device PIN changes, and **end-to-end encrypted `.skeybak` backup/restore (PBKDF2-SHA256 600,000 iterations + AES-256-GCM, min 12-char password; decryption remains backward-compatible with legacy 200,000-iteration backups)**.
  - WebUSB requires a secure context (`https://` or `localhost`):
    ```bash
    python3 -m http.server 8080 --directory web
    # Open http://localhost:8080/skey-web.html in Chrome / Edge
    ```
- **Linux Permissions ([udev/99-skey-fido.rules](../udev/99-skey-fido.rules))**:
  ```bash
  sudo cp udev/99-skey-fido.rules /etc/udev/rules.d/
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- **Boot Cryptographic Self-Test (POST / KAT)**: Runs Known-Answer Tests before loading master keys (TRNG, SHA-256, HMAC-SHA-256, AES-256-GCM including tamper rejection, P-256 public key/ECDH/ECDSA sign & verify) and halts fail-closed on failure; reported via WebUSB `info` (`postOk: true`).
- **PC Diagnostic Script ([scripts/skey_check.py](../scripts/skey_check.py))**:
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
* **State-Machine, Atomic Storage & OLED Burn-In Fixes**: Fixed `MODE_PIN_LOCKED` blocking entry to Recovery Code (unlocking only after confirming the new PIN), fixed non-blocking `MODE_RC_WIPE` hold/cancel handling, verified `LittleFS.format()` + NVS clear on factory wipe, added OLED dirty-flag throttling and idle sleep across all modes (3m on `MODE_FIRST_BOOT`, 60s elsewhere), added 10m Web AP idle auto-off, verified `measureJson` + `flush()` + `f.size()` before atomic `.tmp` -> `rename`, and configured `esp32s3-n16r8` in [platformio.ini](../platformio.ini).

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

---

## 繁體中文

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
- **WebUSB 免驅 PC 管理頁（[web/skey-web.html](../web/skey-web.html)）**：
  - 線上管理頁：[https://zon0607.github.io/Skey/](https://zon0607.github.io/Skey/)（純靜態零外部依賴，亦可透過 System Menu → `USB Notify` 開關插拔通知，預設開啟）。
  - 單檔離線零 CDN，支援鍵盤／觸控 PIN 解鎖、自動 UTC 校時、即時搜尋與排序、16 碼密碼產生、15 秒倒數明文顯示＋複製、單筆刪除 Passkey、透過 USB 修改裝置 PIN，以及 **端對端加密備份／還原（`.skeybak`，PBKDF2-SHA256 600,000 次 + AES-256-GCM，密碼至少 12 字元，解密端向下相容舊版 200,000 次備份）**。
  - WebUSB 需在安全環境（`https://` 或 `localhost`）開啟，本機啟動範例：
    ```bash
    python3 -m http.server 8080 --directory web
    # 用 Chrome / Edge 開啟 http://localhost:8080/skey-web.html
    ```
- **Linux 權限設定（[udev/99-skey-fido.rules](../udev/99-skey-fido.rules)）**：
  ```bash
  sudo cp udev/99-skey-fido.rules /etc/udev/rules.d/
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- **開機密碼學自檢（POST / KAT）**：開機載入主金鑰前自動以 Known-Answer Test 驗證 TRNG、SHA-256、HMAC-SHA256、AES-256-GCM（含竄改拒收）、P-256 公鑰／ECDH／ECDSA 簽章與驗簽，異常即 Fail-Closed 停機；通過狀態透過 WebUSB `info` 回報 `postOk: true`。
- **PC 一鍵健檢與產測腳本（[scripts/skey_check.py](../scripts/skey_check.py)）**：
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
- **狀態機、原子寫檔與省電防烙印**：修復 `MODE_PIN_LOCKED` 無法進入 Recovery（並於新 PIN 確認後才解鎖）、修復 `MODE_RC_WIPE` 長按/取消死碼；恢復原廠前驗證 `LittleFS.format()` 與 NVS `prefs.clear()` 成功；OLED 改採 Dirty-Flag 節流並將閒置自動休眠涵蓋全畫面（初次開機 3 分鐘、其餘畫面 60 秒）；Web AP 10 分鐘閒置自動關閉；Vault/Config 寫檔以 `measureJson`＋`flush()`＋`f.size()` 驗證完整長度後才原子 `rename`；於 [platformio.ini](../platformio.ini) 提供 `esp32s3-n16r8` 環境設定。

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

