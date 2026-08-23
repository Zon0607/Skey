<div align="center">

# 🔐SKey

**離線硬體密碼管理器 ・ Offline Hardware Password Manager**

[![Version](https://img.shields.io/badge/version-2.0.5-blue.svg)](https://github.com/Zon0607/Skey)
[![Platform](https://img.shields.io/badge/platform-ESP32--S3-green.svg)](https://www.espressif.com/)
[![License](https://img.shields.io/badge/license-MIT-orange.svg)](LICENSE)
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
| 🆘 Recovery Code | 12碼緊急恢復碼，SHA-256 雜湊落地，明文不儲存 |
| 💾 NVS 密鑰儲存 | 主密鑰存於 ESP32 NVS 安全區域，比 LittleFS 更難提取 |
| 🌙 亮度/震動調整 | 5階可調，即時生效 |

---

### 硬體零件表

| 零件 | 規格 | 數量 | 用途 | 參考購買連結 |
|------|------|------|------|------| 
| ESP32-S3 開發板 | 含 USB OTG | 1 | 主控制器 | 161$NTD [shopee](https://shopee.tw/ESP32-S3%E6%A0%B8%E5%BF%83%E6%9D%BFN8R2%E5%85%BC%E5%AE%B9DevKitC-1-WROOM-1-ESP32S3-i.405745673.24795173794) |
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
GPIO 4  ──[10kΩ]── NPN Base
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
[env:esp32s3-n16r8]
platform = espressif32
board = esp32-s3-devkitc-1
framework = arduino

board_upload.flash_size = 16MB
board_build.partitions = default_16MB.csv
board_build.arduino.memory_type = qio_opi
board_build.f_flash = 80000000L
board_build.flash_mode = qio

monitor_speed = 921600

build_flags = 
    -DBOARD_HAS_PSRAM
    -mfix-esp32-psram-cache-issue
    -DARDUINO_USB_MODE=0      
    -DARDUINO_USB_CDC_ON_BOOT=0 

lib_deps =
    olikraus/U8g2 @ ^2.36.17
    adafruit/RTClib @ ^2.1.4
    lucadentella/TOTP library @ ^1.1.0
    ricmoo/QRCode @ ^0.0.1
    bblanchon/ArduinoJson @ ^7.4.2
    adafruit/Adafruit NeoPixel @ ^1.15.2
```

#### 燒錄步驟

```bash
# 1. Clone 專案
git clone [https://github.com/Zon0607/Skey.git](https://github.com/Zon0607/Skey.git)
cd Skey

# 2. 完整格式化裝置
pio run --target erase 

# 3. 編譯並燒錄韌體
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
2. OLED 顯示 QR Code 與 Wi-Fi 密碼（每次開機隨機產生）
3. 手機掃描 QR Code 或手動連接 `SKey-Admin`
4. 開啟瀏覽器，輸入裝置 PIN 登入
5. 可進行以下操作：
   - 新增 / 編輯 / 刪除帳號
   - 上下排序帳號
   - 修改 PIN（需先驗證舊 PIN）
6. 按 K4 短按或長按退出管理模式

> 管理介面採用 CSRF 防護、Session Cookie（SameSite=Strict），所有帳號資料傳輸後立即加密儲存。

---

### 安全機制說明

| 機制 | 說明 |
|------|------|
| AES-256-CBC | 所有帳號資料加密，每筆使用獨立隨機 IV |
| HMAC-SHA256 | 解密前驗證資料完整性，防止篡改 |
| HKDF 子金鑰 | AES 與 HMAC 使用獨立衍生子金鑰 |
| PIN 加鹽雜湊 | SHA-256(salt + PIN)，salt 隨機產生，明文不儲存 |
| NVS 主密鑰 | 儲存於 ESP32 NVS 區域，比 LittleFS 更難提取 |
| 遞增式鎖定 | 失敗 5/10/15 次分別鎖定 1/10/60 分鐘，20 次永久鎖定 |
| Recovery Code | 12 碼（1/2/3/A/B/C 字元集），SHA-256 雜湊儲存 |
| CSRF 防護 | 所有 POST 路由驗證 session 衍生 token |
| XSS 防護 | 所有 HTML 輸出進行完整 Escape |

---

### 版本更新紀錄

#### v2.0.5（儲存格式修正與 TOTP 修復）
- 新寫入的 vault 欄位採用帶 `0x03` 格式標記的 HKDF AES 子金鑰加密；舊 `0x02` 格式固定使用舊主金鑰，避免以 CBC padding 猜測 AES key。
- 保留並遷移 v1 LittleFS 主金鑰，開機時會將 v1 CBC、舊主金鑰寫入的 v2，以及 alpha v0 ECB 資料重寫為 v3 格式。
- RTC 固定保存 UTC Unix 時間以計算 TOTP；Web 校時會額外保存瀏覽器時區，OLED 則以該當地時區顯示。

#### v2.0.4（安全升級）
- PIN 改存 SHA-256(salt+PIN)，明文不落地
- AES 主密鑰移至 NVS
- HMAC-SHA256 完整性驗證，HKDF 衍生獨立子金鑰
- 遞增式鎖定，失敗計數跨重開機持久化
- CSRF 防護、XSS Escape 補完整
- Web 改 PIN 需先驗證舊 PIN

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

MIT License © 2026 Zon0607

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
| 🆘 Recovery Code | A 12-character emergency recovery code saved via SHA-256 hashing; the raw plain text is never stored. |
| 💾 NVS Key Storage | The master encryption key is securely stored within the ESP32 Non-Volatile Storage (NVS) area, making it significantly harder to extract than files in LittleFS. |
| 🌙 Display & Haptics Adjustment | 5 levels of adjustable screen brightness and vibration intensity with instant feedback. |

---

### Bill of Materials (BOM)

| Component | Specifications | Qty | Purpose | Reference Purchase Link |
|------|------|------|------|------| 
| ESP32-S3 Dev Board | Supports USB OTG | 1 | Main Controller | 161$NTD [shopee](https://shopee.tw/ESP32-S3%E6%A0%B8%E5%BF%83%E6%9D%BFN8R2%E5%85%BC%E5%AE%B9DevKitC-1-WROOM-1-ESP32S3-i.405745673.24795173794) |
| OLED Display | SSD1306, 128×64, I2C | 1 | Display Interface | 63$NTD [shopee](https://shopee.tw/0.96%E5%AF%B8OLED%E9%A1%AF%E7%A4%BA%E5%B1%8F12864%E5%B1%8F%E6%A8%A1%E5%A1%8A%E5%B8%B6%E7%9F%A9%E9%99%A34%E5%80%8B%E6%8C%89%E9%8D%B5%E6%8E%A5%E5%8F%A3-%E9%8D%B5%E7%9B%A4IIC-SSD1306-i.405745673.28580133513) |
| RTC Module | DS3231 | 1 | Real-Time Clock (Time source for TOTP) | 63$NTD [shopee](https://shopee.tw/DS3231-AT24C32-%E9%AB%9高%E7%B2%BE%E5%BA%A6%E6%99%82%E9%90%98%E6%A8%A1%E5%A1%8A-IIC%E6%A8%A1%E5%A1%8A-%E5%AD%98%E5%84%B2%E6%A8%A1%E5%A1%8A-i.405745673.56801274577) |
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
GPIO 4  ──[10kΩ]── NPN Base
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
[env:esp32s3-n16r8]
platform = espressif32
board = esp32-s3-devkitc-1
framework = arduino

board_upload.flash_size = 16MB
board_build.partitions = default_16MB.csv
board_build.arduino.memory_type = qio_opi
board_build.f_flash = 80000000L
board_build.flash_mode = qio

monitor_speed = 921600

build_flags = 
    -DBOARD_HAS_PSRAM
    -mfix-esp32-psram-cache-issue
    -DARDUINO_USB_MODE=0      
    -DARDUINO_USB_CDC_ON_BOOT=0 

lib_deps =
    olikraus/U8g2 @ ^2.36.17
    adafruit/RTClib @ ^2.1.4
    lucadentella/TOTP library @ ^1.1.0
    ricmoo/QRCode @ ^0.0.1
    bblanchon/ArduinoJson @ ^7.4.2
    adafruit/Adafruit NeoPixel @ ^1.15.2

```

#### Flashing Steps

```bash
# 1. Clone the project repository
git clone [https://github.com/Zon0607/Skey.git](https://github.com/Zon0607/Skey.git)
cd Skey

# 2. Fully erase the device flash
pio run --target erase 

# 3. Compile and upload the firmware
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
2. The OLED screen will display a QR Code and a Wi-Fi password (randomly generated on each boot).
3. Scan the QR Code with your smartphone or connect manually to the SSID: `SKey-Admin`.
4. Open a browser on your phone and type in the device PIN to authenticate and log in.
5. Supported operations on the dashboard:
* Add, Edit, or Delete account items.
* Reorder and sort accounts (Move Up / Move Down).
* Change device PIN (Requires current PIN validation).


6. Short or long press **K4** to exit Web Admin Mode and shut down the AP.

> The web portal implements comprehensive CSRF protection, Session Cookies (`SameSite=Strict`), and encrypts all account payload inputs immediately upon receipt.

---

### Security Architecture

| Security Mechanism | Specification & Implementation Details |
| --- | --- |
| AES-256-CBC | All credential data is encrypted at rest; every entry utilizes an independent, pseudo-random IV. |
| HMAC-SHA256 | Validates data integrity prior to decryption to prevent ciphertext tampering or padding oracle attacks. |
| HKDF Derivation | Employs HMAC-based Extract-and-Expand Key Derivation to split distinct subkeys for AES and HMAC operations. |
| Salted PIN Hashing | Evaluates `SHA-256(salt + PIN)`. The salt is randomly generated at setup; raw PIN plain text is discarded. |
| NVS Master Key | The master cryptographic key is locked within the ESP32 NVS security compartment, preventing conventional file-system extractions. |
| Incremental Lockout | Authentication failures at 5/10/15 attempts enforce a cooldown of 1/10/60 minutes respectively. Permanent lockout executes at 20 consecutive failures. |
| Recovery Hashing | The 12-digit recovery string (drawn from the 1/2/3/A/B/C character set) is saved exclusively as a SHA-256 cryptographic hash. |
| CSRF Protection | Enforces anti-CSRF challenge token validation across all state-changing POST endpoints on the local webserver. |
| XSS Mitigation | Sanitizes and applies contextual escaping to all dynamic HTML outputs rendered by the web application. |

---

### Changelog

#### v2.0.5 (Storage Format and TOTP Fixes)
* New vault fields use a `0x03` format marker and the HKDF-derived AES subkey; legacy `0x02` data is always decrypted with the legacy master key, not selected by CBC padding.
* The v1 LittleFS master key is preserved before migration; v1 CBC, legacy-master-key v2, and alpha v0 ECB fields are upgraded to v3 on boot.
* The RTC stores a UTC Unix timestamp for TOTP, while the OLED renders the browser-provided local timezone.

#### v2.0.4 (Security Hardening Upgrade)

* Refactored PIN validation to use `SHA-256(salt + PIN)`; eliminated plain-text exposure in storage.
* Relocated the master AES key to the hardware-isolated NVS partition.
* Added HMAC-SHA256 authenticated encryption along with HKDF subkey derivation.
* Implemented persistent, cross-reboot failure counters for the incremental lockout system.
* Incorporated anti-CSRF mechanism and comprehensive contextual HTML escaping for XSS protection.
* Required current PIN verification before processing PIN modifications via the web interface.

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

MIT License © 2026 Zon0607

```

```