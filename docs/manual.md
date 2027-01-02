# User Manual / 使用說明

[← Back to README](../README.md) · [中文門面](../README.zh-TW.md)

## English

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

### WebUSB Console, Linux Permissions & Diagnostic Script

The WebUSB PC console, Linux udev permissions, boot self-test, and PC diagnostic script are described in the v3.0 overview in [Features & Security](features.md#english). The hosted WebUSB console is at <https://zon0607.github.io/Skey/>.

---

## 繁體中文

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

### WebUSB 管理頁、Linux 權限與健檢腳本

WebUSB 免驅 PC 管理頁、Linux udev 權限設定、開機密碼學自檢與 PC 一鍵健檢腳本，詳見 [功能與安全機制](features.md#繁體中文) 的 v3.0 新功能總覽。線上管理頁：<https://zon0607.github.io/Skey/>
