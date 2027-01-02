<div align="center">

# 🔐 SKey

**FIDO2 Passkey + TOTP + 密碼 Vault — ESP32-S3 離線硬體身分裝置**

[![Version](https://img.shields.io/badge/version-3.0.0--Secure-blue.svg)](https://github.com/Zon0607/Skey)
[![Platform](https://img.shields.io/badge/platform-ESP32--S3-green.svg)](https://www.espressif.com/)
[![License](https://img.shields.io/badge/license-AGPLv3-blue.svg)](LICENSE)
[![PlatformIO](https://img.shields.io/badge/built%20with-PlatformIO-purple.svg)](https://platformio.org/)

[English](README.md)

<!-- TODO: 在此加入裝置照片，例如 ![SKey 裝置](docs/images/skey.jpg) -->

</div>

---

SKey 是一款完全離線的硬體裝置，以 ESP32-S3 為核心，將 FIDO2/CTAP2.1 硬體 Passkey、TOTP 動態驗證碼與加密密碼 Vault（USB HID 自動填入）整合在同一台裝置。所有資料均加密儲存於裝置本機，不依賴任何雲端服務。帳號可透過裝置 Wi-Fi 管理介面或免驅 WebUSB PC 管理頁管理。

> 本專案為個人自主學習作品，開發過程中混合使用 Claude、Copilot、Gemini、ChatGPT 等 AI 工具輔助程式碼生成與安全審查，架構設計、功能規劃與實機測試由本人主導完成。

## 功能列表

| 功能 | 說明 |
|------|------|
| 🔑 FIDO2 / CTAP2.1 Passkey | 純 CTAP2.1（不含舊版 U2F）、加密 Resident Keys（最多 64 筆）、`credProtect`、`hmac-secret`、`CredentialManagement`、完整 `ClientPIN` |
| 🔢 TOTP 動態驗證碼 | 相容 Google Authenticator 等主流標準，30 秒自動更新 |
| ⌨️ USB HID 自動填入 | 模擬鍵盤輸入，支援密碼、帳號+密碼（Tab/Enter）三種模式 |
| 📱 WiFi 管理介面 | 連上裝置 AP 後透過手機瀏覽器新增、編輯、排序帳號 |
| 🌐 WebUSB PC 管理頁 | 免驅管理頁 [zon0607.github.io/Skey](https://zon0607.github.io/Skey/)，含端對端加密 `.skeybak` 備份／還原 |
| 🔒 AES-256-CBC 加密 | 搭配 HMAC-SHA256 完整性驗證，HKDF 衍生獨立子金鑰 |
| 🛡️ PIN 保護 | 6 種字元組合（1/2/3/A/B/C），加鹽 PBKDF2-HMAC-SHA256 雜湊儲存，遞增式錯誤鎖定 |
| 🆘 Recovery Code | 12 碼緊急恢復碼，加鹽雜湊落地，明文不儲存 |
| 💾 NVS 密鑰儲存 | 主密鑰存於 ESP32 NVS 安全區域，比 LittleFS 更難提取 |
| 🌙 亮度/震動與休眠 | 5 階可調（即時生效），閒置 60 秒自動關閉 OLED 防烙印（任意鍵喚醒） |

完整功能詳述、密碼學規格與威脅模型：[docs/features.md](docs/features.md)

## 快速開始

**硬體需求：** ESP32-S3 開發板（N16R8，含 USB OTG）、SSD1306 128×64 I2C OLED、DS3231 RTC 模組、4 顆按鍵與小型震動馬達電路。完整零件表（含購買連結）與接線說明：[docs/hardware.md](docs/hardware.md)

1. **編譯與燒錄** — 安裝 [PlatformIO](https://platformio.org/) 後執行：
   ```bash
   git clone https://github.com/Zon0607/Skey.git
   cd Skey
   pio run --target erase
   pio run --target upload
   ```
2. **首次開機** — 抄下 12 碼 Recovery Code（僅顯示一次），設定 4 碼裝置 PIN，並立即在受信任的電腦上另外設定 FIDO2 PIN。
3. **開始使用** — USB 插上即可註冊／登入 Passkey 與自動填入，或透過 Wi-Fi 管理介面／WebUSB 管理頁管理帳號。

詳細設定流程、按鍵說明、備份還原、Linux 權限與健檢腳本：[docs/manual.md](docs/manual.md)

> ⚠️ **威脅模型提醒：** 為保留 DIY 重複燒錄與教學彈性，預設韌體**不燒錄** ESP32-S3 硬體 eFuse。若裝置遭拆機傾印未加密的 Flash/NVS，仍可能同時讀出主金鑰與 Vault。高機密用途請於正式部署時啟用 Flash Encryption 與 Secure Boot v2（⚠️ eFuse 燒錄不可逆）。詳見 [docs/features.md](docs/features.md)。

## 文件

- [硬體 — 零件表與接線](docs/hardware.md)
- [功能與安全機制](docs/features.md)
- [使用說明](docs/manual.md)
- [English README](README.md)

## 授權

SKey 採雙授權：

- **開源授權：** GNU Affero General Public License v3.0（AGPL-3.0），詳見 [LICENSE](LICENSE)。可自由使用、研究與修改；若散布修改版或以網路服務形式提供，須依 AGPL-3.0 提供對應原始碼。
- **商業授權：** 閉源整合、OEM 再散布或企業部署（免除 AGPL 義務），請開 issue 聯絡洽談商業授權條款。

授權沿革：v2.0.6 以前為 MIT；v3.0 為 GPL-3.0；v3.0 之後為 AGPL-3.0（並提供上述商業授權選項）。

© 2026 Zon0607
