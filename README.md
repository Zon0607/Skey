<div align="center">

# 🔐 SKey

**FIDO2 Passkey + TOTP + Password Vault — an offline hardware identity device on ESP32-S3**

[![Version](https://img.shields.io/badge/version-3.0.0--Secure-blue.svg)](https://github.com/Zon0607/Skey)
[![Platform](https://img.shields.io/badge/platform-ESP32--S3-green.svg)](https://www.espressif.com/)
[![License](https://img.shields.io/badge/license-AGPLv3-blue.svg)](LICENSE)
[![PlatformIO](https://img.shields.io/badge/built%20with-PlatformIO-purple.svg)](https://platformio.org/)

[繁體中文](README.zh-TW.md)

<!-- TODO: add a device photo here, e.g. ![SKey device](docs/images/skey.jpg) -->

</div>

---

SKey is a fully offline hardware device powered by the ESP32-S3. It combines FIDO2/CTAP2.1 hardware Passkeys, TOTP dynamic verification codes, and an encrypted password vault with USB HID auto-fill in a single device. All data is encrypted and stored locally on the device, remaining completely independent of any cloud services. Accounts can be managed through the device's local Wi-Fi portal or the driverless WebUSB PC console.

> This project is a personal independent study work. Throughout the development process, AI tools such as Claude, Copilot, Gemini, and ChatGPT were leveraged to assist with code generation and security audits. The architecture design, feature planning, and hardware testing were completely driven and executed by myself.

## Features

| Feature | Description |
|------|------|
| 🔑 FIDO2 / CTAP2.1 Passkeys | Pure CTAP2.1 (no legacy U2F), encrypted Resident Keys (up to 64), `credProtect`, `hmac-secret`, `CredentialManagement`, full `ClientPIN` |
| 🔢 TOTP Dynamic Verification | Fully compatible with mainstream standards like Google Authenticator, featuring 30-second automatic refreshes |
| ⌨️ USB HID Auto-Fill | Emulates a keyboard to inject credentials: password only, credentials (Tab), or credentials (Enter) |
| 📱 WiFi Management Portal | Add, edit, delete, and reorder credentials via a mobile browser on the device's local AP |
| 🌐 WebUSB PC Console | Driverless management at [zon0607.github.io/Skey](https://zon0607.github.io/Skey/), including end-to-end encrypted `.skeybak` backup/restore |
| 🔒 AES-256-CBC Encryption | HMAC-SHA256 integrity verification, HKDF-derived independent subkeys |
| 🛡️ PIN Protection | 6-character set (1/2/3/A/B/C), salted PBKDF2-HMAC-SHA256 hashing, incremental lockout |
| 🆘 Recovery Code | 12-character emergency recovery code; only a salted hash is stored, plain text is never stored |
| 💾 NVS Key Storage | Master key in the ESP32 NVS area, harder to extract than files in LittleFS |
| 🌙 Display, Haptics & Sleep | 5 brightness/vibration levels; OLED auto-sleeps after 60s of inactivity (any key wakes) |

Full feature details, cryptographic specifications, and the threat model: [docs/features.md](docs/features.md)

## Quick Start

**Hardware:** ESP32-S3 dev board (N16R8, USB OTG), SSD1306 128×64 I2C OLED, DS3231 RTC module, 4 buttons, and a small vibration motor circuit. Full bill of materials with purchase links and the wiring guide: [docs/hardware.md](docs/hardware.md)

1. **Build & flash** — install [PlatformIO](https://platformio.org/), then:
   ```bash
   git clone https://github.com/Zon0607/Skey.git
   cd Skey
   pio run --target erase
   pio run --target upload
   ```
2. **First boot** — write down the 12-character Recovery Code (shown only once), then set the 4-character device PIN. Immediately set a separate FIDO2 PIN on a trusted computer.
3. **Use it** — plug in over USB for Passkey sign-in and auto-fill, or manage accounts via the Wi-Fi portal / WebUSB console.

Step-by-step setup, button controls, backup/restore, Linux permissions, and the diagnostic script: [docs/manual.md](docs/manual.md)

> ⚠️ **Threat model note:** to preserve DIY reflashing flexibility, default builds do **not** burn ESP32-S3 hardware eFuses. An attacker with physical access who dumps raw Flash + NVS from an unencrypted chip can extract the master key and vault. For high-assurance deployments, enable Flash Encryption and Secure Boot v2 (⚠️ irreversible). See [docs/features.md](docs/features.md) for details.

## Documentation

- [Hardware — BOM & wiring](docs/hardware.md)
- [Features & security architecture](docs/features.md)
- [User manual](docs/manual.md)
- [繁體中文說明](README.zh-TW.md)

## License

SKey is dual-licensed:

- **Open source:** GNU Affero General Public License v3.0 (AGPL-3.0) — see [LICENSE](LICENSE). Free to use, study, and modify; if you distribute a modified version or offer it as a network service, you must provide the corresponding source code under AGPL-3.0.
- **Commercial license:** for closed-source integration, OEM redistribution, or enterprise deployment without AGPL obligations, please open an issue to discuss commercial licensing terms.

License history: versions up to v2.0.6 were MIT licensed; v3.0 was GPL-3.0; versions after v3.0 are AGPL-3.0 (with the commercial option above).

© 2026 Zon0607
