# Hardware / 硬體

[← Back to README](../README.md) · [中文門面](../README.zh-TW.md)

## English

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

---

## 繁體中文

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
                   NPN Collector ── 馬達(-)
                   3.3V          ── 馬達(+)
                   NPN Emitter   ── GND
                   二極體並聯於馬達兩端（陰極/銀環接 3.3V）

```

---

