# SKey Early Prototypes Archive (Pre-GitHub, Jan–Feb 2026)

> [!NOTE]
> 本文件收錄 `Zon0607/Skey` 首次推上 GitHub（`2026-06-02`，commit `3b1f3aa`）之前的兩個本機早期原型資料夾（`Skey` 與 `Skey2.0`），僅作開發演進歷史紀錄。
>
> - 這些早期草稿包含初期 bring-up 階段的舊實作（例如 AES-ECB、硬編碼測試 WiFi 密碼 `12345678`），**已由 v2.0.6-Secure 與 v3.0-FIDO2 完全取代，切勿用於正式用途**。
> - 歸檔整理時已從 `Skey/platformio.ini` 移除早期測試用的第三方 `USB_VID` / `USB_PID` 旗標。
> - 原 `Skey/src/test.cpp.txt`（硬體診斷工具 v2.2）已獨立整理為可直接使用的範例：[examples/hw_diag/main.cpp](../examples/hw_diag/main.cpp)。

## 時間軸總覽

| 階段 | 原始資料夾 | 最後修改日期 | 內容摘要 |
| :--- | :--- | :--- | :--- |
| Prototype 1 | `Skey` | `2026-01-31` ~ `2026-02-02` | `v8.8` 早期概念整合草稿（`pico-fido` + TOTP + AES-ECB + WiFi AP QR），另含硬體診斷工具 v2.2（移至 `examples/hw_diag/main.cpp`） |
| Prototype 2 | `Skey2.0` | `2026-02-03` ~ `2026-02-05` | 最小硬體點亮測試（SH1106 OLED + DS3231 RTC + USB HID Keyboard 單鍵 `'a'` + 震動回饋）與獨立 `pin_config.h` |

---

## 1. Prototype 1 — `Skey`（2026-01-31 ~ 2026-02-02）

### `Skey/platformio.ini`

> 歸檔調整：已移除原始檔中借用的第三方 `USB_VID` / `USB_PID` 編譯旗標。

```ini
[env:esp32s3]
platform = espressif32
board = esp32-s3-devkitc-1
framework = arduino

; 1. 修正硬體模式：針對 16MB Flash 與 PSRAM 的最佳配置
board_build.arduino.memory_type = qio_opi
board_build.flash_mode = dio
board_build.f_flash = 80000000L
board_upload.flash_size = 16MB

; 使用 build_unflags 移除預設的 USB 模式定義，解決 redefinition 警告
build_unflags = 
    -DARDUINO_USB_MODE=1

; 2. 修正編譯標記 (每行開頭必須有空格縮排)
build_flags =
    -DARDUINO_USB_MODE=0
    -DARDUINO_USB_CDC_ON_BOOT=1
    ; (archived note: removed legacy third-party USB_VID / USB_PID flags)
    -DBOARD_HAS_PSRAM
    -DBOARD_HAS_PSRAM_OPI

; 3. 函式庫依賴管理 (僅列出非內建的第三方函式庫)
lib_deps =
    olikraus/U8g2 @ ^2.35.19
    adafruit/RTClib @ ^2.1.4
    lucadentella/TOTP library @ ^1.1.0
    bblanchon/ArduinoJson @ ^7.0.4
    adafruit/Adafruit NeoPixel @ ^1.12.2
    https://github.com/polhenarejos/pico-fido

; 4. 序列埠監控速度
monitor_speed = 115200
```

### `Skey/src/main.cpp`

```cpp
/*
 * 專案：SKey Pro (v8.8 - Pico-Fido 旗艦整合版)
 * -------------------------------------------------------
 * [功能摘要]
 * 1. FIDO2/U2F：整合 pico-fido 邏輯，支援硬體安全金鑰（Passkey）。
 * 2. TOTP 驗證：多組帳號管理，支援自動填入（Keyboard Emulation）。
 * 3. 安全加密：敏感資料（Secret/PW）以 AES-128 加密後存於 LittleFS。
 * 4. QR 快速連線：管理模式自動顯示 WiFi QR Code，手機掃描即管理。
 * 5. 硬體配置：SDA(9), SCL(10)，原生 USB HID 支援。
 * -------------------------------------------------------
 */

#include <Wire.h>
#include <U8g2lib.h>
#include <RTClib.h>
#include <TOTP.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Update.h>
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <Adafruit_NeoPixel.h>
#include <QRCode.h>

// --- FIDO 與 USB 核心引用 ---
#include "USB.h"
#include "USBHID.h"
#include "fido.h"             // 引用新安裝的 pico-fido 核心
#include "USBHIDKeyboard.h"
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"

// --- 硬體引腳定義 ---
#define SDA_PIN 9
#define SCL_PIN 10
#define PIN_K1 15
#define PIN_K2 16
#define PIN_K3 17
#define PIN_K4 18
#define PIN_MOTOR 4
#define PIN_RGB_LED 48

// --- 全域物件實例 ---
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
RTC_DS3231 rtc;
Adafruit_NeoPixel statusLED(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer server(80);
USBHIDKeyboard Keyboard;
Fido fido;                    // 實例化 FIDO 服務
Preferences sysPrefs;

// --- 系統狀態與帳號 ---
enum DeviceMode { MODE_SET_PIN, MODE_LOCKED, MODE_TOTP, MODE_CONFIG, MODE_FIDO_REQ };
DeviceMode currentMode = MODE_LOCKED;
char deviceMasterKey[17] = {0};
const int MAX_ACCOUNTS = 10;
int currentAccIdx = 0;
const char* JSON_FILE = "/vault_v8.json";

struct Account { String lb, sc, un, pw; };
Account accounts[MAX_ACCOUNTS];

// --- 1. 加密工具：AES-128 ---
String base64Encode(uint8_t* i, size_t l) {
  size_t oL; mbedtls_base64_encode(NULL, 0, &oL, i, l);
  unsigned char o[oL + 1]; mbedtls_base64_encode(o, oL + 1, &oL, i, l);
  o[oL] = '\0'; return String((char*)o);
}
String base64Decode(String i) {
  size_t oL; mbedtls_base64_decode(NULL, 0, &oL, (const unsigned char*)i.c_str(), i.length());
  unsigned char o[oL]; mbedtls_base64_decode(o, oL, &oL, (const unsigned char*)i.c_str(), i.length());
  return String((char*)o, oL);
}
String encrypt(String p, char *k) {
  if (p == "" || strlen(k) < 16) return "";
  int len = p.length(), n = len / 16 + 1;
  uint8_t in[n * 16]; memset(in, n * 16 - len, n * 16); memcpy(in, p.c_str(), len);
  mbedtls_aes_context aes; mbedtls_aes_init(&aes); mbedtls_aes_setkey_enc(&aes, (uint8_t*)k, 128);
  uint8_t out[n * 16]; for (int i = 0; i < n; i++) mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in + (i * 16), out + (i * 16));
  mbedtls_aes_free(&aes); return base64Encode(out, n * 16);
}
String decrypt(String c, char *k) {
  if (c == "" || strlen(k) < 16) return "";
  String db = base64Decode(c); int len = db.length(); if (len % 16 != 0) return "";
  mbedtls_aes_context aes; mbedtls_aes_init(&aes); mbedtls_aes_setkey_dec(&aes, (uint8_t*)k, 128);
  uint8_t o[len + 1]; memset(o, 0, len + 1);
  for (int i = 0; i < len / 16; i++) mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, (uint8_t*)db.c_str() + (i * 16), o + (i * 16));
  mbedtls_aes_free(&aes); int pad = o[len - 1];
  return (pad > 0 && pad <= 16) ? String((char*)o).substring(0, len - pad) : String((char*)o);
}

// --- 2. 工具：Base32 與 QR ---
int base32_decode(const char* base32, uint8_t* out) {
  uint32_t buf = 0; int bits = 0, cnt = 0;
  for (int i = 0; base32[i]; i++) {
    uint8_t c = toupper(base32[i]); if (c == ' ' || c == '-' || c == '=') continue;
    uint8_t v = (c >= 'A' && c <= 'Z') ? (c - 'A') : (c >= '2' && c <= '7') ? (c - '2' + 26) : 0xFF;
    if (v == 0xFF) continue;
    buf = (buf << 5) | v; bits += 5;
    if (bits >= 8) { out[cnt++] = (buf >> (bits - 8)) & 0xFF; bits -= 8; }
  }
  return cnt;
}
void drawQR(const char* text) {
  QRCode qrcode;
  uint8_t qrcodeData[qrcode_getBufferSize(3)];
  qrcode_initText(&qrcode, qrcodeData, 3, 0, text);
  int offset = 32;
  for (uint8_t y = 0; y < qrcode.size; y++) {
    for (uint8_t x = 0; x < qrcode.size; x++) {
      if (qrcode_getModule(&qrcode, x, y)) u8g2.drawBox(x*2 + offset, y*2 + 10, 2, 2);
    }
  }
}

// --- 3. 硬體控制 ---
void feedback(int ms, uint32_t color = 0) {
  digitalWrite(PIN_MOTOR, HIGH);
  if (color > 0) { statusLED.setPixelColor(0, color); statusLED.show(); }
  delay(ms);
  digitalWrite(PIN_MOTOR, LOW);
  statusLED.setPixelColor(0, 0); statusLED.show();
}

int scanButtons() {
  uint8_t b = 0;
  if (digitalRead(PIN_K1) == LOW) b |= 1; if (digitalRead(PIN_K2) == LOW) b |= 2;
  if (digitalRead(PIN_K3) == LOW) b |= 4; if (digitalRead(PIN_K4) == LOW) b |= 8;
  if (b == 0) return 0;
  unsigned long s = millis();
  while(digitalRead(PIN_K1)==LOW || digitalRead(PIN_K2)==LOW || digitalRead(PIN_K3)==LOW || digitalRead(PIN_K4)==LOW) {
    if (millis() - s > 800) { feedback(50, 0x555555); return 10 + b; }
  }
  return b;
}

// --- 4. Web Server 與 存儲 ---
void saveVault() {
  File f = LittleFS.open(JSON_FILE, "w"); JsonDocument doc; JsonArray arr = doc.to<JsonArray>();
  for (int i = 0; i < MAX_ACCOUNTS; i++) {
    JsonObject o = arr.add<JsonObject>();
    o["lb"] = accounts[i].lb; o["sc"] = accounts[i].sc;
    o["un"] = accounts[i].un; o["pw"] = accounts[i].pw;
  }
  serializeJson(doc, f); f.close();
}

void loadVault() {
  if (!LittleFS.exists(JSON_FILE)) return;
  File f = LittleFS.open(JSON_FILE, "r"); JsonDocument doc; deserializeJson(doc, f);
  JsonArray arr = doc.as<JsonArray>();
  for (int i = 0; i < MAX_ACCOUNTS && i < arr.size(); i++) {
    accounts[i].lb = arr[i]["lb"].as<String>(); accounts[i].sc = arr[i]["sc"].as<String>();
    accounts[i].un = arr[i]["un"].as<String>(); accounts[i].pw = arr[i]["pw"].as<String>();
  }
  f.close();
}

void setupWebServer() {
  server.on("/", []() {
    String s = "<h1>SKey Pro Admin</h1><hr><form action='/save' method='POST'>";
    s += "Slot(0-9): <input name='i' type='number'><br>Label: <input name='l'><br>";
    s += "Secret: <input name='s'><br>User: <input name='u'><br>Pass: <input name='p' type='password'><br><input type='submit' value='Save'></form>";
    server.send(200, "text/html", s);
  });
  server.on("/save", HTTP_POST, []() {
    int i = server.arg("i").toInt();
    if (i >= 0 && i < MAX_ACCOUNTS) {
      accounts[i].lb = encrypt(server.arg("l"), deviceMasterKey);
      accounts[i].sc = encrypt(server.arg("s"), deviceMasterKey);
      accounts[i].un = encrypt(server.arg("u"), deviceMasterKey);
      accounts[i].pw = encrypt(server.arg("p"), deviceMasterKey);
      saveVault();
    }
    server.send(200, "text/html", "Saved. <a href='/'>Back</a>");
  });
  server.begin();
}

// --- 5. 主程式 ---
void setup() {
  Serial.begin(115200);
  statusLED.begin();
  pinMode(PIN_MOTOR, OUTPUT);
  pinMode(PIN_K1, INPUT_PULLUP); pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP); pinMode(PIN_K4, INPUT_PULLUP);

  // 初始化 I2C
  Wire.begin(SDA_PIN, SCL_PIN);
  u8g2.begin(); u8g2.setContrast(255); u8g2.enableUTF8Print();
  rtc.begin();
  LittleFS.begin(true);
  sysPrefs.begin("skey_v8", false);

  // 初始化 USB 與 Pico-Fido 服務
  USB.begin();
  fido.begin(); 
  Keyboard.begin();

  currentMode = sysPrefs.getBool("init", false) ? MODE_LOCKED : MODE_SET_PIN;
  Serial.println("SKey Pro v8.8 (Pico-Fido SDK Ready) Started.");
}

void loop() {
  u8g2.clearBuffer();
  int ev = scanButtons();

  // FIDO 核心任務處理
  // pico-fido 需頻繁更新 HID 狀態機
  if (currentMode != MODE_LOCKED && currentMode != MODE_SET_PIN) {
    fido.update(); 
    if (fido.is_waiting_user_presence()) {
      if (currentMode != MODE_FIDO_REQ) {
        currentMode = MODE_FIDO_REQ;
        feedback(100, 0x0000FF); // 進入請求模式時藍燈提示
      }
    }
  }

  switch (currentMode) {
    case MODE_SET_PIN:
      u8g2.setFont(u8g2_font_unifont_t_chinese1);
      u8g2.drawUTF8(0, 15, "設定主密碼金鑰");
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(0, 40, "請長按任意鍵確認 PIN...");
      if (ev > 10) { 
        String k = "SKey" + String(ev) + "_v8_Salt";
        strncpy(deviceMasterKey, k.c_str(), 16); deviceMasterKey[16] = '\0';
        sysPrefs.putBool("init", true); currentMode = MODE_TOTP; feedback(200, 0x00FF00); 
      }
      break;

    case MODE_LOCKED:
      u8g2.setFont(u8g2_font_unifont_t_chinese1);
      u8g2.drawUTF8(35, 35, "裝置鎖定中");
      if (ev > 0) { 
        loadVault();
        currentMode = MODE_TOTP; feedback(100, 0x00FF00); 
      }
      break;

    case MODE_TOTP:
      {
        Account &a = accounts[currentAccIdx];
        String label = decrypt(a.lb, deviceMasterKey);
        u8g2.setFont(u8g2_font_unifont_t_chinese1);
        u8g2.drawUTF8(0, 14, label == "" ? "[空槽位]" : label.c_str());
        
        String sec = decrypt(a.sc, deviceMasterKey);
        if (sec != "") {
          uint8_t sb[32]; int sl = base32_decode(sec.c_str(), sb);
          DateTime now = rtc.now(); uint32_t utc = now.unixtime() - (8 * 3600);
          TOTP totp(sb, sl);
          u8g2.setFont(u8g2_font_logisoso24_tn);
          u8g2.drawStr(25, 48, totp.getCode(utc));
          u8g2.drawBox(0, 61, (30 - (utc % 30)) * 4.2, 3);
        }
        
        if (ev == 1) { currentAccIdx = (currentAccIdx + 1) % MAX_ACCOUNTS; feedback(30); }
        if (ev == 2) { // K2 自動填入帳密
          Keyboard.print(decrypt(a.un, deviceMasterKey)); Keyboard.press(KEY_TAB); Keyboard.releaseAll();
          delay(150); Keyboard.print(decrypt(a.pw, deviceMasterKey)); Keyboard.press(KEY_RETURN); Keyboard.releaseAll();
          feedback(100, 0x00FF00);
        }
        if (ev == 9) { currentMode = MODE_CONFIG; feedback(200, 0xFFAA00); }
      }
      break;

    case MODE_FIDO_REQ:
      // FIDO 請求時藍燈閃爍
      statusLED.setPixelColor(0, (millis() % 500 < 250) ? 0x0000FF : 0); statusLED.show();
      u8g2.setFont(u8g2_font_unifont_t_chinese1);
      u8g2.drawUTF8(15, 25, "FIDO 安全驗證");
      u8g2.drawUTF8(5, 48, "> 按下按鍵確認 Presence <");
      if (ev > 0) { 
        fido.confirm_user_presence(); // 物理確認，回傳 Presence 封包
        currentMode = MODE_TOTP;
        feedback(100, 0x00FF00);
      }
      break;

    case MODE_CONFIG:
      static bool apOn = false;
      if (!apOn) { WiFi.softAP("SKey-Admin", "12345678"); setupWebServer(); apOn = true; }
      server.handleClient();
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(0, 8, "WiFi Admin: SKey-Admin");
      drawQR("WIFI:S:SKey-Admin;T:WPA;P:12345678;;");
      if (ev == 9) { WiFi.softAPdisconnect(true); apOn = false; currentMode = MODE_TOTP; feedback(100); }
      break;
  }

  u8g2.sendBuffer();
  delay(10);
}
```

---

## 2. Prototype 2 — `Skey2.0`（2026-02-03 ~ 2026-02-05）

### `Skey2.0/platformio.ini`

```ini
[env:esp32-s3-devkitc-1]
platform = espressif32
board = esp32-s3-devkitc-1
framework = arduino

; --- 記憶體與 Flash 設定 (針對 N16R8 OPI) ---
board_build.arduino.memory_type = qio_opi 
board_build.flash_mode = qio
board_build.psram_type = opi
board_upload.flash_size = 16MB
board_upload.maximum_size = 16777216
board_build.partitions = default_16MB.csv

; --- 關鍵：USB 模式設定 ---
build_flags = 
    -D ARDUINO_USB_MODE=0           ; 0 = TinyUSB 模式
    -D ARDUINO_USB_CDC_ON_BOOT=1    ; 1 = 開機自動連接 Serial (序列埠)
    -D ARDUINO_USB_HID_ON_BOOT=1    ; 1 = 開機自動掛載 HID (鍵盤/滑鼠)
    -D ARDUINO_USB_MSC_ON_BOOT=0    ; 關閉隨身碟模式
    -D ARDUINO_USB_DFU_ON_BOOT=1    ; 允許 DFU
    -D CORE_DEBUG_LEVEL=1           ; 設定為 1 (Error) 或 0 (None) 減少干擾訊息

; --- 函式庫相依 ---
lib_deps =
    bblanchon/ArduinoJson @ ^7.0.0
    adafruit/Adafruit SSD1306 @ ^2.5.7
    adafruit/Adafruit GFX Library @ ^1.11.5
    adafruit/RTClib @ ^2.1.1
    olikraus/U8g2 @ ^2.35.19
    ; 這裡不需要 Adafruit TinyUSB，因為我們用 Espressif 內建的

monitor_speed = 115200

; --- 解決連結錯誤的關鍵 ---
lib_archive = no
```

### `Skey2.0/include/pin_config.h`

```cpp
#ifndef PIN_CONFIG_H
#define PIN_CONFIG_H

#include <Arduino.h>

// --- I2C 裝置 (OLED + RTC) ---
#define PIN_I2C_SDA      9
#define PIN_I2C_SCL      10
#define SCREEN_WIDTH     128
#define SCREEN_HEIGHT    64
#define OLED_RESET       -1  // 如果你的 OLED 沒有 Reset 腳，設為 -1

// --- 按鍵輸入 (K1-K4) ---
// 你的硬體規劃：15-18 K1-K4
#define PIN_KEY1         15  // 上 / 左 / 功能A
#define PIN_KEY2         16  // 下 / 右 / 功能B
#define PIN_KEY3         17  // 確認 / Enter
#define PIN_KEY4         18  // 取消 / Back / Delete

// --- 觸覺回饋 ---
// 你的硬體規劃：4 motor
#define PIN_MOTOR        4
#define HAPTIC_SHORT     50  // 震動毫秒數 (短)
#define HAPTIC_LONG      150 // 震動毫秒數 (長)

#endif
```

### `Skey2.0/src/main.cpp`

```cpp
#include <Arduino.h>
#include <Wire.h>
#include <RTClib.h>
#include <U8g2lib.h>
#include "USB.h"
#include "USBHIDKeyboard.h"
#include "pin_config.h"

// --- 物件實體化 ---
// 針對 HW-937AB (SH1106) 的全快取硬體 I2C 宣告
// 如果燒錄後螢幕沒亮，請把下面這行 SH1106 改成 SSD1306 試試看
U8G2_SH1106_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, /* reset=*/ U8X8_PIN_NONE);

RTC_DS3231 rtc;
USBHIDKeyboard Keyboard;

// 記錄上一次的按鍵狀態
bool lastStateK1 = HIGH;

// 震動馬達函式
void triggerHaptic(int duration) {
    digitalWrite(PIN_MOTOR, HIGH);
    delay(duration);
    digitalWrite(PIN_MOTOR, LOW);
}

void setup() {
    // 1. 硬體腳位設定
    pinMode(PIN_MOTOR, OUTPUT);
    digitalWrite(PIN_MOTOR, LOW);
    
    pinMode(PIN_KEY1, INPUT_PULLUP);
    pinMode(PIN_KEY2, INPUT_PULLUP);
    pinMode(PIN_KEY3, INPUT_PULLUP);
    pinMode(PIN_KEY4, INPUT_PULLUP);

    // 2. 初始化 I2C 與 OLED
    // 使用 pin_config.h 定義的腳位
    Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL); 

    if(!u8g2.begin()) { 
        // 失敗震動提示
        for(int i=0; i<3; i++) { triggerHaptic(100); delay(100); }
    } else {
        u8g2.clearBuffer();
        u8g2.setFont(u8g2_font_6x10_tf); // 設定一個基礎字體
        u8g2.drawStr(0, 10, "Init I2C OK...");
        u8g2.sendBuffer(); // U8g2 必須用 sendBuffer 才會顯示
    }

    // 3. 啟動 Serial
    Serial.begin(115200);

    // 4. 啟動 RTC
    if (!rtc.begin()) {
        u8g2.drawStr(0, 22, "RTC Failed!");
    } else {
        u8g2.drawStr(0, 22, "RTC OK...");
    }
    u8g2.sendBuffer();

    // 5. 啟動 USB
    u8g2.drawStr(0, 34, "Starting USB...");
    u8g2.sendBuffer();

    USB.begin(); 
    Keyboard.begin();
    
    u8g2.drawStr(0, 46, "USB Started.");
    u8g2.sendBuffer();

    triggerHaptic(HAPTIC_LONG);
    delay(1000); 
}

void loop() {
    u8g2.clearBuffer();          // 清除內部暫存器
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(0, 10, "--- STATUS ---");

    // 讀取目前按鍵狀態
    bool currentStateK1 = digitalRead(PIN_KEY1);

    // --- 鍵盤觸發邏輯 ---
    if (lastStateK1 == HIGH && currentStateK1 == LOW) {
        triggerHaptic(HAPTIC_SHORT); 
        Keyboard.press('a'); 
        delay(10); 
        Keyboard.releaseAll();
        Serial.println("K1 Pressed");
    }
    lastStateK1 = currentStateK1;

    // --- 螢幕顯示資訊 ---
    if (currentStateK1 == LOW) {
        u8g2.drawStr(0, 30, "KEY: [ Pressed ]");
    } else {
        u8g2.drawStr(0, 30, "KEY: [ Idle ]");
    }

    // 顯示其他按鍵狀態
    char buf[20];
    sprintf(buf, "%d %d %d", digitalRead(PIN_KEY2), digitalRead(PIN_KEY3), digitalRead(PIN_KEY4));
    u8g2.drawStr(0, 50, buf);

    u8g2.sendBuffer(); // 把畫好的東西一次推送到螢幕上
    delay(20); 
}
```
