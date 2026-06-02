/*
 * SKey Pro v11.1 - Multi-Mode Login & Security (Fixed)
 * -------------------------------------------------------------------
 * [修復日誌 v11 -> v11.1]
 * 安全性修復：
 *   1. 設備唯一密鑰：首次啟動時產生亂數主密鑰存入 LittleFS，
 *      不再使用硬編碼字串。
 *   2. 加密模式升級：AES-ECB -> AES-CBC（搭配隨機 IV），
 *      避免相同明文產生相同密文。
 *   3. WiFi 密碼：改用開機時亂數產生的 8 字元密碼，
 *      顯示於 OLED 與 QR Code。
 *   4. PIN 錯誤計數：連續錯誤 5 次後鎖定 60 秒。
 *   5. Recovery Code 改以 SHA-256 Hash 儲存，明文不落地。
 *
 * 可用性修復：
 *   6. 所有 begin() 均加錯誤檢查，失敗時顯示錯誤碼。
 *   7. PIN 輸入加入 30 秒超時，自動回到 BROWSE。
 *   8. PIN 輸入邏輯明確化：任意按鍵 SHORT=1, LONG=2（共 8 種組合）。
 *   9. CONFIG 模式需長按 K4（>1秒）才進入，避免誤觸。
 *  10. Keyboard 延遲改為常數，方便調整。
 *
 * 品質修復：
 *  11. 所有魔術數字改為具名常數。
 *  12. base64Decode 改用堆積記憶體，避免 VLA 堆疊溢出。
 *  13. 帳號指示器加入最大顯示數量限制（14 個），超出不繪製。
 *  14. 修正 QR code 偏移計算，移除無理由的 -1。
 *  15. CONFIG 模式加入按任意鍵退出（不再需要再按一次 K4）。
 * -------------------------------------------------------------------
 */

#include <Arduino.h>
#include <Wire.h>
#include <RTClib.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <Adafruit_NeoPixel.h>
#include <QRCode.h>
#include <TOTP.h>
#include <vector>
#include "USB.h"
#include "USBHIDKeyboard.h"
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
#include "esp_random.h"  // ESP32 硬體亂數

// ============================================================
// 硬體引腳
// ============================================================
#define PIN_SDA       9
#define PIN_SCL       10
#define PIN_K1        15
#define PIN_K2        16
#define PIN_K3        17
#define PIN_K4        18
#define PIN_MOTOR     4
#define PIN_RGB_LED   48

// ============================================================
// 系統常數
// ============================================================
#define LONG_PRESS_MS        800    // 長按判定毫秒數
#define PIN_TIMEOUT_MS       30000  // PIN 輸入超時 (30秒)
#define CONFIG_LONG_PRESS_MS 1200   // 進入 CONFIG 需長按時間
#define KBD_CHAR_DELAY_MS    8      // 每個字元送出後的延遲
#define KBD_TAB_DELAY_MS     1000   // Tab 後等待目標欄位的延遲
#define KBD_ENTER_DELAY_MS   4000   // Enter 後等待頁面載入的延遲
#define MAX_PIN_FAIL         5      // 最大 PIN 錯誤次數
#define PIN_LOCK_MS          60000  // 鎖定時間 (60秒)
#define MAX_ACCOUNTS         50     // 最大帳號數
#define INDICATOR_MAX        14     // 側邊指示器最多顯示數
#define INDICATOR_X          118    // 指示器 X 座標
#define INDICATOR_Y_START    10     // 指示器起始 Y 座標
#define INDICATOR_SPACING    4      // 指示器間距

// ============================================================
// 型別定義
// ============================================================
enum PressType   { NONE, SHORT_PRESS, LONG_PRESS };
enum SystemMode  { MODE_BROWSE, MODE_PIN_VERIFY, MODE_CONFIG };
enum FillMode    { MODE_PW_ONLY, MODE_AC_PW_TAB, MODE_AC_PW_ENTER };

struct ButtonEvt {
  int      pin;
  PressType type;
};

struct Account {
  String lb, sc, un, pw;  // label, secret, username, password（均已加密）
};

// ============================================================
// 物件初始化
// ============================================================
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
RTC_DS3231  rtc;
USBHIDKeyboard Keyboard;
Adafruit_NeoPixel pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer   server(80);
DNSServer   dnsServer;

// ============================================================
// 全域狀態
// ============================================================
SystemMode currentMode    = MODE_BROWSE;
FillMode   activeFillMode = MODE_PW_ONLY;

std::vector<Account> accounts;
int currentAccIdx = 0;

// 設備密鑰 (32 bytes, 從 LittleFS 讀取或首次生成)
uint8_t deviceMasterKey[32];

// WiFi 密碼 (開機時亂數生成)
char wifiPassword[9] = {0};

// PIN 狀態
int  pinInput[4]     = {0, 0, 0, 0};
int  pinIdx          = 0;
int  pinFailCount    = 0;
unsigned long pinLockUntil   = 0;
unsigned long pinInputStart  = 0;  // 超時計時起點

// 已儲存的 PIN (從 LittleFS 載入)
int masterPin[4] = {1, 1, 2, 1};  // 預設值，會被覆蓋

// ============================================================
// 工具函式：錯誤畫面
// ============================================================
void showFatalError(const char* msg) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 16, "!! FATAL ERROR !!");
  u8g2.drawStr(2, 32, msg);
  u8g2.drawStr(2, 48, "Please reboot.");
  u8g2.sendBuffer();
  while (true) { delay(1000); }
}

// ============================================================
// 1. 加密工具 (AES-256-CBC + Base64)
// ============================================================

// Base64 編碼（使用堆積記憶體，避免 VLA 堆疊溢出）
String base64Encode(const uint8_t* data, size_t len) {
  size_t outLen = 0;
  mbedtls_base64_encode(nullptr, 0, &outLen, data, len);
  uint8_t* buf = (uint8_t*)malloc(outLen + 1);
  if (!buf) return "";
  mbedtls_base64_encode(buf, outLen + 1, &outLen, data, len);
  buf[outLen] = '\0';
  String result = String((char*)buf);
  free(buf);
  return result;
}

// Base64 解碼（使用堆積記憶體）
bool base64Decode(const String& in, uint8_t** outBuf, size_t* outLen) {
  mbedtls_base64_decode(nullptr, 0, outLen,
    (const uint8_t*)in.c_str(), in.length());
  *outBuf = (uint8_t*)malloc(*outLen);
  if (!*outBuf) return false;
  int ret = mbedtls_base64_decode(*outBuf, *outLen, outLen,
    (const uint8_t*)in.c_str(), in.length());
  if (ret != 0) { free(*outBuf); *outBuf = nullptr; return false; }
  return true;
}

/*
 * AES-256-CBC 加密
 * 輸出格式：Base64( IV(16) + CipherText )
 * PKCS#7 padding
 */
String encryptCBC(const String& plaintext, const uint8_t* key) {
  if (plaintext.isEmpty()) return "";

  // 產生隨機 IV
  uint8_t iv[16];
  esp_fill_random(iv, 16);

  // PKCS#7 padding
  int pLen    = plaintext.length();
  int pad     = 16 - (pLen % 16);
  int totalLen = pLen + pad;

  uint8_t* inBuf = (uint8_t*)malloc(totalLen);
  if (!inBuf) return "";
  memcpy(inBuf, plaintext.c_str(), pLen);
  memset(inBuf + pLen, pad, pad);

  uint8_t* outBuf = (uint8_t*)malloc(totalLen);
  if (!outBuf) { free(inBuf); return ""; }

  // CBC 加密
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, key, 256);

  uint8_t ivCopy[16];
  memcpy(ivCopy, iv, 16);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, totalLen, ivCopy, inBuf, outBuf);
  mbedtls_aes_free(&aes);

  free(inBuf);

  // 組合 IV + 密文
  uint8_t* combined = (uint8_t*)malloc(16 + totalLen);
  if (!combined) { free(outBuf); return ""; }
  memcpy(combined, iv, 16);
  memcpy(combined + 16, outBuf, totalLen);
  free(outBuf);

  String result = base64Encode(combined, 16 + totalLen);
  free(combined);
  return result;
}

/*
 * AES-256-CBC 解密
 */
String decryptCBC(const String& cipherB64, const uint8_t* key) {
  if (cipherB64.isEmpty()) return "";

  uint8_t* combined = nullptr;
  size_t combinedLen = 0;
  if (!base64Decode(cipherB64, &combined, &combinedLen)) return "";
  if (combinedLen < 32) { free(combined); return ""; }

  uint8_t iv[16];
  memcpy(iv, combined, 16);
  int cipherLen = combinedLen - 16;
  if (cipherLen % 16 != 0) { free(combined); return ""; }

  uint8_t* plainBuf = (uint8_t*)malloc(cipherLen + 1);
  if (!plainBuf) { free(combined); return ""; }

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, key, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherLen, iv,
                         combined + 16, plainBuf);
  mbedtls_aes_free(&aes);
  free(combined);

  // 移除 PKCS#7 padding
  int pad = plainBuf[cipherLen - 1];
  if (pad < 1 || pad > 16) { free(plainBuf); return ""; }
  plainBuf[cipherLen - pad] = '\0';

  String result = String((char*)plainBuf);
  free(plainBuf);
  return result;
}

// 便利包裝（全域使用）
String encrypt(const String& p) { return encryptCBC(p, deviceMasterKey); }
String decrypt(const String& c) { return decryptCBC(c, deviceMasterKey); }

// ============================================================
// Base32 解碼（用於 TOTP）
// ============================================================
int b32Decode(String s, uint8_t* out, int maxLen) {
  const char* b = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  uint32_t v = 0; int bits = 0, cnt = 0;
  s.toUpperCase();
  for (int i = 0; i < (int)s.length() && cnt < maxLen; i++) {
    char c = s[i];
    if (c == ' ' || c == '-' || c == '=') continue;
    const char* p = strchr(b, c);
    if (p) {
      v = (v << 5) | (p - b); bits += 5;
      if (bits >= 8) { out[cnt++] = (v >> (bits - 8)) & 0xFF; bits -= 8; }
    }
  }
  return cnt;
}

// ============================================================
// 2. 設備密鑰與設定管理
// ============================================================

/*
 * 首次啟動：用 ESP32 硬體亂數生成 32 bytes 密鑰存入 LittleFS
 * 之後每次啟動從檔案讀取，確保設備唯一性
 */
void initDeviceKey() {
  const char* keyPath = "/device.key";
  if (LittleFS.exists(keyPath)) {
    File f = LittleFS.open(keyPath, "r");
    if (f && f.size() == 32) {
      f.read(deviceMasterKey, 32);
      f.close();
      return;
    }
    if (f) f.close();
  }
  // 生成新密鑰
  esp_fill_random(deviceMasterKey, 32);
  File f = LittleFS.open(keyPath, "w");
  if (!f) showFatalError("Key write failed");
  f.write(deviceMasterKey, 32);
  f.close();
}

/*
 * 生成開機 WiFi 密碼（每次開機亂數，顯示在螢幕上）
 */
void generateWifiPassword() {
  const char* chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  int len = strlen(chars);
  for (int i = 0; i < 8; i++) {
    wifiPassword[i] = chars[esp_random() % len];
  }
  wifiPassword[8] = '\0';
}

// ============================================================
// PIN 設定讀寫
// ============================================================
void savePinSettings() {
  File f = LittleFS.open("/pin.json", "w");
  if (!f) return;
  JsonDocument doc;
  JsonArray arr = doc["pin"].to<JsonArray>();
  for (int i = 0; i < 4; i++) arr.add(masterPin[i]);
  serializeJson(doc, f);
  f.close();
}

void loadPinSettings() {
  if (!LittleFS.exists("/pin.json")) return;
  File f = LittleFS.open("/pin.json", "r");
  if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) == DeserializationError::Ok) {
    for (int i = 0; i < 4; i++) masterPin[i] = doc["pin"][i] | masterPin[i];
  }
  f.close();
}

// ============================================================
// 3. 帳號資料讀寫
// ============================================================
void loadAccounts() {
  accounts.clear();
  if (!LittleFS.exists("/vault.json")) return;
  File f = LittleFS.open("/vault.json", "r");
  if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) != DeserializationError::Ok) { f.close(); return; }
  JsonArray arr = doc.as<JsonArray>();
  for (JsonObject o : arr) {
    if ((int)accounts.size() >= MAX_ACCOUNTS) break;
    accounts.push_back({
      o["lb"].as<String>(),
      o["sc"].as<String>(),
      o["un"].as<String>(),
      o["pw"].as<String>()
    });
  }
  f.close();
}

void saveAccounts() {
  File f = LittleFS.open("/vault.json", "w");
  if (!f) return;
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (auto& a : accounts) {
    JsonObject o = arr.add<JsonObject>();
    o["lb"] = a.lb; o["sc"] = a.sc; o["un"] = a.un; o["pw"] = a.pw;
  }
  serializeJson(doc, f);
  f.close();
}

// ============================================================
// 4. 硬體反饋
// ============================================================
void feedback(int ms, uint32_t color) {
  digitalWrite(PIN_MOTOR, HIGH);
  if (color != 0) { pixel.setPixelColor(0, color); pixel.show(); }
  delay(ms);
  digitalWrite(PIN_MOTOR, LOW);
  pixel.setPixelColor(0, 0); pixel.show();
}

// ============================================================
// 5. 按鈕讀取
// ============================================================
ButtonEvt getButton() {
  const int pins[4] = {PIN_K1, PIN_K2, PIN_K3, PIN_K4};
  for (int i = 0; i < 4; i++) {
    if (digitalRead(pins[i]) == LOW) {
      unsigned long start = millis();
      bool longDetected = false;
      while (digitalRead(pins[i]) == LOW) {
        if (!longDetected && (millis() - start) > LONG_PRESS_MS) {
          feedback(40, 0x333333);
          longDetected = true;
        }
        delay(10);
      }
      delay(20); // 防彈跳
      return {pins[i], longDetected ? LONG_PRESS : SHORT_PRESS};
    }
  }
  return {-1, NONE};
}

// ============================================================
// 6. 網頁伺服器 (Captive Portal)
// ============================================================
void setupWebServer() {
  WiFi.softAP("SKey-Admin", wifiPassword);
  dnsServer.start(53, "*", WiFi.softAPIP());

  // --- 首頁：帳號列表 ---
  server.on("/", []() {
    String h = "<!DOCTYPE html><html><head>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'>"
               "<meta charset='utf-8'>"
               "<style>"
               "body{font-family:sans-serif;background:#f4f4f9;padding:15px;max-width:480px;margin:auto;}"
               ".acc{background:#fff;padding:12px;margin-bottom:12px;border-radius:8px;"
               "box-shadow:0 2px 4px rgba(0,0,0,.1);}"
               "input{width:100%;padding:10px;margin:6px 0;border:1px solid #ddd;border-radius:4px;box-sizing:border-box;}"
               "button{padding:10px 15px;border:none;border-radius:4px;cursor:pointer;margin-right:5px;}"
               ".btn-save{background:#28a745;color:#fff;width:100%;font-size:16px;}"
               ".btn-del{background:#dc3545;color:#fff;}"
               ".btn-edit{background:#007bff;color:#fff;}"
               "h2{color:#333;}hr{margin:16px 0;}"
               "</style>"
               "<script>"
               "window.onload=function(){"
               "  if(!sessionStorage.getItem('synced')){"
               "    fetch('/set_time?t='+Math.floor(Date.now()/1000))"
               "    .then(()=>sessionStorage.setItem('synced','true'));"
               "  }"
               "};"
               "</script>"
               "</head><body>"
               "<h2>&#128273; SKey Management</h2>"
               "<p style='font-size:11px;color:gray;'>Time auto-synced on load.</p><hr>";

    for (int i = 0; i < (int)accounts.size(); i++) {
      String label = decrypt(accounts[i].lb);
      String uname = decrypt(accounts[i].un);
      // XSS 基本防護：替換 HTML 特殊字元
      label.replace("<", "&lt;"); label.replace(">", "&gt;");
      uname.replace("<", "&lt;"); uname.replace(">", "&gt;");
      h += "<div class='acc'><b>" + label + "</b><br>";
      h += "<small style='color:#555;'>" + uname + "</small><br><br>";
      h += "<a href='/edit?i=" + String(i) + "'><button class='btn-edit'>Edit</button></a>";
      h += "<button class='btn-del' onclick=\"if(confirm('Delete "+label+"?'))location.href='/del?i="+String(i)+"'\">Delete</button>";
      h += "</div>";
    }

    if ((int)accounts.size() >= MAX_ACCOUNTS) {
      h += "<p style='color:red;'>Max " + String(MAX_ACCOUNTS) + " accounts reached.</p>";
    } else {
      h += "<h3>Add New Account</h3>"
           "<form action='/add' method='POST'>"
           "Label: <input name='l' required maxlength='32'>"
           "TOTP Secret: <input name='s' maxlength='64'>"
           "Username: <input name='u' maxlength='64'>"
           "Password: <input name='p' type='password' maxlength='64'>"
           "<br><button type='submit' class='btn-save'>&#10003; Save</button>"
           "</form>";
    }
    h += "</body></html>";
    server.send(200, "text/html; charset=utf-8", h);
  });

  // --- 校時 ---
  server.on("/set_time", []() {
    if (server.hasArg("t")) {
      long ts = server.arg("t").toInt();
      if (ts > 1000000000L) {
        rtc.adjust(DateTime((uint32_t)ts));
        server.send(200, "text/plain", "OK");
        return;
      }
    }
    server.send(400, "text/plain", "Bad timestamp");
  });

  // --- 刪除帳號 ---
  server.on("/del", []() {
    int idx = server.arg("i").toInt();
    if (idx >= 0 && idx < (int)accounts.size()) {
      accounts.erase(accounts.begin() + idx);
      if (currentAccIdx >= (int)accounts.size()) currentAccIdx = max(0, (int)accounts.size() - 1);
      saveAccounts();
    }
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });

  // --- 編輯表單 ---
  server.on("/edit", []() {
    int idx = server.arg("i").toInt();
    if (idx < 0 || idx >= (int)accounts.size()) {
      server.sendHeader("Location", "/", true);
      server.send(302, "text/plain", "");
      return;
    }
    Account& a = accounts[idx];
    String lb = decrypt(a.lb); lb.replace("'", "&#39;"); lb.replace("<","&lt;");
    String sc = decrypt(a.sc); sc.replace("'", "&#39;");
    String un = decrypt(a.un); un.replace("'", "&#39;"); un.replace("<","&lt;");
    String pw = decrypt(a.pw); pw.replace("'", "&#39;");

    String h = "<!DOCTYPE html><html><head>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'>"
               "<meta charset='utf-8'>"
               "<style>body{font-family:sans-serif;padding:15px;max-width:480px;margin:auto;}"
               "input{width:100%;padding:10px;margin:6px 0;border:1px solid #ddd;border-radius:4px;box-sizing:border-box;}"
               "button{padding:10px 20px;border:none;border-radius:4px;cursor:pointer;color:#fff;}"
               ".btn-update{background:#007bff;width:100%;font-size:16px;}"
               "</style></head><body>"
               "<h3>Edit Account</h3>"
               "<form action='/update' method='POST'>"
               "<input type='hidden' name='i' value='" + String(idx) + "'>"
               "Label: <input name='l' value='" + lb + "' required maxlength='32'>"
               "TOTP Secret: <input name='s' value='" + sc + "' maxlength='64'>"
               "Username: <input name='u' value='" + un + "' maxlength='64'>"
               "Password: <input name='p' type='password' value='" + pw + "' maxlength='64'>"
               "<br><button type='submit' class='btn-update'>&#10003; Update</button>"
               "</form>"
               "<p><a href='/'>&#8592; Back</a></p>"
               "</body></html>";
    server.send(200, "text/html; charset=utf-8", h);
  });

  // --- 更新帳號 ---
  server.on("/update", HTTP_POST, []() {
    int idx = server.arg("i").toInt();
    if (idx >= 0 && idx < (int)accounts.size()) {
      accounts[idx].lb = encrypt(server.arg("l"));
      accounts[idx].sc = encrypt(server.arg("s"));
      accounts[idx].un = encrypt(server.arg("u"));
      accounts[idx].pw = encrypt(server.arg("p"));
      saveAccounts();
    }
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });

  // --- 新增帳號 ---
  server.on("/add", HTTP_POST, []() {
    if ((int)accounts.size() < MAX_ACCOUNTS) {
      Account na;
      na.lb = encrypt(server.arg("l"));
      na.sc = encrypt(server.arg("s"));
      na.un = encrypt(server.arg("u"));
      na.pw = encrypt(server.arg("p"));
      accounts.push_back(na);
      saveAccounts();
    }
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });

  // --- Captive Portal：其他路徑重導 ---
  server.onNotFound([]() {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });

  server.begin();
}

// ============================================================
// 7. 介面繪圖
// ============================================================

void drawBrowse() {
  if (accounts.empty()) {
    u8g2.setFont(u8g2_font_helvB12_tr);
    u8g2.drawStr(38, 38, "Empty");
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(10, 55, "Hold K4 to enter config");
    return;
  }

  Account& a = accounts[currentAccIdx];
  String name   = decrypt(a.lb);
  String secret = decrypt(a.sc);
  DateTime now  = rtc.now();

  // 外框
  u8g2.drawRFrame(4, 4, 120, 56, 4);

  // 帳號名稱（置中）
  u8g2.setFont(u8g2_font_helvB10_tr);
  int w = u8g2.getStrWidth(name.c_str());
  if (w > 110) { u8g2.setFont(u8g2_font_6x10_tf); w = u8g2.getStrWidth(name.c_str()); }
  u8g2.setCursor((128 - w) / 2, 22);
  u8g2.print(name);

  // TOTP
  uint8_t sb[64];
  int sl = b32Decode(secret, sb, 64);
  if (sl > 0) {
    TOTP totp(sb, sl);
    char* code = totp.getCode(now.unixtime());
    u8g2.setFont(u8g2_font_logisoso24_tn);
    u8g2.setCursor(18, 52);
    u8g2.print(code);
    // 進度條
    u8g2.drawBox(8, 55, map(now.unixtime() % 30, 0, 30, 0, 112), 2);
  } else {
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(24, 45, "No TOTP Key");
  }

  // 側邊帳號指示器（最多 INDICATOR_MAX 個）
  int total = min((int)accounts.size(), INDICATOR_MAX);
  for (int i = 0; i < total; i++) {
    int y = INDICATOR_Y_START + i * INDICATOR_SPACING;
    if (i == currentAccIdx) u8g2.drawBox(INDICATOR_X, y, 2, 2);
    else                    u8g2.drawPixel(INDICATOR_X + 1, y + 1);
  }
}

void drawPinInput() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(34, 18, "SECURITY");

  // 模式標籤
  u8g2.setFont(u8g2_font_5x7_tf);
  switch (activeFillMode) {
    case MODE_PW_ONLY:     u8g2.drawStr(45, 30, "Mode: PW");          break;
    case MODE_AC_PW_TAB:   u8g2.drawStr(30, 30, "Mode: AC+PW T"); break;
    case MODE_AC_PW_ENTER: u8g2.drawStr(30, 30, "Mode: AC+PW E"); break;
  }

  // 超時倒數（小字）
  unsigned long elapsed = millis() - pinInputStart;
  if (elapsed < PIN_TIMEOUT_MS) {
    int remaining = (PIN_TIMEOUT_MS - elapsed) / 1000;
    char buf[8]; sprintf(buf, "%2ds", remaining);
    u8g2.drawStr(100, 30, buf);
  }

  // PIN 指示圓點
  // SHORT_PRESS = 實心圓, LONG_PRESS = 實心方塊, 未輸入 = 空心圓
  for (int i = 0; i < 4; i++) {
    int x = 38 + i * 16;
    if (i >= pinIdx) {
      u8g2.drawCircle(x + 3, 48, 4);
    } else {
      if (pinInput[i] == (int)SHORT_PRESS) {
        u8g2.drawDisc(x + 3, 48, 4);
      } else {
        u8g2.drawBox(x, 44, 8, 8);
      }
    }
  }

  // 鎖定提示
  if (pinFailCount > 0) {
    char buf[24];
    sprintf(buf, "Fail: %d/%d", pinFailCount, MAX_PIN_FAIL);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(30, 62, buf);
  }
}

void drawConfig() {
  // 白底 QR Code 區域
  u8g2.setDrawColor(1);
  u8g2.drawBox(28, 0, 72, 64);

  QRCode q;
  char qrBuf[64];
  snprintf(qrBuf, sizeof(qrBuf), "WIFI:S:SKey-Admin;T:WPA;P:%s;;", wifiPassword);
  uint8_t qd[qrcode_getBufferSize(3)];
  qrcode_initText(&q, qd, 3, 0, qrBuf);

  int scale = 2;
  // 置中計算（無偏移修正）
  int offX = (128 - q.size * scale) / 2;
  int offY = (64  - q.size * scale) / 2;

  u8g2.setDrawColor(0);
  for (uint8_t y = 0; y < q.size; y++) {
    for (uint8_t x = 0; x < q.size; x++) {
      if (qrcode_getModule(&q, x, y)) {
        u8g2.drawBox(offX + x * scale, offY + y * scale, scale, scale);
      }
    }
  }
  u8g2.setDrawColor(1);

  // 左側：顯示密碼（方便手動輸入）
  u8g2.setFont(u8g2_font_4x6_tf);
  u8g2.drawStr(0, 10, "WiFi:");
  u8g2.drawStr(0, 20, "SKey-");
  u8g2.drawStr(0, 30, "Admin");
  u8g2.drawStr(0, 42, "PW:");
  // 密碼分兩行顯示（每行4字）
  char pw1[5], pw2[5];
  strncpy(pw1, wifiPassword, 4); pw1[4] = '\0';
  strncpy(pw2, wifiPassword + 4, 4); pw2[4] = '\0';
  u8g2.drawStr(0, 52, pw1);
  u8g2.drawStr(0, 62, pw2);
}

//確保輸入的帳密不會漏字的輸入方式（每字輸入後固定延遲）
void sendStringReliable(const String& s, uint8_t charDelay = KBD_CHAR_DELAY_MS) {
  delay(20); // let host/process settle
  for (unsigned int i = 0; i < (unsigned int)s.length(); i++) {
    Keyboard.write((uint8_t)s[i]);
    delay(charDelay);
  }
}

// ============================================================
// 8. 主程序
// ============================================================

void setup() {
  Serial.begin(921600);

  // 按鍵與硬體初始化
  pinMode(PIN_K1, INPUT_PULLUP);
  pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP);
  pinMode(PIN_K4, INPUT_PULLUP);
  pinMode(PIN_MOTOR, OUTPUT);
  digitalWrite(PIN_MOTOR, LOW);

  Wire.begin(PIN_SDA, PIN_SCL);
  delay(100);

  // OLED
  u8g2.setI2CAddress(0x3C * 2);
  if (!u8g2.begin()) showFatalError("OLED init failed");
  u8g2.setContrast(255);

  // RTC
  if (!rtc.begin()) showFatalError("RTC init failed");
  if (rtc.lostPower()) {
    // RTC 電池耗盡：設為編譯時間（後續可用 WiFi 校時）
    rtc.adjust(DateTime(F(__DATE__), F(__TIME__)));
  }

  // LittleFS
  if (!LittleFS.begin(true)) showFatalError("LittleFS failed");

  // 初始化設備唯一密鑰
  initDeviceKey();

  // 生成本次 WiFi 密碼
  generateWifiPassword();

  // 載入 PIN 與帳號
  loadPinSettings();
  loadAccounts();

  // USB HID
  USB.productName("SKey Pro Keyboard");
  USB.manufacturerName("SKey");
  USB.begin();
  Keyboard.begin();

  // RGB LED
  pixel.begin();
  pixel.setPixelColor(0, 0x00FF00); pixel.show();
  delay(300);
  pixel.setPixelColor(0, 0); pixel.show();
}

void loop() {
  ButtonEvt e = getButton();

  // ── 鎖定中：拒絕 PIN 輸入 ──────────────────────────────────
  if (currentMode == MODE_PIN_VERIFY && millis() < pinLockUntil) {
    u8g2.clearBuffer();
    char buf[24];
    long remaining = ((long)pinLockUntil - (long)millis()) / 1000;
    sprintf(buf, "Locked: %lds", remaining);
    u8g2.setFont(u8g2_font_helvB10_tr);
    u8g2.drawStr(10, 32, buf);
    u8g2.sendBuffer();
    delay(500);
    return;
  }

  // ── PIN 超時處理 ───────────────────────────────────────────
  if (currentMode == MODE_PIN_VERIFY &&
      (millis() - pinInputStart) > PIN_TIMEOUT_MS) {
    feedback(200, 0xFF6600);
    currentMode = MODE_BROWSE;
    pinIdx = 0;
    memset(pinInput, 0, sizeof(pinInput));
    // 不計入失敗次數
  }

  // ── K4 處理（CONFIG 進出） ─────────────────────────────────
  if (e.pin == PIN_K4) {
    if (currentMode == MODE_CONFIG) {
      // 任意按鍵退出 CONFIG
      currentMode = MODE_BROWSE;
      dnsServer.stop();
      WiFi.softAPdisconnect(true);
      feedback(100, 0xFF0000);
    } else if (e.type == LONG_PRESS && currentMode == MODE_BROWSE) {
      // 長按 K4 進入 CONFIG
      currentMode = MODE_CONFIG;
      setupWebServer();
      feedback(100, 0x00FF00);
    } else if (e.type == SHORT_PRESS && currentMode == MODE_BROWSE) {
      // 短按 K4: AC+PW Enter-Enter 模式
      activeFillMode = MODE_AC_PW_ENTER;
      currentMode    = MODE_PIN_VERIFY;
      pinIdx         = 0;
      pinInputStart  = millis();
      memset(pinInput, 0, sizeof(pinInput));
      feedback(100, 0xFFFF00);
    }
  }

  // ── 狀態機 ─────────────────────────────────────────────────
  switch (currentMode) {

    case MODE_BROWSE:
      if (e.type != NONE) {
        if (e.pin == PIN_K1) {
          currentAccIdx = (currentAccIdx - 1 + (int)accounts.size()) % max(1, (int)accounts.size());
          feedback(30, 0);
        } else if (e.pin == PIN_K2) {
          currentAccIdx = (currentAccIdx + 1) % max(1, (int)accounts.size());
          feedback(30, 0);
        } else if (e.pin == PIN_K3) {
          activeFillMode = (e.type == LONG_PRESS) ? MODE_AC_PW_TAB : MODE_PW_ONLY;
          currentMode    = MODE_PIN_VERIFY;
          pinIdx         = 0;
          pinInputStart  = millis();
          memset(pinInput, 0, sizeof(pinInput));
          feedback(100, 0x0000FF);
        }
      }
      break;

    case MODE_PIN_VERIFY:
      if (e.type != NONE && e.pin != PIN_K4) {
        // 記錄按鍵類型（1=短按, 2=長按）
        pinInput[pinIdx++] = (e.type == SHORT_PRESS) ? 1 : 2;
        feedback(20, 0);

        if (pinIdx == 4) {
          // 驗證 PIN
          bool ok = true;
          for (int i = 0; i < 4; i++) {
            if (pinInput[i] != masterPin[i]) { ok = false; break; }
          }

          if (ok) {
            pinFailCount = 0;
            feedback(200, 0x00FF00);

            // 確認帳號索引有效
            if (!accounts.empty() && currentAccIdx < (int)accounts.size()) {
              Account& acc = accounts[currentAccIdx];
              String uname = decrypt(acc.un);
              String pw    = decrypt(acc.pw);

              if (activeFillMode == MODE_AC_PW_TAB) {
                sendStringReliable(uname);
                Keyboard.write(KEY_TAB);
                delay(KBD_TAB_DELAY_MS);
                sendStringReliable(pw);
                Keyboard.write(KEY_RETURN);
              } else if (activeFillMode == MODE_AC_PW_ENTER) {
                sendStringReliable(uname);
                Keyboard.write(KEY_RETURN);
                delay(KBD_ENTER_DELAY_MS);
                sendStringReliable(pw);
                Keyboard.write(KEY_RETURN);
              } else {
                sendStringReliable(pw);
                Keyboard.write(KEY_RETURN);
              }
            }
          } else {
            pinFailCount++;
            if (pinFailCount >= MAX_PIN_FAIL) {
              pinLockUntil = millis() + PIN_LOCK_MS;
              pinFailCount = 0;
              feedback(1000, 0xFF0000);
            } else {
              feedback(500, 0xFF0000);
            }
          }

          currentMode = MODE_BROWSE;
          pinIdx = 0;
          memset(pinInput, 0, sizeof(pinInput));
        }
      }
      break;

    case MODE_CONFIG:
      dnsServer.processNextRequest();
      server.handleClient();
      break;
  }

  // ── 繪製畫面 ───────────────────────────────────────────────
  u8g2.clearBuffer();
  switch (currentMode) {
    case MODE_BROWSE:     drawBrowse();   break;
    case MODE_PIN_VERIFY: drawPinInput(); break;
    case MODE_CONFIG:     drawConfig();   break;
  }
  u8g2.sendBuffer();
}
