/*
 * SKey Pro v2.0.0
 * -------------------------------------------------------------------
 * [v2.0.0 新功能]
 *  1. 按鍵重構：K1短/長=1/A, K2短/長=2/B, K3短/長=3/C
 *               K4短=刪除, K4長=返回, K1+K2同按=設定選單
 *  2. PIN 系統升級：6種輸入字元 (1/2/3/A/B/C)，組合數 6^4=1296
 *     顯示邏輯：當前位顯示字元，已輸入位顯示 *，未輸入位顯示 _
 *  3. 首次開機流程：顯示12碼 Recovery Code，設定PIN並二次確認
 *     Recovery Code 僅 SHA-256 hash 落地，明文不儲存
 *  4. 主介面：頂部時鐘列 (yyyy.mm.dd hh:mm:ss EEE)
 *     進度條改為空心框+實心條
 *  5. 輸入選單 (K3進入)：
 *     1. Password  2. Acct+PW(Enter-Enter)
 *     3. Acct+PW(Tab-Enter)  4. TOTP Code
 *     K1上/K2下/K3確認/K4長按返回
 *  6. 設定選單 (K1+K2進入)：
 *     Brightness / Vibration (各5階，K1減K2加即時生效)
 *     Reset PIN / Factory Reset (均需輸入PIN確認)
 *  7. 網頁端：進入需輸入PIN，新增排序/修改PIN/顯示裝置時間
 *  8. HID 輸出改用 sendStringReliable()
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
#include "esp_random.h"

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
#define LONG_PRESS_MS       700    // 長按判定
#define COMBO_HOLD_MS       40     // 組合鍵防抖等待
#define PIN_TIMEOUT_MS      30000  // PIN輸入超時(30秒)
#define KBD_CHAR_DELAY_MS   8      // HID字元延遲
#define KBD_TAB_DELAY_MS    1000   // Tab後等待
#define KBD_ENTER_DELAY_MS  4000   // Enter後等待
#define MAX_PIN_FAIL        5      // 最大錯誤次數
#define PIN_LOCK_MS         60000  // 鎖定時間(60秒)
#define MAX_ACCOUNTS        50     // 最大帳號數
#define INDICATOR_MAX       12     // 側邊指示器上限
#define INDICATOR_X         122    // 指示器X
#define INDICATOR_Y0        12     // 指示器起始Y
#define INDICATOR_DY        4      // 指示器間距
#define BRIGHT_LEVELS       5      // 亮度/震動階數
#define RECOVERY_LEN        12     // Recovery Code長度

// 亮度對照表 (5階)
static const uint8_t BRIGHT_TABLE[BRIGHT_LEVELS] = {51, 102, 153, 204, 255};
// 震動時長對照表 (5階, ms)
static const uint16_t MOTOR_TABLE[BRIGHT_LEVELS] = {20, 40, 70, 110, 160};

// ============================================================
// 型別定義
// ============================================================

// 按鍵事件：val = '1','2','3','A','B','C', DEL, BACK, COMBO
#define KEY_VAL_NONE  0
#define KEY_VAL_DEL   7   // K4 短按
#define KEY_VAL_BACK  8   // K4 長按
#define KEY_VAL_COMBO 9   // K1+K2

struct ButtonEvt {
  uint8_t val;  // KEY_VAL_NONE / '1'~'3' / 'A'~'C' / KEY_VAL_DEL / KEY_VAL_BACK / KEY_VAL_COMBO
};

// PIN 字元陣列元素直接存 '1'~'3' 或 'A'~'C'
#define PIN_LEN 4

enum SystemMode {
  MODE_BROWSE,
  MODE_FILL_MENU,     // 選擇輸入模式選單
  MODE_PIN_VERIFY,    // 驗證 PIN 以執行填入
  MODE_SYS_MENU,      // 設定選單
  MODE_PIN_SETTING,   // 設定選單內：修改PIN（輸入舊PIN）
  MODE_PIN_NEW,       // 設定選單內：輸入新PIN
  MODE_PIN_CONFIRM,   // 設定選單內：確認新PIN
  MODE_FACTORY_PIN,   // 設定選單內：重設裝置確認PIN
  MODE_FIRST_BOOT,    // 首次開機顯示Recovery Code
  MODE_SET_PIN,       // 首次開機設定PIN
  MODE_SET_PIN_CONF,  // 首次開機確認PIN
  MODE_CONFIG,        // WiFi管理模式
  MODE_WEB_PIN,       // 網頁端PIN驗證（裝置側顯示等待）
};

enum FillMode {
  FILL_PW_ONLY,
  FILL_AC_PW_ENTER,
  FILL_AC_PW_TAB,
  FILL_TOTP,
};

struct Account {
  String lb, sc, un, pw;
};

struct SystemConfig {
  bool    isInitialized;
  char    masterPin[PIN_LEN + 1];    // e.g. "1A2B"
  char    recoveryHash[65];          // SHA-256 hex
  uint8_t brightness;                // index 0-4
  uint8_t vibration;                 // index 0-4
};

// ============================================================
// 物件
// ============================================================
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
RTC_DS3231         rtc;
USBHIDKeyboard     Keyboard;
Adafruit_NeoPixel  pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer          server(80);
DNSServer          dnsServer;

// ============================================================
// 全域狀態
// ============================================================
SystemMode   currentMode = MODE_BROWSE;
FillMode     activeFill  = FILL_PW_ONLY;

std::vector<Account> accounts;
int currentAccIdx = 0;

uint8_t      deviceMasterKey[32];
char         wifiPassword[9] = {0};
SystemConfig cfg;

// PIN 輸入緩衝（通用）
char         pinBuf[PIN_LEN + 1]    = {0};
int          pinBufIdx              = 0;
char         pinNewBuf[PIN_LEN + 1] = {0};   // 新PIN暫存
unsigned long pinInputStart         = 0;

// 失敗計數
int          pinFailCount  = 0;
unsigned long pinLockUntil = 0;

// 填入模式選單
int  fillMenuSel = 0;
const int FILL_MENU_COUNT = 4;

// 設定選單
int  sysMenuSel = 0;
const int SYS_MENU_COUNT = 4;
// 0=Brightness, 1=Vibration, 2=Reset PIN, 3=Factory Reset

// ============================================================
// 工具：Fatal Error
// ============================================================
void showFatalError(const char* msg) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 16, "!! FATAL ERROR !!");
  u8g2.drawStr(2, 32, msg);
  u8g2.drawStr(2, 48, "Please reboot.");
  u8g2.sendBuffer();
  while (true) delay(1000);
}

// ============================================================
// 1. 加密工具 (AES-256-CBC)
// ============================================================
String base64Encode(const uint8_t* data, size_t len) {
  size_t outLen = 0;
  mbedtls_base64_encode(nullptr, 0, &outLen, data, len);
  uint8_t* buf = (uint8_t*)malloc(outLen + 1);
  if (!buf) return "";
  mbedtls_base64_encode(buf, outLen + 1, &outLen, data, len);
  buf[outLen] = '\0';
  String r = String((char*)buf);
  free(buf);
  return r;
}

bool base64Decode(const String& in, uint8_t** outBuf, size_t* outLen) {
  mbedtls_base64_decode(nullptr, 0, outLen,
    (const uint8_t*)in.c_str(), in.length());
  *outBuf = (uint8_t*)malloc(*outLen);
  if (!*outBuf) return false;
  if (mbedtls_base64_decode(*outBuf, *outLen, outLen,
        (const uint8_t*)in.c_str(), in.length()) != 0) {
    free(*outBuf); *outBuf = nullptr; return false;
  }
  return true;
}

String encryptCBC(const String& pt, const uint8_t* key) {
  if (pt.isEmpty()) return "";
  uint8_t iv[16]; esp_fill_random(iv, 16);
  int pLen = pt.length(), pad = 16 - (pLen % 16), total = pLen + pad;
  uint8_t* inB = (uint8_t*)malloc(total);
  if (!inB) return "";
  memcpy(inB, pt.c_str(), pLen); memset(inB + pLen, pad, pad);
  uint8_t* outB = (uint8_t*)malloc(total);
  if (!outB) { free(inB); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, key, 256);
  uint8_t ivCopy[16]; memcpy(ivCopy, iv, 16);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, total, ivCopy, inB, outB);
  mbedtls_aes_free(&aes); free(inB);
  uint8_t* combined = (uint8_t*)malloc(16 + total);
  if (!combined) { free(outB); return ""; }
  memcpy(combined, iv, 16); memcpy(combined + 16, outB, total); free(outB);
  String r = base64Encode(combined, 16 + total); free(combined);
  return r;
}

String decryptCBC(const String& cb64, const uint8_t* key) {
  if (cb64.isEmpty()) return "";
  uint8_t* combined = nullptr; size_t combinedLen = 0;
  if (!base64Decode(cb64, &combined, &combinedLen)) return "";
  if (combinedLen < 32) { free(combined); return ""; }
  uint8_t iv[16]; memcpy(iv, combined, 16);
  int cLen = combinedLen - 16;
  if (cLen % 16 != 0) { free(combined); return ""; }
  uint8_t* plainB = (uint8_t*)malloc(cLen + 1);
  if (!plainB) { free(combined); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, key, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cLen, iv,
                         combined + 16, plainB);
  mbedtls_aes_free(&aes); free(combined);
  int pad = plainB[cLen - 1];
  if (pad < 1 || pad > 16) { free(plainB); return ""; }
  plainB[cLen - pad] = '\0';
  String r = String((char*)plainB); free(plainB);
  return r;
}

String encrypt(const String& p) { return encryptCBC(p, deviceMasterKey); }
String decrypt(const String& c) { return decryptCBC(c, deviceMasterKey); }

// SHA-256 → hex string
String sha256Hex(const String& s) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const uint8_t*)s.c_str(), s.length());
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", hash[i]);
  hex[64] = '\0';
  return String(hex);
}

// ============================================================
// 2. Base32 解碼 (TOTP)
// ============================================================
int b32Decode(String s, uint8_t* out, int maxLen) {
  const char* b = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  uint32_t v = 0; int bits = 0, cnt = 0;
  s.toUpperCase();
  for (int i = 0; i < (int)s.length() && cnt < maxLen; i++) {
    char c = s[i];
    if (c == ' ' || c == '-' || c == '=') continue;
    const char* p = strchr(b, c);
    if (p) { v = (v << 5) | (p - b); bits += 5;
      if (bits >= 8) { out[cnt++] = (v >> (bits - 8)) & 0xFF; bits -= 8; } }
  }
  return cnt;
}

// ============================================================
// 3. 設備密鑰
// ============================================================
void initDeviceKey() {
  const char* kp = "/device.key";
  if (LittleFS.exists(kp)) {
    File f = LittleFS.open(kp, "r");
    if (f && f.size() == 32) { f.read(deviceMasterKey, 32); f.close(); return; }
    if (f) f.close();
  }
  esp_fill_random(deviceMasterKey, 32);
  File f = LittleFS.open(kp, "w");
  if (!f) showFatalError("Key write failed");
  f.write(deviceMasterKey, 32); f.close();
}

// ============================================================
// 4. 設定讀寫
// ============================================================
void saveConfig() {
  File f = LittleFS.open("/config.json", "w");
  if (!f) return;
  JsonDocument doc;
  doc["init"]       = cfg.isInitialized;
  doc["pin"]        = String(cfg.masterPin);
  doc["rHash"]      = String(cfg.recoveryHash);
  doc["bright"]     = cfg.brightness;
  doc["vib"]        = cfg.vibration;
  serializeJson(doc, f); f.close();
}

void loadConfig() {
  // 預設值
  cfg.isInitialized = false;
  strncpy(cfg.masterPin, "111A", PIN_LEN); cfg.masterPin[PIN_LEN] = '\0';
  memset(cfg.recoveryHash, 0, sizeof(cfg.recoveryHash));
  cfg.brightness = 2;  // 中間值
  cfg.vibration  = 2;

  if (!LittleFS.exists("/config.json")) return;
  File f = LittleFS.open("/config.json", "r");
  if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) != DeserializationError::Ok) { f.close(); return; }
  cfg.isInitialized = doc["init"] | false;
  String pin = doc["pin"] | "111A";
  strncpy(cfg.masterPin, pin.c_str(), PIN_LEN); cfg.masterPin[PIN_LEN] = '\0';
  String rh = doc["rHash"] | "";
  strncpy(cfg.recoveryHash, rh.c_str(), 64); cfg.recoveryHash[64] = '\0';
  cfg.brightness = doc["bright"] | 2;
  cfg.vibration  = doc["vib"]    | 2;
  f.close();
}

void applyBrightness() {
  u8g2.setContrast(BRIGHT_TABLE[cfg.brightness]);
}

void generateWifiPassword() {
  const char* chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  int len = strlen(chars);
  for (int i = 0; i < 8; i++) wifiPassword[i] = chars[esp_random() % len];
  wifiPassword[8] = '\0';
}

// Recovery Code 生成（明文只在記憶體中存在，顯示後消失）
String generateRecoveryCode() {
  const char* chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  int len = strlen(chars);
  String code = "";
  for (int i = 0; i < RECOVERY_LEN; i++) code += chars[esp_random() % len];
  return code;
}

// ============================================================
// 5. 帳號讀寫
// ============================================================
void loadAccounts() {
  accounts.clear();
  if (!LittleFS.exists("/vault.json")) return;
  File f = LittleFS.open("/vault.json", "r");
  if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) != DeserializationError::Ok) { f.close(); return; }
  for (JsonObject o : doc.as<JsonArray>()) {
    if ((int)accounts.size() >= MAX_ACCOUNTS) break;
    accounts.push_back({o["lb"], o["sc"], o["un"], o["pw"]});
  }
  f.close();
}

void saveAccounts() {
  File f = LittleFS.open("/vault.json", "w");
  if (!f) return;
  JsonDocument doc; JsonArray arr = doc.to<JsonArray>();
  for (auto& a : accounts) {
    JsonObject o = arr.add<JsonObject>();
    o["lb"] = a.lb; o["sc"] = a.sc; o["un"] = a.un; o["pw"] = a.pw;
  }
  serializeJson(doc, f); f.close();
}

// ============================================================
// 6. 硬體反饋
// ============================================================
void feedback(int ms, uint32_t color) {
  int vms = MOTOR_TABLE[cfg.vibration];
  if (ms > 0) {
    digitalWrite(PIN_MOTOR, HIGH);
    if (color) { pixel.setPixelColor(0, color); pixel.show(); }
    delay(min(ms, (int)vms));
    digitalWrite(PIN_MOTOR, LOW);
  }
  if (ms > (int)vms) {
    if (color) delay(ms - vms);
  }
  pixel.setPixelColor(0, 0); pixel.show();
}

// ============================================================
// 7. HID 輸出
// ============================================================
void sendStringReliable(const String& s, uint8_t charDelay = KBD_CHAR_DELAY_MS) {
  delay(20);
  for (unsigned int i = 0; i < (unsigned int)s.length(); i++) {
    Keyboard.write((uint8_t)s[i]);
    delay(charDelay);
  }
}

// ============================================================
// 8. 按鍵讀取
// ============================================================
ButtonEvt getButton() {
  // 組合鍵 K1+K2
  if (digitalRead(PIN_K1) == LOW && digitalRead(PIN_K2) == LOW) {
    delay(COMBO_HOLD_MS);
    if (digitalRead(PIN_K1) == LOW && digitalRead(PIN_K2) == LOW) {
      while (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW) delay(10);
      feedback(60, 0x00FFFF);
      return {KEY_VAL_COMBO};
    }
  }

  const int pins[4] = {PIN_K1, PIN_K2, PIN_K3, PIN_K4};
  for (int i = 0; i < 4; i++) {
    if (digitalRead(pins[i]) == LOW) {
      unsigned long start = millis();
      bool lng = false;
      while (digitalRead(pins[i]) == LOW) {
        if (!lng && (millis() - start) > LONG_PRESS_MS) {
          feedback(40, 0x222222); lng = true;
        }
        delay(10);
      }
      delay(20); // 防彈跳

      // K4
      if (i == 3) return {lng ? (uint8_t)KEY_VAL_BACK : (uint8_t)KEY_VAL_DEL};

      // K1/K2/K3: 短=數字, 長=字母
      static const char shortMap[3] = {'1', '2', '3'};
      static const char longMap[3]  = {'A', 'B', 'C'};
      return {(uint8_t)(lng ? longMap[i] : shortMap[i])};
    }
  }
  return {KEY_VAL_NONE};
}

// ============================================================
// 9. PIN 工具函式
// ============================================================

// 清空 PIN 緩衝
void clearPinBuf() {
  memset(pinBuf, 0, sizeof(pinBuf));
  pinBufIdx = 0;
  pinInputStart = millis();
}

// 判斷字元是否合法 PIN 字元
bool isPinChar(uint8_t v) {
  return (v == '1' || v == '2' || v == '3' ||
          v == 'A' || v == 'B' || v == 'C');
}

// 驗證 pinBuf 是否符合 cfg.masterPin
bool verifyPin() {
  return (strncmp(pinBuf, cfg.masterPin, PIN_LEN) == 0);
}

// 進入 PIN 驗證模式（通用）
void enterPinVerify(SystemMode returnTo) {
  currentMode   = returnTo;  // 在外面設定好再呼叫
  clearPinBuf();
}

// ============================================================
// 10. 繪圖工具
// ============================================================

// 頂部時鐘列
void drawClockBar() {
  DateTime now = rtc.now();
  const char* days[] = {"SUN","MON","TUE","WED","THU","FRI","SAT"};
  char buf[32];
  sprintf(buf, "%04d.%02d.%02d %02d:%02d:%02d %s",
    now.year(), now.month(), now.day(),
    now.hour(), now.minute(), now.second(),
    days[now.dayOfTheWeek()]);
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(1, 7, buf);
  u8g2.drawHLine(0, 9, 128);
}

// 通用 PIN 輸入畫面
// title: 標題文字  showChars: 是否顯示當前輸入字元（首次開機設定PIN時顯示）
void drawPinInput(const char* title, bool showChars = true) {
  u8g2.setFont(u8g2_font_helvB10_tr);
  int tw = u8g2.getStrWidth(title);
  u8g2.drawStr((128 - tw) / 2, 20, title);

  // 倒數
  if (currentMode == MODE_PIN_VERIFY ||
      currentMode == MODE_PIN_SETTING ||
      currentMode == MODE_FACTORY_PIN ||
      currentMode == MODE_PIN_NEW ||
      currentMode == MODE_PIN_CONFIRM) {
    unsigned long elapsed = millis() - pinInputStart;
    if (elapsed < PIN_TIMEOUT_MS) {
      int rem = (PIN_TIMEOUT_MS - elapsed) / 1000;
      char tbuf[6]; sprintf(tbuf, "%2ds", rem);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(100, 20, tbuf);
    }
  }

  // 4格PIN顯示
  // 當前位：顯示字元；已輸入位：*；未輸入位：_
  u8g2.setFont(u8g2_font_helvB12_tr);
  for (int i = 0; i < PIN_LEN; i++) {
    int x = 24 + i * 22;
    char ch[2] = {0};
    if (i < pinBufIdx) {
      if (showChars && i == pinBufIdx - 1) {
        ch[0] = pinBuf[i];      // 當前剛輸入位：顯示字元
      } else {
        ch[0] = '*';            // 已輸入但非當前位：遮蔽
      }
    } else {
      ch[0] = '_';              // 未輸入
    }
    int cw = u8g2.getStrWidth(ch);
    u8g2.drawStr(x + (8 - cw) / 2, 46, ch);
  }

  // 錯誤次數提示
  if (pinFailCount > 0) {
    char fbuf[20]; sprintf(fbuf, "Fail:%d/%d", pinFailCount, MAX_PIN_FAIL);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(36, 62, fbuf);
  }
}

// 5格方塊等級指示（實心/空心）
void drawLevelBar(int x, int y, int level) {
  for (int i = 0; i < BRIGHT_LEVELS; i++) {
    if (i < level + 1) u8g2.drawBox(x + i * 10, y, 8, 8);
    else               u8g2.drawFrame(x + i * 10, y, 8, 8);
  }
}

// ============================================================
// 11. 主介面
// ============================================================
void drawBrowse() {
  drawClockBar();

  if (accounts.empty()) {
    u8g2.setFont(u8g2_font_helvB10_tr);
    u8g2.drawStr(34, 38, "No Accounts");
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(14, 54, "Hold K4: Config Mode");
    return;
  }

  Account& a = accounts[currentAccIdx];
  String name   = decrypt(a.lb);
  String secret = decrypt(a.sc);
  DateTime now  = rtc.now();

  // 帳號名（置中，必要時縮小字型）
  u8g2.setFont(u8g2_font_helvB10_tr);
  int w = u8g2.getStrWidth(name.c_str());
  if (w > 108) { u8g2.setFont(u8g2_font_6x10_tf); w = u8g2.getStrWidth(name.c_str()); }
  u8g2.setCursor((118 - w) / 2, 26);
  u8g2.print(name);

  // TOTP
  uint8_t sb[64]; int sl = b32Decode(secret, sb, 64);
  if (sl > 0) {
    TOTP totp(sb, sl);
    char* code = totp.getCode(now.unixtime());
    u8g2.setFont(u8g2_font_logisoso20_tn);
    int cw = u8g2.getStrWidth(code);
    u8g2.setCursor((118 - cw) / 2, 50);
    u8g2.print(code);

    // 空心框+實心進度條
    int barX = 6, barY = 54, barW = 108, barH = 5;
    u8g2.drawFrame(barX, barY, barW, barH);
    int fill = map(now.unixtime() % 30, 0, 30, 0, barW - 2);
    if (fill > 0) u8g2.drawBox(barX + 1, barY + 1, fill, barH - 2);
  } else {
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(30, 46, "No TOTP Key");
  }

  // 右側帳號指示點
  int total = min((int)accounts.size(), INDICATOR_MAX);
  for (int i = 0; i < total; i++) {
    int y = INDICATOR_Y0 + i * INDICATOR_DY;
    if (i == currentAccIdx) u8g2.drawBox(INDICATOR_X, y, 3, 3);
    else                    u8g2.drawPixel(INDICATOR_X + 1, y + 1);
  }
}

// ============================================================
// 12. 填入模式選單
// ============================================================
void drawFillMenu() {
  const char* items[FILL_MENU_COUNT] = {
    "1. Password",
    "2. Acct+PW (Ent-Ent)",
    "3. Acct+PW (Tab-Ent)",
    "4. TOTP Code"
  };
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(20, 11, "SELECT MODE");
  u8g2.drawHLine(0, 13, 128);
  u8g2.setFont(u8g2_font_6x10_tf);
  for (int i = 0; i < FILL_MENU_COUNT; i++) {
    int y = 25 + i * 11;
    if (i == fillMenuSel) {
      u8g2.drawBox(0, y - 9, 128, 11);
      u8g2.setDrawColor(0);
      u8g2.drawStr(4, y, items[i]);
      u8g2.setDrawColor(1);
    } else {
      u8g2.drawStr(4, y, items[i]);
    }
  }
}

// ============================================================
// 13. 設定選單
// ============================================================
void drawSysMenu() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(24, 11, "SYSTEM MENU");
  u8g2.drawHLine(0, 13, 128);

  const char* labels[SYS_MENU_COUNT] = {
    "Brightness",
    "Vibration",
    "Reset PIN",
    "Factory Reset"
  };

  u8g2.setFont(u8g2_font_6x10_tf);
  for (int i = 0; i < SYS_MENU_COUNT; i++) {
    int y = 25 + i * 12;
    bool sel = (i == sysMenuSel);

    if (sel) {
      u8g2.drawBox(0, y - 9, 128, 11);
      u8g2.setDrawColor(0);
    }

    u8g2.drawStr(4, y, labels[i]);

    // Brightness / Vibration：右側顯示等級方塊
    if (i == 0) drawLevelBar(sel ? 73 : 73, y - 8, cfg.brightness);
    if (i == 1) drawLevelBar(73, y - 8, cfg.vibration);

    if (sel) u8g2.setDrawColor(1);
  }

  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(2, 63, "K1- K2+ K3:OK K4:Back");
}

// ============================================================
// 14. Config（WiFi QR）
// ============================================================
void drawConfig() {
  u8g2.setDrawColor(1);
  u8g2.drawBox(30, 0, 68, 64);

  QRCode q; uint8_t qd[qrcode_getBufferSize(3)];
  char qrBuf[72];
  snprintf(qrBuf, sizeof(qrBuf), "WIFI:S:SKey-Admin;T:WPA;P:%s;;", wifiPassword);
  qrcode_initText(&q, qd, 3, 0, qrBuf);
  int scale = 2;
  int offX = (128 - q.size * scale) / 2;
  int offY = (64  - q.size * scale) / 2;
  u8g2.setDrawColor(0);
  for (uint8_t y = 0; y < q.size; y++)
    for (uint8_t x = 0; x < q.size; x++)
      if (qrcode_getModule(&q, x, y))
        u8g2.drawBox(offX + x * scale, offY + y * scale, scale, scale);
  u8g2.setDrawColor(1);

  // 左側密碼
  u8g2.setFont(u8g2_font_4x6_tf);
  u8g2.drawStr(1,  9, "WiFi:");
  u8g2.drawStr(1, 18, "SKey-");
  u8g2.drawStr(1, 27, "Admin");
  u8g2.drawStr(1, 39, "PW:");
  char pw1[5], pw2[5];
  strncpy(pw1, wifiPassword, 4); pw1[4] = '\0';
  strncpy(pw2, wifiPassword+4, 4); pw2[4] = '\0';
  u8g2.drawStr(1, 50, pw1);
  u8g2.drawStr(1, 60, pw2);
}

// ============================================================
// 15. 首次開機畫面
// ============================================================
// 顯示 Recovery Code（明文）
void drawFirstBoot(const String& code) {
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(4,  12, "FIRST BOOT - WRITE DOWN");
  u8g2.drawStr(4,  24, "RECOVERY CODE:");
  u8g2.drawHLine(0, 27, 128);
  u8g2.setFont(u8g2_font_helvB12_tr);
  // 12碼分兩行：前6後6
  u8g2.drawStr(14, 44, code.substring(0, 6).c_str());
  u8g2.drawStr(14, 60, code.substring(6).c_str());
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(20, 10, "Press any key...");
}

// ============================================================
// 16. 網頁伺服器
// ============================================================

// Session 管理（簡單 token）
static char webSessionToken[17] = {0};
static bool webSessionValid     = false;
static unsigned long webSessionExpiry = 0;
#define WEB_SESSION_MS (30UL * 60UL * 1000UL)  // 30分鐘

void generateSessionToken() {
  const char* c = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (int i = 0; i < 16; i++) webSessionToken[i] = c[esp_random() % 36];
  webSessionToken[16] = '\0';
  webSessionValid  = true;
  webSessionExpiry = millis() + WEB_SESSION_MS;
}

bool checkSession() {
  if (!webSessionValid) return false;
  if (millis() > webSessionExpiry) { webSessionValid = false; return false; }
  String cookie = server.header("Cookie");
  return cookie.indexOf(String("sk=") + webSessionToken) >= 0;
}

// HTML 共用 head
String htmlHead(const char* title) {
  return String("<!DOCTYPE html><html><head>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<meta charset='utf-8'>"
    "<title>") + title + "</title>"
    "<style>"
    ":root{--bg:#0f0f13;--card:#1a1a22;--border:#2a2a36;--accent:#00e5ff;"
    "--danger:#ff4444;--ok:#00cc66;--text:#e0e0e0;--sub:#888;}"
    "body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);"
    "padding:16px;max-width:500px;margin:auto;}"
    "h2{color:var(--accent);margin:0 0 4px;}"
    "hr{border:none;border-top:1px solid var(--border);margin:14px 0;}"
    ".card{background:var(--card);border:1px solid var(--border);border-radius:10px;"
    "padding:14px;margin-bottom:12px;}"
    "input{width:100%;padding:10px;margin:6px 0;background:#222230;"
    "border:1px solid var(--border);border-radius:6px;color:var(--text);"
    "box-sizing:border-box;font-size:15px;}"
    "button{padding:10px 16px;border:none;border-radius:6px;cursor:pointer;"
    "font-size:14px;font-weight:600;margin:4px 2px;}"
    ".btn-ok{background:var(--ok);color:#000;}"
    ".btn-danger{background:var(--danger);color:#fff;}"
    ".btn-blue{background:#1e90ff;color:#fff;}"
    ".btn-full{width:100%;}"
    ".sub{color:var(--sub);font-size:12px;}"
    ".pin-btn{width:60px;height:60px;font-size:22px;font-weight:700;"
    "background:var(--card);color:var(--accent);border:2px solid var(--accent);"
    "border-radius:10px;cursor:pointer;margin:6px;}"
    ".pin-display{font-size:28px;letter-spacing:10px;text-align:center;"
    "padding:10px;color:var(--accent);min-height:48px;}"
    "</style></head><body>";
}

// PIN 輸入頁（網頁端）
void handleWebRoot() {
  if (checkSession()) {
    server.sendHeader("Location", "/manage", true);
    server.send(302, "text/plain", "");
    return;
  }
  String h = htmlHead("SKey Login");
  h += "<h2>&#128273; SKey Pro</h2>"
       "<p class='sub'>Enter device PIN to continue</p><hr>"
       "<div class='card'>"
       "<div class='pin-display' id='pd'>_ _ _ _</div>"
       "<div style='text-align:center'>";
  // 按鈕：1 2 3 / A B C / DEL
  const char* btns[] = {"1","2","3","A","B","C"};
  for (int i = 0; i < 6; i++) {
    h += String("<button class='pin-btn' onclick=\"addPin('") + btns[i] + "')\">" + btns[i] + "</button>";
    if (i == 2) h += "<br>";
  }
  h += "<br><button class='pin-btn' style='font-size:16px;' onclick=\"delPin()\">DEL</button>";
  h += "<button class='pin-btn btn-ok' style='font-size:16px;' onclick=\"submitPin()\">OK</button>";
  h += "</div></div>"
       "<script>"
       "var p=[];"
       "function addPin(c){if(p.length<4){p.push(c);updDisp();}}"
       "function delPin(){if(p.length>0){p.pop();updDisp();}}"
       "function updDisp(){"
       "  var d='';"
       "  for(var i=0;i<4;i++){"
       "    if(i<p.length-1)d+='* ';"
       "    else if(i===p.length-1)d+=p[i]+' ';"
       "    else d+='_ ';"
       "  }"
       "  document.getElementById('pd').innerText=d.trim();"
       "}"
       "function submitPin(){"
       "  if(p.length!==4){alert('Enter 4 digits');return;}"
       "  fetch('/auth',{method:'POST',"
       "    headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "    body:'pin='+p.join('')})"
       "  .then(r=>r.json()).then(d=>{"
       "    if(d.ok){location.href='/manage';}"
       "    else{p=[];updDisp();alert('Wrong PIN ('+d.remain+' tries left)');}"
       "  });"
       "}"
       "</script></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebAuth() {
  String pin = server.arg("pin");
  if (pin.length() == PIN_LEN && pin == String(cfg.masterPin)) {
    pinFailCount = 0;
    generateSessionToken();
    String cookie = String("sk=") + webSessionToken + "; Path=/; HttpOnly";
    server.sendHeader("Set-Cookie", cookie);
    server.send(200, "application/json", "{\"ok\":true}");
  } else {
    pinFailCount++;
    int remain = MAX_PIN_FAIL - pinFailCount;
    if (pinFailCount >= MAX_PIN_FAIL) {
      pinLockUntil = millis() + PIN_LOCK_MS;
      pinFailCount = 0; remain = MAX_PIN_FAIL;
    }
    char buf[48]; sprintf(buf, "{\"ok\":false,\"remain\":%d}", remain);
    server.send(200, "application/json", buf);
  }
}

// 管理主頁
void handleWebManage() {
  if (!checkSession()) { server.sendHeader("Location", "/", true); server.send(302,"",""); return; }

  DateTime now = rtc.now();
  char timeBuf[32];
  sprintf(timeBuf, "%04d-%02d-%02d %02d:%02d:%02d",
    now.year(), now.month(), now.day(),
    now.hour(), now.minute(), now.second());

  String h = htmlHead("SKey Manage");
  h += "<h2>&#128273; SKey Pro</h2>";
  h += String("<p class='sub'>Device time: ") + timeBuf + " &nbsp;";
  h += "<a href='/synctime'><button class='btn-blue' style='padding:4px 8px;font-size:12px;'>Sync</button></a></p><hr>";

  // 帳號列表
  for (int i = 0; i < (int)accounts.size(); i++) {
    String lb = decrypt(accounts[i].lb); lb.replace("<","&lt;"); lb.replace(">","&gt;");
    String un = decrypt(accounts[i].un); un.replace("<","&lt;"); un.replace(">","&gt;");
    h += "<div class='card'>";
    h += "<b>" + lb + "</b> <span class='sub'>" + un + "</span><br>";
    h += "<a href='/edit?i=" + String(i) + "'><button class='btn-blue'>Edit</button></a>";
    if (i > 0) h += "<a href='/moveup?i=" + String(i) + "'><button style='background:#555;color:#fff;'>&#8593;</button></a>";
    if (i < (int)accounts.size()-1) h += "<a href='/movedown?i=" + String(i) + "'><button style='background:#555;color:#fff;'>&#8595;</button></a>";
    h += "<button class='btn-danger' onclick=\"if(confirm('Delete?'))location.href='/del?i=" + String(i) + "'\">Del</button>";
    h += "</div>";
  }

  if ((int)accounts.size() < MAX_ACCOUNTS) {
    h += "<hr><h3>Add Account</h3><div class='card'>"
         "<form action='/add' method='POST'>"
         "Label: <input name='l' required maxlength='32'>"
         "TOTP Secret: <input name='s' maxlength='64'>"
         "Username: <input name='u' maxlength='64'>"
         "Password: <input name='p' type='password' maxlength='64'>"
         "<button type='submit' class='btn-ok btn-full'>&#10003; Save</button>"
         "</form></div>";
  }

  h += "<hr><div style='display:flex;gap:8px;flex-wrap:wrap;'>"
       "<a href='/changepin'><button class='btn-blue'>Change PIN</button></a>"
       "<a href='/logout'><button style='background:#444;color:#fff;'>Logout</button></a>"
       "</div></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebLogout() {
  webSessionValid = false;
  server.sendHeader("Location", "/", true);
  server.send(302, "text/plain", "");
}

void handleWebSetTime() {
  if (!checkSession()) { server.send(403,"",""); return; }
  if (server.hasArg("t")) {
    long ts = server.arg("t").toInt();
    if (ts > 1000000000L) { rtc.adjust(DateTime((uint32_t)ts)); }
  }
  server.sendHeader("Location", "/manage", true);
  server.send(302, "text/plain", "");
}

void handleWebSyncTime() {
  if (!checkSession()) { server.send(403,"",""); return; }
  String h = htmlHead("Sync Time");
  h += "<h2>Sync Device Time</h2>"
       "<script>"
       "fetch('/set_time?t='+Math.floor(Date.now()/1000))"
       ".then(()=>{ document.getElementById('s').innerText='Synced!'; setTimeout(()=>location.href='/manage',1200); });"
       "</script>"
       "<p id='s'>Syncing...</p></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebDel() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size()) {
    accounts.erase(accounts.begin() + idx);
    if (currentAccIdx >= (int)accounts.size()) currentAccIdx = max(0,(int)accounts.size()-1);
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebMoveUp() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx > 0 && idx < (int)accounts.size()) std::swap(accounts[idx], accounts[idx-1]);
  saveAccounts();
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebMoveDown() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size()-1) std::swap(accounts[idx], accounts[idx+1]);
  saveAccounts();
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebEdit() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx < 0 || idx >= (int)accounts.size()) { server.sendHeader("Location","/manage",true); server.send(302,"",""); return; }
  Account& a = accounts[idx];
  auto esc = [](String s) { s.replace("'","&#39;"); s.replace("<","&lt;"); return s; };
  String h = htmlHead("Edit Account");
  h += "<h2>Edit Account</h2><div class='card'>"
       "<form action='/update' method='POST'>"
       "<input type='hidden' name='i' value='" + String(idx) + "'>"
       "Label: <input name='l' value='" + esc(decrypt(a.lb)) + "' required maxlength='32'>"
       "TOTP Secret: <input name='s' value='" + esc(decrypt(a.sc)) + "' maxlength='64'>"
       "Username: <input name='u' value='" + esc(decrypt(a.un)) + "' maxlength='64'>"
       "Password: <input name='p' type='password' value='" + esc(decrypt(a.pw)) + "' maxlength='64'>"
       "<button type='submit' class='btn-ok btn-full'>Update</button>"
       "</form></div>"
       "<a href='/manage'>&#8592; Back</a></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebUpdate() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size()) {
    accounts[idx] = { encrypt(server.arg("l")), encrypt(server.arg("s")),
                      encrypt(server.arg("u")), encrypt(server.arg("p")) };
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebAdd() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  if ((int)accounts.size() < MAX_ACCOUNTS) {
    accounts.push_back({ encrypt(server.arg("l")), encrypt(server.arg("s")),
                         encrypt(server.arg("u")), encrypt(server.arg("p")) });
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebChangePin() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  String h = htmlHead("Change PIN");
  h += "<h2>Change PIN</h2><div class='card'>"
       "<form action='/updatepin' method='POST'>"
       "New PIN (4 chars, use 1/2/3/A/B/C):<br>"
       "<input name='np' maxlength='4' pattern='[123ABCabc]{4}' required placeholder='e.g. 1A2B'>"
       "Confirm New PIN:<br>"
       "<input name='cp' maxlength='4' pattern='[123ABCabc]{4}' required placeholder='repeat'>"
       "<button type='submit' class='btn-ok btn-full'>Update PIN</button>"
       "</form></div>"
       "<a href='/manage'>&#8592; Back</a></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebUpdatePin() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  String np = server.arg("np"); np.toUpperCase();
  String cp = server.arg("cp"); cp.toUpperCase();
  if (np.length() == PIN_LEN && np == cp) {
    // 驗證字元合法
    bool valid = true;
    for (int i = 0; i < PIN_LEN; i++) {
      char c = np[i];
      if (c != '1' && c != '2' && c != '3' && c != 'A' && c != 'B' && c != 'C') { valid = false; break; }
    }
    if (valid) {
      strncpy(cfg.masterPin, np.c_str(), PIN_LEN); cfg.masterPin[PIN_LEN] = '\0';
      saveConfig();
      server.sendHeader("Location", "/manage", true); server.send(302,"",""); return;
    }
  }
  server.sendHeader("Location", "/changepin", true); server.send(302,"","");
}

void setupWebServer() {
  WiFi.softAP("SKey-Admin", wifiPassword);
  dnsServer.start(53, "*", WiFi.softAPIP());

  const char* hdrs[] = {"Cookie"};
  server.collectHeaders(hdrs, 1);

  server.on("/",           handleWebRoot);
  server.on("/auth",       HTTP_POST, handleWebAuth);
  server.on("/manage",     handleWebManage);
  server.on("/logout",     handleWebLogout);
  server.on("/set_time",   handleWebSetTime);
  server.on("/synctime",   handleWebSyncTime);
  server.on("/del",        handleWebDel);
  server.on("/moveup",     handleWebMoveUp);
  server.on("/movedown",   handleWebMoveDown);
  server.on("/edit",       handleWebEdit);
  server.on("/update",     HTTP_POST, handleWebUpdate);
  server.on("/add",        HTTP_POST, handleWebAdd);
  server.on("/changepin",  handleWebChangePin);
  server.on("/updatepin",  HTTP_POST, handleWebUpdatePin);
  server.onNotFound([]() { server.sendHeader("Location","/",true); server.send(302,"",""); });
  server.begin();
}

// ============================================================
// 17. Setup
// ============================================================
void setup() {
  Serial.begin(921600);

  pinMode(PIN_K1, INPUT_PULLUP); pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP); pinMode(PIN_K4, INPUT_PULLUP);
  pinMode(PIN_MOTOR, OUTPUT); digitalWrite(PIN_MOTOR, LOW);

  Wire.begin(PIN_SDA, PIN_SCL); delay(100);

  u8g2.setI2CAddress(0x3C * 2);
  if (!u8g2.begin()) showFatalError("OLED init failed");

  if (!rtc.begin()) showFatalError("RTC init failed");
  if (rtc.lostPower()) rtc.adjust(DateTime(F(__DATE__), F(__TIME__)));

  if (!LittleFS.begin(true)) showFatalError("LittleFS failed");

  initDeviceKey();
  loadConfig();
  applyBrightness();
  generateWifiPassword();
  loadAccounts();

  USB.productName("SKey Pro");
  USB.manufacturerName("SKey");
  USB.begin(); Keyboard.begin();

  pixel.begin();
  feedback(300, 0x00FF00);

  // 首次開機：進入 FIRST_BOOT 流程
  if (!cfg.isInitialized) {
    currentMode = MODE_FIRST_BOOT;
  }
}

// ============================================================
// 18. Loop
// ============================================================

// 靜態變數：首次開機的 recovery code（只在 FIRST_BOOT 狀態存在）
static String s_recoveryCode = "";
// 首次開機是否已顯示 code（等待按鍵繼續）
static bool s_rcShown = false;

void loop() {
  ButtonEvt e = getButton();

  // ── 全域鎖定檢查 ───────────────────────────────────────────
  if (millis() < pinLockUntil) {
    u8g2.clearBuffer();
    u8g2.setFont(u8g2_font_helvB10_tr);
    long rem = ((long)pinLockUntil - (long)millis()) / 1000;
    char buf[28]; sprintf(buf, "Locked %lds", rem);
    u8g2.drawStr(16, 32, buf);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(8, 48, "Too many wrong PINs");
    u8g2.sendBuffer();
    delay(500); return;
  }

  // ── PIN 輸入超時（適用多個模式）───────────────────────────
  if ((currentMode == MODE_PIN_VERIFY  ||
       currentMode == MODE_PIN_SETTING ||
       currentMode == MODE_FACTORY_PIN ||
       currentMode == MODE_PIN_NEW     ||
       currentMode == MODE_PIN_CONFIRM) &&
      (millis() - pinInputStart) > PIN_TIMEOUT_MS) {
    feedback(200, 0xFF6600);
    currentMode = MODE_BROWSE;
    clearPinBuf();
    return;
  }

  // ════════════════════════════════════════════════════════════
  // 狀態機
  // ════════════════════════════════════════════════════════════
  switch (currentMode) {

  // ── 首次開機：顯示 Recovery Code ───────────────────────────
  case MODE_FIRST_BOOT:
    if (s_recoveryCode.isEmpty()) {
      s_recoveryCode = generateRecoveryCode();
      s_rcShown = false;
    }
    u8g2.clearBuffer(); drawFirstBoot(s_recoveryCode); u8g2.sendBuffer();
    if (!s_rcShown) { s_rcShown = true; }
    else if (e.val != KEY_VAL_NONE) {
      // 儲存 hash，明文消失
      String hashed = sha256Hex(s_recoveryCode);
      strncpy(cfg.recoveryHash, hashed.c_str(), 64);
      s_recoveryCode = "";
      currentMode = MODE_SET_PIN;
      clearPinBuf();
    }
    return;

  // ── 首次開機：設定 PIN ──────────────────────────────────────
  case MODE_SET_PIN:
    u8g2.clearBuffer();
    drawPinInput("SET PIN", true);
    u8g2.sendBuffer();
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) { pinBuf[--pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_BACK) {
      // 返回重看 Recovery Code
      currentMode = MODE_FIRST_BOOT; s_rcShown = false; clearPinBuf();
    }
    if (pinBufIdx == PIN_LEN) {
      // 進入確認
      strncpy(pinNewBuf, pinBuf, PIN_LEN); pinNewBuf[PIN_LEN] = '\0';
      currentMode = MODE_SET_PIN_CONF;
      clearPinBuf();
    }
    return;

  // ── 首次開機：確認 PIN ──────────────────────────────────────
  case MODE_SET_PIN_CONF:
    u8g2.clearBuffer();
    drawPinInput("CONFIRM PIN", true);
    u8g2.sendBuffer();
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SET_PIN; clearPinBuf();
    }
    if (pinBufIdx == PIN_LEN) {
      if (strncmp(pinBuf, pinNewBuf, PIN_LEN) == 0) {
        strncpy(cfg.masterPin, pinNewBuf, PIN_LEN); cfg.masterPin[PIN_LEN] = '\0';
        cfg.isInitialized = true;
        saveConfig();
        feedback(300, 0x00FF00);
        currentMode = MODE_BROWSE;
      } else {
        feedback(500, 0xFF0000);
        currentMode = MODE_SET_PIN;
      }
      clearPinBuf(); memset(pinNewBuf, 0, sizeof(pinNewBuf));
    }
    return;

  // ── 主瀏覽介面 ──────────────────────────────────────────────
  case MODE_BROWSE:
    if (e.val == KEY_VAL_COMBO) {
      // K1+K2 → 設定選單
      sysMenuSel  = 0;
      currentMode = MODE_SYS_MENU;
      feedback(60, 0x00FFFF);
    } else if (e.val == '1') {
      // K1短：上一個帳號
      if (!accounts.empty())
        currentAccIdx = (currentAccIdx - 1 + accounts.size()) % accounts.size();
      feedback(30, 0);
    } else if (e.val == '2') {
      // K2短：下一個帳號
      if (!accounts.empty())
        currentAccIdx = (currentAccIdx + 1) % accounts.size();
      feedback(30, 0);
    } else if (e.val == '3' || e.val == 'A' || e.val == 'B' || e.val == 'C') {
      // K3任意 → 填入模式選單
      fillMenuSel = 0;
      currentMode = MODE_FILL_MENU;
      feedback(60, 0x0000FF);
    } else if (e.val == KEY_VAL_BACK) {
      // K4長按 → 進入 Config
      currentMode = MODE_CONFIG;
      setupWebServer();
      feedback(100, 0x00FF00);
    }
    break;

  // ── 填入模式選單 ────────────────────────────────────────────
  case MODE_FILL_MENU:
    if (e.val == '1') {
      fillMenuSel = (fillMenuSel - 1 + FILL_MENU_COUNT) % FILL_MENU_COUNT;
    } else if (e.val == '2') {
      fillMenuSel = (fillMenuSel + 1) % FILL_MENU_COUNT;
    } else if (e.val == '3') {
      // 確認選擇 → 進入 PIN 驗證
      activeFill  = (FillMode)fillMenuSel;
      currentMode = MODE_PIN_VERIFY;
      clearPinBuf();
      feedback(60, 0x0000FF);
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_BROWSE;
    }
    break;

  // ── PIN 驗證（執行填入）─────────────────────────────────────
  case MODE_PIN_VERIFY:
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_FILL_MENU; clearPinBuf(); break;
    }

    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        pinFailCount = 0;
        feedback(200, 0x00FF00);
        // 執行填入
        if (!accounts.empty() && currentAccIdx < (int)accounts.size()) {
          Account& acc = accounts[currentAccIdx];
          switch (activeFill) {
            case FILL_PW_ONLY:
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN);
              break;
            case FILL_AC_PW_ENTER:
              sendStringReliable(decrypt(acc.un));
              Keyboard.write(KEY_RETURN);
              delay(KBD_ENTER_DELAY_MS);
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN);
              break;
            case FILL_AC_PW_TAB:
              sendStringReliable(decrypt(acc.un));
              Keyboard.write(KEY_TAB);
              delay(KBD_TAB_DELAY_MS);
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN);
              break;
            case FILL_TOTP: {
              String secret = decrypt(acc.sc);
              uint8_t sb[64]; int sl = b32Decode(secret, sb, 64);
              if (sl > 0) {
                TOTP totp(sb, sl);
                char* code = totp.getCode(rtc.now().unixtime());
                sendStringReliable(String(code));
              }
              break;
            }
          }
        }
        currentMode = MODE_BROWSE;
      } else {
        pinFailCount++;
        if (pinFailCount >= MAX_PIN_FAIL) {
          pinLockUntil = millis() + PIN_LOCK_MS;
          pinFailCount = 0;
          feedback(1000, 0xFF0000);
          currentMode = MODE_BROWSE;
        } else {
          feedback(500, 0xFF0000);
        }
      }
      clearPinBuf();
    }
    break;

  // ── 設定選單 ────────────────────────────────────────────────
  case MODE_SYS_MENU:
    if (e.val == '1') {
      // 上
      if (sysMenuSel > 0) sysMenuSel--;
    } else if (e.val == '2') {
      // 下
      if (sysMenuSel < SYS_MENU_COUNT - 1) sysMenuSel++;
    } else if (e.val == 'A') {
      // K1長：亮度/震動減
      if (sysMenuSel == 0 && cfg.brightness > 0) {
        cfg.brightness--; applyBrightness(); saveConfig(); feedback(20, 0);
      } else if (sysMenuSel == 1 && cfg.vibration > 0) {
        cfg.vibration--; saveConfig(); feedback(20, 0);
      }
    } else if (e.val == 'B') {
      // K2長：亮度/震動加
      if (sysMenuSel == 0 && cfg.brightness < BRIGHT_LEVELS - 1) {
        cfg.brightness++; applyBrightness(); saveConfig(); feedback(20, 0);
      } else if (sysMenuSel == 1 && cfg.vibration < BRIGHT_LEVELS - 1) {
        cfg.vibration++; saveConfig(); feedback(20, 0);
      }
    } else if (e.val == '3') {
      // 確認
      if (sysMenuSel == 0 || sysMenuSel == 1) {
        // Brightness/Vibration：已即時調整，按確認儲存並提示
        saveConfig(); feedback(150, 0x00FF00);
      } else if (sysMenuSel == 2) {
        // Reset PIN
        currentMode = MODE_PIN_SETTING;
        clearPinBuf();
      } else if (sysMenuSel == 3) {
        // Factory Reset
        currentMode = MODE_FACTORY_PIN;
        clearPinBuf();
      }
    } else if (e.val == KEY_VAL_BACK) {
      saveConfig();
      currentMode = MODE_BROWSE;
    }
    break;

  // ── 設定選單：修改PIN → 先輸入舊PIN ────────────────────────
  case MODE_PIN_SETTING:
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SYS_MENU; clearPinBuf(); break;
    }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        pinFailCount = 0;
        currentMode  = MODE_PIN_NEW;
        clearPinBuf();
        feedback(100, 0x00FF00);
      } else {
        pinFailCount++;
        if (pinFailCount >= MAX_PIN_FAIL) {
          pinLockUntil = millis() + PIN_LOCK_MS; pinFailCount = 0;
          currentMode = MODE_BROWSE;
        } else {
          feedback(500, 0xFF0000);
        }
        clearPinBuf();
      }
    }
    break;

  // ── 設定選單：輸入新PIN ─────────────────────────────────────
  case MODE_PIN_NEW:
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SYS_MENU; clearPinBuf(); break;
    }
    if (pinBufIdx == PIN_LEN) {
      strncpy(pinNewBuf, pinBuf, PIN_LEN); pinNewBuf[PIN_LEN] = '\0';
      currentMode = MODE_PIN_CONFIRM;
      clearPinBuf();
    }
    break;

  // ── 設定選單：確認新PIN ─────────────────────────────────────
  case MODE_PIN_CONFIRM:
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_PIN_NEW; clearPinBuf(); break;
    }
    if (pinBufIdx == PIN_LEN) {
      if (strncmp(pinBuf, pinNewBuf, PIN_LEN) == 0) {
        strncpy(cfg.masterPin, pinNewBuf, PIN_LEN); cfg.masterPin[PIN_LEN] = '\0';
        saveConfig(); feedback(300, 0x00FF00);
        currentMode = MODE_BROWSE;
      } else {
        feedback(500, 0xFF0000);
        currentMode = MODE_PIN_NEW;
      }
      clearPinBuf(); memset(pinNewBuf, 0, sizeof(pinNewBuf));
    }
    break;

  // ── 設定選單：重設裝置 → 輸入PIN確認 ───────────────────────
  case MODE_FACTORY_PIN:
    if (isPinChar(e.val)) {
      if (pinBufIdx < PIN_LEN) { pinBuf[pinBufIdx++] = (char)e.val; pinBuf[pinBufIdx] = '\0'; }
    } else if (e.val == KEY_VAL_DEL) {
      if (pinBufIdx > 0) pinBuf[--pinBufIdx] = '\0';
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SYS_MENU; clearPinBuf(); break;
    }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        LittleFS.format();
        feedback(500, 0xFF0000);
        ESP.restart();
      } else {
        feedback(500, 0xFF0000);
        currentMode = MODE_SYS_MENU;
      }
      clearPinBuf();
    }
    break;

  // ── Config 模式 ─────────────────────────────────────────────
  case MODE_CONFIG:
    dnsServer.processNextRequest();
    server.handleClient();
    if (e.val == KEY_VAL_BACK || e.val == KEY_VAL_DEL) {
      dnsServer.stop();
      WiFi.softAPdisconnect(true);
      webSessionValid = false;
      currentMode = MODE_BROWSE;
      feedback(100, 0xFF0000);
    }
    break;

  // ── 網頁PIN等待畫面（裝置側）──────────────────────────────
  case MODE_WEB_PIN:
    // 這個狀態僅用於未來擴充，目前不使用
    currentMode = MODE_BROWSE;
    break;
  }

  // ════════════════════════════════════════════════════════════
  // 繪製畫面
  // ════════════════════════════════════════════════════════════
  u8g2.clearBuffer();
  switch (currentMode) {
    case MODE_BROWSE:      drawBrowse();                          break;
    case MODE_FILL_MENU:   drawFillMenu();                        break;
    case MODE_SYS_MENU:    drawSysMenu();                         break;
    case MODE_CONFIG:      drawConfig();                          break;
    case MODE_FIRST_BOOT:  /* 在狀態機內直接繪製，已 return */    break;
    case MODE_SET_PIN:     drawPinInput("SET PIN",    true);      break;
    case MODE_SET_PIN_CONF:drawPinInput("CONFIRM PIN",true);      break;
    case MODE_PIN_VERIFY:  drawPinInput("VERIFY PIN", false);     break;
    case MODE_PIN_SETTING: drawPinInput("CURRENT PIN",false);     break;
    case MODE_PIN_NEW:     drawPinInput("NEW PIN",    true);      break;
    case MODE_PIN_CONFIRM: drawPinInput("CONFIRM PIN",true);      break;
    case MODE_FACTORY_PIN: drawPinInput("CONFIRM RESET",false);   break;
    default: break;
  }
  u8g2.sendBuffer();
}